-- OnePass mailbox: billing of Cléon Business organisations (OP-34, spec
-- 2026-12-04-cleon-business-stripe-design 5.1).
--
-- The org-billing edge function (role onepass_mailbox_billing) records what
-- Stripe says about an organisation here; nothing else in the mailbox reads
-- it. api_create_mailbox is unchanged.
--
--   org_billing         one row per paid checkout: Stripe customer and
--                       subscription, status, seats billed, period end, the
--                       grace end after a cancellation, the SHA-256 of the
--                       plan org invite code minted for the buyer, that code
--                       sealed by the edge function (opaque bytes here, null
--                       once the organisation exists or the invite expired)
--                       and the org mailbox once created.
--   stripe_events       ids of the Stripe events already processed.
--   org_billing_link    after insert on mailboxes: a plan org mailbox created
--                       with the invite whose hash onepass.org_invite names
--                       (org_invite_spent sets it when api_create_mailbox
--                       spends a plan org invite; onepass.invite is cleared
--                       by _enter before the insert, so it cannot be used) is
--                       written into org_billing.org_mailbox, and the sealed
--                       code is erased. Any other org invite touches nothing.
--   org_seat_count      the seats of an organisation, rule D2, in SQL.
--   billing_*           the entry points of the edge function, granted to
--                       onepass_mailbox_billing and nobody else.
--   billing_purge       stripe_events older than 30 days and the sealed code
--                       of an expired invitation, daily by pg_cron.
--
-- The invite row is written in the owner's ordinary context, as
-- api_org_invite does: the invites policy shows the row whose hash
-- onepass.invite names, set for that one statement. No maintenance switch.

-- ----------------------------------------------------------------- order

do $$
begin
    if not exists (select 1 from information_schema.columns
                   where table_schema = 'onepass_mailbox' and table_name = 'records'
                     and column_name = 'first_writer') then
        raise exception 'apply 20261114130000_mailbox_join_writer.sql before 20261204120000_mailbox_org_billing.sql';
    end if;
end
$$;

-- ------------------------------------------------------------------ role

do $$
begin
    if not exists (select 1 from pg_roles where rolname = 'onepass_mailbox_billing') then
        create role onepass_mailbox_billing;
    end if;
end
$$;

alter role onepass_mailbox_billing login nobypassrls nocreatedb nocreaterole noreplication noinherit;
grant usage on schema onepass_mailbox to onepass_mailbox_billing;

set role onepass_mailbox_owner;

-- ---------------------------------------------------------------- tables

create table onepass_mailbox.org_billing (
    id uuid primary key default gen_random_uuid(),
    stripe_customer text not null unique,
    stripe_subscription text not null unique,
    status text not null check (status in ('active', 'past_due', 'canceled')),
    seats_billed integer not null check (seats_billed >= 1),
    period_end timestamptz,
    grace_until timestamptz,
    invite_hash bytea not null unique check (length(invite_hash) = 32),
    invite_sealed bytea,
    checkout_session text not null unique,
    -- Set null if the mailbox row is ever purged, so the purge is not blocked.
    org_mailbox bytea unique references onepass_mailbox.mailboxes (id) on delete set null
        check (length(org_mailbox) = 16),
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

create table onepass_mailbox.stripe_events (
    id text primary key,
    received_at timestamptz not null default now()
);

alter table onepass_mailbox.org_billing enable row level security;
alter table onepass_mailbox.org_billing force row level security;
alter table onepass_mailbox.stripe_events enable row level security;
alter table onepass_mailbox.stripe_events force row level security;

-- No client role has a policy: only the owner, which the definer functions
-- below run as.
create policy org_billing_owner on onepass_mailbox.org_billing
    for all to onepass_mailbox_owner using (true) with check (true);
create policy stripe_events_owner on onepass_mailbox.stripe_events
    for all to onepass_mailbox_owner using (true) with check (true);

-- ------------------------------------------------------------ seat count

-- Seats of an organisation (rule D2): one for the creator, plus every
-- credential of the org mailbox that was granted by a manager (granted_by
-- set), is not revoked, has role 2 or 3, and is not an invitation link
-- credential (label org-invite) younger than 8 days. An invitation lives 7
-- days (MEMBER_TOKEN_TTL_HOURS 168), so a link older than 8 days that is
-- still not revoked has been accepted and counts. Enrolled keys (granted_by
-- null: a member's second device) and suspended readers (role 1) never count.
--
-- The `1 +` is the creator. Checked against core/onepass-ffi/src/org.rs:
-- OrgDraft::publish creates the org mailbox with the creator's own
-- credential through api_create_mailbox (granted_by null) and never grants
-- it an `org-member` credential afterwards: follow_access, the only place
-- that grants one (label MEMBER_CREDENTIAL_LABEL), runs for other members
-- and for the other owners (mirror_and_grant skips the signer). So the
-- creator's device is not counted by the sum and the `1 +` stays.
--
-- Owner only. It sets the mailbox GUC so the credentials policy shows the
-- rows, and clears it.
create function onepass_mailbox.org_seat_count(p_org bytea)
returns integer
language plpgsql
security definer
set search_path = ''
as $$
declare
    v_n integer;
begin
    perform set_config('onepass.mailbox', encode(p_org, 'hex'), true);
    select 1 + count(*)::integer into v_n
    from onepass_mailbox.credentials c
    where c.mailbox_id = p_org
      and c.granted_by is not null
      and c.revoked_at is null
      and c.role >= 2
      and not (c.label = convert_to('org-invite', 'UTF8') and c.created_at > now() - interval '8 days');
    perform set_config('onepass.mailbox', '', true);
    return v_n;
end
$$;

-- --------------------------------------------------------------- trigger

-- api_create_mailbox calls _enter(new id) between spending the invite and
-- inserting the mailbox, and _enter clears onepass.invite, so the mailbox
-- insert cannot see which invite it was made with. The spend itself is
-- visible: the invites update that takes a use off a plan org invite. A
-- trigger on it leaves the hash in a setting of its own (onepass.org_invite,
-- transaction local, not touched by _enter, rolled back with the failed
-- creation block), and the mailbox trigger reads it and clears it.
create function onepass_mailbox._org_invite_spent()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
    perform set_config('onepass.org_invite', encode(new.token_hash, 'hex'), true);
    return null;
end
$$;

create trigger org_invite_spent
    after update on onepass_mailbox.invites
    for each row
    when (new.plan = 'org' and new.uses_left < old.uses_left)
    execute function onepass_mailbox._org_invite_spent();

create function onepass_mailbox._org_billing_link()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
    v_s text := current_setting('onepass.org_invite', true);
begin
    perform set_config('onepass.org_invite', '', true);
    if new.plan = 'org' and v_s ~ '^[0-9a-f]{64}$' then
        update onepass_mailbox.org_billing b
        set org_mailbox = new.id, invite_sealed = null, updated_at = now()
        where b.invite_hash = decode(v_s, 'hex') and b.org_mailbox is null;
    end if;
    return null;
end
$$;

create trigger org_billing_link
    after insert on onepass_mailbox.mailboxes
    for each row execute function onepass_mailbox._org_billing_link();

-- ------------------------------------------------------------ entry points

create function onepass_mailbox.billing_record_checkout(
    p_session text, p_customer text, p_subscription text, p_status text, p_seats integer,
    p_period_end timestamptz, p_invite_hash bytea, p_invite_sealed bytea)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
    -- One checkout session at a time, so a retried webhook cannot mint two
    -- invitations.
    perform pg_advisory_xact_lock(hashtextextended('onepass/org-billing/' || p_session, 0));
    if exists (select 1 from onepass_mailbox.org_billing b where b.checkout_session = p_session) then
        return;
    end if;
    if not exists (select 1 from onepass_mailbox.plans p where p.plan = 'org') then
        raise exception 'plan org is missing' using errcode = 'P0001';
    end if;
    perform set_config('onepass.invite', encode(p_invite_hash, 'hex'), true);
    insert into onepass_mailbox.invites (token_hash, plan, uses_left, expires_at)
    values (p_invite_hash, 'org', 1, now() + interval '30 days');
    perform set_config('onepass.invite', '', true);
    insert into onepass_mailbox.org_billing (
        stripe_customer, stripe_subscription, status, seats_billed, period_end,
        invite_hash, invite_sealed, checkout_session)
    values (p_customer, p_subscription, p_status, p_seats, p_period_end,
            p_invite_hash, p_invite_sealed, p_session);
end
$$;

create function onepass_mailbox.billing_apply_subscription(
    p_subscription text, p_status text, p_seats integer, p_period_end timestamptz, p_ended_at timestamptz)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
begin
    update onepass_mailbox.org_billing b
    set status = p_status,
        seats_billed = p_seats,
        period_end = p_period_end,
        grace_until = case when p_status = 'canceled' then coalesce(p_ended_at, now()) + interval '14 days' end,
        updated_at = now()
    where b.stripe_subscription = p_subscription;
    return found;
end
$$;

-- true when the event was already there.
create function onepass_mailbox.billing_event_seen(p_id text)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
    v_new text;
begin
    insert into onepass_mailbox.stripe_events (id) values (p_id)
    on conflict (id) do nothing
    returning id into v_new;
    return v_new is null;
end
$$;

-- pending: unknown session. created: the organisation exists. expired: the
-- invitation is past (or gone) and no organisation was created. ready: the
-- code is still usable. The invite row is read with the same one-hash
-- context api_org_invite writes it with.
create function onepass_mailbox.billing_claim(p_session text)
returns table (state text, invite_sealed bytea)
language plpgsql
security definer
set search_path = ''
as $$
#variable_conflict use_column
declare
    v_hash bytea;
    v_sealed bytea;
    v_org bytea;
    v_found boolean;
    v_expires timestamptz;
begin
    select b.invite_hash, b.invite_sealed, b.org_mailbox into v_hash, v_sealed, v_org
    from onepass_mailbox.org_billing b where b.checkout_session = p_session;
    v_found := found;
    if not v_found then
        return query select 'pending'::text, null::bytea;
        return;
    end if;
    if v_org is not null then
        return query select 'created'::text, null::bytea;
        return;
    end if;
    perform set_config('onepass.invite', encode(v_hash, 'hex'), true);
    select i.expires_at into v_expires from onepass_mailbox.invites i where i.token_hash = v_hash;
    perform set_config('onepass.invite', '', true);
    if v_expires is null or v_expires < now() then
        return query select 'expired'::text, null::bytea;
        return;
    end if;
    return query select 'ready'::text, v_sealed;
end
$$;

create function onepass_mailbox.billing_standing(p_org bytea)
returns table (status text, grace_until timestamptz, period_end timestamptz)
language sql
stable
security definer
set search_path = ''
as $$
    select b.status, b.grace_until, b.period_end
    from onepass_mailbox.org_billing b
    where b.org_mailbox = p_org;
$$;

create function onepass_mailbox.billing_seat_jobs()
returns table (subscription text, seats_billed integer, seats_now integer)
language sql
volatile
security definer
set search_path = ''
as $$
    select b.stripe_subscription, b.seats_billed, onepass_mailbox.org_seat_count(b.org_mailbox)
    from onepass_mailbox.org_billing b
    where b.org_mailbox is not null and b.status <> 'canceled';
$$;

create function onepass_mailbox.billing_set_seats(p_subscription text, p_seats integer)
returns void
language sql
security definer
set search_path = ''
as $$
    update onepass_mailbox.org_billing
    set seats_billed = p_seats, updated_at = now()
    where stripe_subscription = p_subscription;
$$;

-- Daily by pg_cron (postgres, a member of the owner role): events older than
-- 30 days, and the sealed code once its invitation (30 days from the
-- checkout) is past.
create function onepass_mailbox.billing_purge()
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
    delete from onepass_mailbox.stripe_events where received_at < now() - interval '30 days';
    update onepass_mailbox.org_billing
    set invite_sealed = null, updated_at = now()
    where invite_sealed is not null and created_at < now() - interval '30 days';
end
$$;

reset role;

-- ------------------------------------------------------------- grants

revoke all on all functions in schema onepass_mailbox from public, anon, authenticated, service_role;

grant execute on function
    onepass_mailbox.billing_record_checkout(text, text, text, text, integer, timestamptz, bytea, bytea),
    onepass_mailbox.billing_apply_subscription(text, text, integer, timestamptz, timestamptz),
    onepass_mailbox.billing_event_seen(text),
    onepass_mailbox.billing_claim(text),
    onepass_mailbox.billing_standing(bytea),
    onepass_mailbox.billing_seat_jobs(),
    onepass_mailbox.billing_set_seats(text, integer)
to onepass_mailbox_billing;

-- -------------------------------------------------------------- schedule

do $$
begin
    if to_regprocedure('cron.schedule(text,text,text)') is null then
        raise warning 'pg_cron is not installed: schedule onepass_mailbox.billing_purge() daily by other means';
        return;
    end if;
    perform cron.schedule('onepass-billing-purge', '23 3 * * *', 'select onepass_mailbox.billing_purge()');
end
$$;
