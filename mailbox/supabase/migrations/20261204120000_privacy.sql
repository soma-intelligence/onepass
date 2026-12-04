-- Cléon privacy service (spec docs/superpowers/specs/2026-12-04-privacy-suite-design.md,
-- card OP-19): email breach checks through Have I Been Pwned and the managed removal agent.
--
-- Its own schema and roles: nothing here touches onepass_mailbox, and no sync data lives
-- here. Addresses are stored as an HMAC (lookup) plus an AES-GCM copy sealed by the edge
-- function, identity data of a mandate only as a blob sealed to the agent key. The edge
-- function connects as onepass_privacy_api, which reads and writes these tables only.

do $$
begin
    if not exists (select 1 from pg_roles where rolname = 'onepass_privacy_owner') then
        create role onepass_privacy_owner;
    end if;
    if not exists (select 1 from pg_roles where rolname = 'onepass_privacy_api') then
        create role onepass_privacy_api;
    end if;
end
$$;

alter role onepass_privacy_owner nologin nobypassrls nocreatedb nocreaterole noreplication;
alter role onepass_privacy_api login nobypassrls nocreatedb nocreaterole noreplication noinherit;
grant onepass_privacy_owner to postgres;

create schema onepass_privacy authorization onepass_privacy_owner;
revoke all on schema onepass_privacy from public;
grant usage on schema onepass_privacy to onepass_privacy_api;

set role onepass_privacy_owner;

-- One row per privacy key (the pseudonym of a Cléon account).
create table onepass_privacy.clients (
    key_id bytea primary key check (length(key_id) = 16),
    public_key bytea not null check (length(public_key) = 32),
    created_at timestamptz not null default now()
);

-- Nonces seen in the last ten minutes (replay guard; skew is 300 s).
create table onepass_privacy.nonces (
    key_id bytea not null,
    nonce bytea not null check (length(nonce) = 16),
    seen_at timestamptz not null default now(),
    primary key (key_id, nonce)
);

create table onepass_privacy.emails (
    key_id bytea not null references onepass_privacy.clients (key_id) on delete cascade,
    email_hmac bytea not null check (length(email_hmac) = 32),
    email_sealed bytea not null,
    verified_at timestamptz,
    checked_at timestamptz,
    breach_names text[] not null default '{}',
    -- The last answer (breach details), sealed like the address; served for 24 hours.
    result_sealed bytea,
    created_at timestamptz not null default now(),
    primary key (key_id, email_hmac)
);

create table onepass_privacy.codes (
    key_id bytea not null,
    email_hmac bytea not null,
    code_hash bytea not null check (length(code_hash) = 32),
    expires_at timestamptz not null,
    attempts int not null default 0,
    primary key (key_id, email_hmac)
);

-- Counters: HIBP calls per minute (global), lookups per key per day, codes per key and per
-- client IP per hour. `bucket` names the counter, `window_start` its window.
create table onepass_privacy.rate (
    bucket text not null,
    window_start timestamptz not null,
    n int not null default 0,
    primary key (bucket, window_start)
);

create table onepass_privacy.mandates (
    id uuid primary key default gen_random_uuid(),
    key_id bytea not null references onepass_privacy.clients (key_id) on delete cascade,
    email_hmac bytea not null,
    sealed_profile bytea,
    mandate_version text not null,
    text_sha256 text not null check (text_sha256 ~ '^[0-9a-f]{64}$'),
    signature bytea not null check (length(signature) = 64),
    starts_at date not null,
    ends_at date not null,
    revoked_at timestamptz,
    profile_deleted_at timestamptz,
    ip_hmac bytea,
    app_version text not null default '',
    created_at timestamptz not null default now(),
    check (ends_at > starts_at and ends_at <= starts_at + 366)
);

create table onepass_privacy.agent_requests (
    id uuid primary key default gen_random_uuid(),
    mandate_id uuid not null references onepass_privacy.mandates (id) on delete cascade,
    broker_id text not null check (broker_id ~ '^[a-z0-9-]{1,80}$'),
    broker_name text not null,
    broker_email text,
    law text not null check (law in ('gdpr', 'ccpa', 'us_state', 'iowa')),
    language text not null check (language in ('en', 'fr')),
    status text not null default 'queued' check (status in (
        'queued', 'needs_action', 'sent', 'follow_up_sent', 'needs_confirmation',
        'completed', 'refused', 'cancelled')),
    sent_at timestamptz,
    next_at timestamptz,
    follow_ups int not null default 0,
    updated_at timestamptz not null default now(),
    unique (mandate_id, broker_id)
);
create index agent_requests_due on onepass_privacy.agent_requests (next_at)
    where status in ('queued', 'sent', 'follow_up_sent');

-- Audit trail of the agent: what happened to a request, when. Never personal data.
create table onepass_privacy.agent_events (
    request_id uuid not null,
    at timestamptz not null default now(),
    kind text not null check (kind in (
        'queued', 'sent', 'follow_up_sent', 'status', 'cancelled', 'send_failed'))
);
create index agent_events_request on onepass_privacy.agent_events (request_id, at);

-- At most five addresses per key.
create function onepass_privacy.emails_cap() returns trigger
language plpgsql as $$
begin
    if (select count(*) from onepass_privacy.emails where key_id = new.key_id) >= 5 then
        raise exception 'too many addresses' using errcode = 'OP429';
    end if;
    return new;
end
$$;
create trigger emails_cap before insert on onepass_privacy.emails
    for each row execute function onepass_privacy.emails_cap();

-- Nothing is sent under a revoked or ended mandate.
create function onepass_privacy.no_send_after_revoke() returns trigger
language plpgsql as $$
declare
    m record;
begin
    if new.status in ('sent', 'follow_up_sent') and new.status is distinct from old.status then
        select revoked_at, ends_at into m from onepass_privacy.mandates where id = new.mandate_id;
        if m.revoked_at is not null or m.ends_at < current_date then
            raise exception 'mandate revoked or ended' using errcode = 'OP403';
        end if;
    end if;
    return new;
end
$$;
create trigger no_send_after_revoke before update on onepass_privacy.agent_requests
    for each row execute function onepass_privacy.no_send_after_revoke();

-- Revoking a mandate cancels every request still waiting.
create function onepass_privacy.cancel_on_revoke() returns trigger
language plpgsql as $$
begin
    if new.revoked_at is not null and old.revoked_at is null then
        update onepass_privacy.agent_requests
            set status = 'cancelled', next_at = null, updated_at = now()
            where mandate_id = new.id and status in ('queued', 'needs_action', 'sent', 'follow_up_sent');
        insert into onepass_privacy.agent_events (request_id, kind)
            select id, 'cancelled' from onepass_privacy.agent_requests
            where mandate_id = new.id and status = 'cancelled';
    end if;
    return new;
end
$$;
create trigger cancel_on_revoke after update on onepass_privacy.mandates
    for each row execute function onepass_privacy.cancel_on_revoke();

-- Takes one unit of a counter; false when it is at `max` for the window.
create function onepass_privacy.take(p_bucket text, p_window timestamptz, p_max int)
returns boolean language sql as $$
    with up as (
        insert into onepass_privacy.rate as r (bucket, window_start, n)
        values (p_bucket, p_window, 1)
        on conflict (bucket, window_start) do update set n = r.n + 1 where r.n < p_max
        returning n
    )
    select exists (select 1 from up)
$$;

-- Hourly cleanup: nonces, expired codes, old counters, sealed profiles 30 days after the end
-- of a mandate, audit events after three years.
create function onepass_privacy.cleanup(p_now timestamptz) returns void
language sql as $$
    delete from onepass_privacy.nonces where seen_at < p_now - interval '10 minutes';
    delete from onepass_privacy.codes where expires_at < p_now;
    delete from onepass_privacy.rate where window_start < p_now - interval '2 days';
    update onepass_privacy.mandates set sealed_profile = null, profile_deleted_at = p_now
        where sealed_profile is not null
          and coalesce(revoked_at, ends_at::timestamptz) < p_now - interval '30 days';
    delete from onepass_privacy.agent_events where at < p_now - interval '3 years';
$$;

reset role;

revoke all on all tables in schema onepass_privacy from public;
revoke all on all functions in schema onepass_privacy from public;
grant select, insert, update, delete on all tables in schema onepass_privacy to onepass_privacy_api;
grant execute on function onepass_privacy.take(text, timestamptz, int) to onepass_privacy_api;
grant execute on function onepass_privacy.cleanup(timestamptz) to onepass_privacy_api;
