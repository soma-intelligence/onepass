-- OnePass mailbox: organisation SSO (Cléon Business E5a, spec
-- docs/superpowers/specs/2026-12-04-business-e2-sso-design.md 3.5).
--
-- SSO proves membership; it never holds or releases a vault key. The server
-- keeps, per org account mailbox (plan org, kind 1, no parent):
--
--   org_sso             the signed SSO configuration as an opaque blob
--                       (clients verify it themselves) and the plain fields
--                       the session gate reads. One row per org mailbox.
--   org_sso_sessions    one live SSO session per credential, opened by the
--                       edge function after it verified an ID token.
--   credentials.sso_gated
--                       set by a manager on a member's credential: from then
--                       on, while the org's session_hours > 0, that
--                       credential needs a live session for every request
--                       but the session route itself. Join link credentials
--                       are never gated (a joiner has no session yet).
--
-- Entry points (signed, after _authenticate):
--   api_org_sso_set     manager of an org account mailbox: upsert the row.
--                       Bad shapes: malformed. Not a manager or not an org
--                       account mailbox: forbidden.
--   api_org_sso_get     any credential of the mailbox: status 'absent' when
--                       none, else the blob and the fields. Exempt from the
--                       gate: a gated member reads it to know where to sign
--                       in.
--   api_org_sso_session the edge function verified the token: upsert the
--                       caller's session for session_hours (subject and
--                       email as the IdP said). No configuration, or
--                       session_hours 0: forbidden. Exempt from the gate.
--   api_org_sso_gate    manager: sets sso_gated on another credential of the
--                       mailbox (gating a manager credential: forbidden; a
--                       manager credential is never gated anyway).
--
-- Lookup (no nonce, no gate; the edge calls it after it checked the
-- request's signature, before it verifies an ID token):
--   org_sso_lookup      the fields of the row when the credential is a live
--                       credential of the mailbox, else nothing.
--
-- The gate is a server check, not cryptography (ruling S2): a hostile
-- server can skip it, as it can already refuse or serve any read.
--
-- Replaced (same signature and grants): _authenticate (the gate, last).

do $$
begin
    if to_regprocedure('onepass_mailbox.api_org_invite(bytea,bytea,timestamp with time zone,bytea,smallint,smallint)') is null then
        raise exception 'apply 20261113130000_mailbox_org_invites.sql before 20261204150000_mailbox_org_sso.sql';
    end if;
end
$$;

set role onepass_mailbox_owner;

-- ---------------------------------------------------------------- schema

create table onepass_mailbox.org_sso (
    mailbox_id bytea primary key references onepass_mailbox.mailboxes (id),
    signed bytea not null check (octet_length(signed) between 1 and 65536),
    provider text not null check (provider in ('google', 'entra', 'okta', 'generic')),
    tenant text not null default '' check (tenant ~ '^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})?$'),
    issuer text not null check (issuer ~ '^https://[a-z0-9.-]+(/[!-~]*)?$' and octet_length(issuer) <= 256
                                and issuer !~ '[?#@]'),
    client_id text not null check (client_id ~ '^[!-~]+$' and octet_length(client_id) <= 256),
    domains text[] not null check (cardinality(domains) between 1 and 16 and array_position(domains, null) is null),
    session_hours smallint not null check (session_hours between 0 and 168),
    updated_at timestamptz not null default now()
);

create table onepass_mailbox.org_sso_sessions (
    mailbox_id bytea not null references onepass_mailbox.mailboxes (id),
    credential_id bytea not null references onepass_mailbox.credentials (id) on delete cascade,
    subject text not null check (octet_length(subject) between 1 and 255),
    email text not null check (octet_length(email) between 3 and 320),
    expires_at timestamptz not null,
    primary key (mailbox_id, credential_id)
);

alter table onepass_mailbox.credentials
    add column sso_gated boolean not null default false;
comment on column onepass_mailbox.credentials.sso_gated is
    'set by an org manager: this credential needs a live org_sso_sessions row while the org asks for sessions';

alter table onepass_mailbox.org_sso enable row level security;
alter table onepass_mailbox.org_sso force row level security;
create policy org_sso_current on onepass_mailbox.org_sso
    for all to onepass_mailbox_owner
    using (mailbox_id = (select onepass_mailbox.current_mailbox())
           or (select onepass_mailbox.in_maintenance()))
    with check (mailbox_id = (select onepass_mailbox.current_mailbox())
                or (select onepass_mailbox.in_maintenance()));

alter table onepass_mailbox.org_sso_sessions enable row level security;
alter table onepass_mailbox.org_sso_sessions force row level security;
create policy org_sso_sessions_current on onepass_mailbox.org_sso_sessions
    for all to onepass_mailbox_owner
    using (mailbox_id = (select onepass_mailbox.current_mailbox())
           or (select onepass_mailbox.in_maintenance()))
    with check (mailbox_id = (select onepass_mailbox.current_mailbox())
                or (select onepass_mailbox.in_maintenance()));

-- ------------------------------------------------------------------ gate

-- Raises forbidden when the caller's credential is gated, the org asks for
-- sessions and the caller has no live one. Skipped while onepass.sso_exempt
-- is 'on' (the session route, transaction local).
create function onepass_mailbox._sso_gate(p_credential bytea, p_mailbox bytea)
returns void
language plpgsql
set search_path = ''
as $$
declare
    v_hours smallint;
    v_gated boolean;
begin
    if coalesce(current_setting('onepass.sso_exempt', true), '') = 'on' then
        return;
    end if;
    select c.sso_gated and c.role <> 3 into v_gated
    from onepass_mailbox.credentials c
    where c.id = p_credential and c.mailbox_id = p_mailbox;
    -- A manager is never gated, even one promoted while gated.
    if v_gated is not true then
        return;
    end if;
    select s.session_hours into v_hours from onepass_mailbox.org_sso s where s.mailbox_id = p_mailbox;
    if not found or v_hours = 0 then
        return;
    end if;
    if not exists (select 1 from onepass_mailbox.org_sso_sessions x
                   where x.mailbox_id = p_mailbox and x.credential_id = p_credential
                     and x.expires_at > now()) then
        perform onepass_mailbox._fail('forbidden');
    end if;
end
$$;

-- _authenticate of 20261031234000 with the SSO gate last.
create or replace function onepass_mailbox._authenticate(p_credential bytea, p_nonce bytea, p_created timestamptz, p_mailbox bytea)
returns integer
language plpgsql
set search_path = ''
as $$
declare
    v_revoked timestamptz;
    v_last timestamptz;
    v_first timestamptz;
    v_frozen boolean;
    v_deleted timestamptz;
    v_rate integer;
    v_retry integer;
    v_err text;
begin
    perform onepass_mailbox._enter(null);
    if p_credential is null or length(p_credential) <> 16
       or p_nonce is null or length(p_nonce) <> 16
       or p_mailbox is null or length(p_mailbox) <> 16 then
        perform onepass_mailbox._fail('malformed');
    end if;
    v_err := onepass_mailbox._skew_error(p_created);
    if v_err is not null then
        perform onepass_mailbox._fail(v_err);
    end if;
    perform onepass_mailbox._enter(p_mailbox);

    select c.revoked_at, c.last_used_at, c.first_used_at into v_revoked, v_last, v_first
    from onepass_mailbox.credentials c
    where c.id = p_credential and c.mailbox_id = p_mailbox;
    if not found then
        perform onepass_mailbox._fail('unknown_credential');
    end if;
    if v_revoked is not null then
        perform onepass_mailbox._fail('revoked_credential');
    end if;

    select m.frozen, m.deleted_at, p.req_per_min into v_frozen, v_deleted, v_rate
    from onepass_mailbox.mailboxes m join onepass_mailbox.plans p on p.plan = m.plan
    where m.id = p_mailbox;
    if not found then
        perform onepass_mailbox._fail('unknown_credential');
    end if;
    if v_deleted is not null then
        -- Abandoned (api_abandon_mailbox): gone for every caller.
        perform onepass_mailbox._fail('not_found');
    end if;
    if v_frozen then
        perform onepass_mailbox._fail('frozen');
    end if;

    begin
        insert into onepass_mailbox.nonces (credential_id, mailbox_id, nonce)
        values (p_credential, p_mailbox, p_nonce);
    exception when unique_violation then
        perform onepass_mailbox._fail('replay');
    end;

    -- Credential rate key: the 16 byte id zero-padded to 32 (an IP key is a
    -- 32 byte HMAC; a collision is negligible).
    v_retry := onepass_mailbox._hit(p_credential || '\x00000000000000000000000000000000'::bytea, interval '1 minute', v_rate);

    -- first_used_at: this credential is no longer unused, so its mailbox
    -- is no longer fresh for api_abandon_mailbox.
    if v_last < now() - interval '1 minute' or v_first is null then
        update onepass_mailbox.credentials
        set last_used_at = now(), first_used_at = coalesce(first_used_at, now())
        where id = p_credential and mailbox_id = p_mailbox;
    end if;

    -- Business E5a: a gated member credential needs a live SSO session.
    perform onepass_mailbox._sso_gate(p_credential, p_mailbox);
    return v_retry;
end
$$;

-- The org account mailbox check of api_org_invite, under the row lock:
-- true for a manager of a live org account mailbox. Raises frozen.
create function onepass_mailbox._org_manager(p_credential bytea, p_mailbox bytea)
returns boolean
language plpgsql
set search_path = ''
as $$
declare
    v_frozen boolean;
    v_deleted timestamptz;
    v_kind smallint;
    v_parent bytea;
    v_plan text;
    v_role smallint;
begin
    select m.frozen, m.deleted_at, m.kind, m.parent_id, m.plan
    into v_frozen, v_deleted, v_kind, v_parent, v_plan
    from onepass_mailbox.mailboxes m
    where m.id = p_mailbox
    for no key update;
    if v_frozen then
        perform onepass_mailbox._fail('frozen');
    end if;
    select l.o_role into v_role from onepass_mailbox._locked_caller(p_credential, p_mailbox) l;
    return v_role = 3 and v_deleted is null and v_kind = 1 and v_parent is null and v_plan = 'org';
end
$$;

-- --------------------------------------------------------- entry points

create function onepass_mailbox.api_org_sso_set(
    p_credential bytea, p_nonce bytea, p_created timestamptz, p_mailbox bytea,
    p_signed bytea, p_provider text, p_tenant text, p_issuer text, p_client_id text,
    p_domains text[], p_session_hours smallint)
returns table (status text, retry_after integer)
language plpgsql
security definer
set search_path = ''
as $$
#variable_conflict use_column
declare
    v_retry integer;
begin
    v_retry := onepass_mailbox._authenticate(p_credential, p_nonce, p_created, p_mailbox);
    if v_retry is not null then
        return query select 'rate_limited'::text, v_retry;
        return;
    end if;
    if not onepass_mailbox._org_manager(p_credential, p_mailbox) then
        return query select 'forbidden'::text, null::integer;
        return;
    end if;
    begin
        insert into onepass_mailbox.org_sso (mailbox_id, signed, provider, tenant, issuer, client_id, domains, session_hours)
        values (p_mailbox, p_signed, p_provider, coalesce(p_tenant, ''), p_issuer, p_client_id, p_domains, p_session_hours)
        on conflict (mailbox_id) do update
        set signed = excluded.signed, provider = excluded.provider, tenant = excluded.tenant,
            issuer = excluded.issuer, client_id = excluded.client_id, domains = excluded.domains,
            session_hours = excluded.session_hours, updated_at = now();
    exception when check_violation or not_null_violation then
        return query select 'malformed'::text, null::integer;
        return;
    end;
    return query select 'ok'::text, null::integer;
end
$$;

create function onepass_mailbox.api_org_sso_get(
    p_credential bytea, p_nonce bytea, p_created timestamptz, p_mailbox bytea)
returns table (status text, retry_after integer, signed bytea, provider text, tenant text, issuer text,
               client_id text, domains text[], session_hours smallint)
language plpgsql
security definer
set search_path = ''
as $$
#variable_conflict use_column
declare
    v_retry integer;
begin
    perform set_config('onepass.sso_exempt', 'on', true);
    v_retry := onepass_mailbox._authenticate(p_credential, p_nonce, p_created, p_mailbox);
    perform set_config('onepass.sso_exempt', '', true);
    if v_retry is not null then
        return query select 'rate_limited'::text, v_retry, null::bytea, null::text, null::text, null::text,
                            null::text, null::text[], null::smallint;
        return;
    end if;
    return query
    select 'ok'::text, null::integer, s.signed, s.provider, s.tenant, s.issuer, s.client_id, s.domains, s.session_hours
    from onepass_mailbox.org_sso s where s.mailbox_id = p_mailbox;
    if not found then
        return query select 'absent'::text, null::integer, null::bytea, null::text, null::text, null::text,
                            null::text, null::text[], null::smallint;
    end if;
end
$$;

-- What the edge function verifies an ID token against, read before the
-- session route's entry point (which takes the nonce). Only for a live
-- credential of the mailbox; the edge already checked the signature.
create function onepass_mailbox.org_sso_lookup(p_mailbox bytea, p_credential bytea)
returns table (provider text, tenant text, issuer text, client_id text, domains text[], session_hours smallint)
language plpgsql
security definer
set search_path = ''
as $$
#variable_conflict use_column
begin
    perform onepass_mailbox._enter(null);
    if p_mailbox is null or length(p_mailbox) <> 16 or p_credential is null or length(p_credential) <> 16 then
        perform onepass_mailbox._fail('malformed');
    end if;
    perform onepass_mailbox._enter(p_mailbox);
    return query
    select s.provider, s.tenant, s.issuer, s.client_id, s.domains, s.session_hours
    from onepass_mailbox.org_sso s
    join onepass_mailbox.credentials c on c.mailbox_id = s.mailbox_id
    where s.mailbox_id = p_mailbox and c.id = p_credential and c.revoked_at is null;
end
$$;

-- The edge function calls this only after it verified the ID token
-- against the row read with org_sso_lookup. Returns the session's end.
create function onepass_mailbox.api_org_sso_session(
    p_credential bytea, p_nonce bytea, p_created timestamptz, p_mailbox bytea,
    p_subject text, p_email text)
returns table (status text, retry_after integer, expires_at timestamptz)
language plpgsql
security definer
set search_path = ''
as $$
#variable_conflict use_column
declare
    v_retry integer;
    v_hours smallint;
    v_end timestamptz;
begin
    perform set_config('onepass.sso_exempt', 'on', true);
    v_retry := onepass_mailbox._authenticate(p_credential, p_nonce, p_created, p_mailbox);
    perform set_config('onepass.sso_exempt', '', true);
    if v_retry is not null then
        return query select 'rate_limited'::text, v_retry, null::timestamptz;
        return;
    end if;
    select s.session_hours into v_hours from onepass_mailbox.org_sso s where s.mailbox_id = p_mailbox;
    if not found or v_hours = 0 then
        return query select 'forbidden'::text, null::integer, null::timestamptz;
        return;
    end if;
    v_end := now() + make_interval(hours => v_hours);
    begin
        insert into onepass_mailbox.org_sso_sessions (mailbox_id, credential_id, subject, email, expires_at)
        values (p_mailbox, p_credential, p_subject, p_email, v_end)
        on conflict (mailbox_id, credential_id) do update
        set subject = excluded.subject, email = excluded.email, expires_at = excluded.expires_at;
    exception when check_violation or not_null_violation then
        return query select 'malformed'::text, null::integer, null::timestamptz;
        return;
    end;
    return query select 'ok'::text, null::integer, v_end;
end
$$;

create function onepass_mailbox.api_org_sso_gate(
    p_credential bytea, p_nonce bytea, p_created timestamptz, p_mailbox bytea,
    p_target bytea, p_gated boolean)
returns table (status text, retry_after integer)
language plpgsql
security definer
set search_path = ''
as $$
#variable_conflict use_column
declare
    v_retry integer;
    v_role smallint;
begin
    v_retry := onepass_mailbox._authenticate(p_credential, p_nonce, p_created, p_mailbox);
    if v_retry is not null then
        return query select 'rate_limited'::text, v_retry;
        return;
    end if;
    if p_target is null or length(p_target) <> 16 or p_gated is null then
        return query select 'malformed'::text, null::integer;
        return;
    end if;
    if not onepass_mailbox._org_manager(p_credential, p_mailbox) then
        return query select 'forbidden'::text, null::integer;
        return;
    end if;
    select c.role into v_role from onepass_mailbox.credentials c
    where c.id = p_target and c.mailbox_id = p_mailbox and c.revoked_at is null;
    if not found then
        return query select 'not_found'::text, null::integer;
        return;
    end if;
    -- A manager is never gated: the org's own administration must not
    -- depend on the IdP (enterprise spec E7). Ungating one is fine.
    if v_role = 3 and p_gated then
        return query select 'forbidden'::text, null::integer;
        return;
    end if;
    update onepass_mailbox.credentials set sso_gated = p_gated
    where id = p_target and mailbox_id = p_mailbox;
    return query select 'ok'::text, null::integer;
end
$$;

reset role;

-- ---------------------------------------------------------------- grants

revoke all on function onepass_mailbox._sso_gate(bytea, bytea) from public, anon, authenticated, service_role;
revoke all on function onepass_mailbox._org_manager(bytea, bytea) from public, anon, authenticated, service_role;
revoke all on function onepass_mailbox.org_sso_lookup(bytea, bytea) from public, anon, authenticated, service_role;
revoke all on function onepass_mailbox.api_org_sso_set(bytea, bytea, timestamptz, bytea, bytea, text, text, text, text, text[], smallint)
from public, anon, authenticated, service_role;
revoke all on function onepass_mailbox.api_org_sso_get(bytea, bytea, timestamptz, bytea)
from public, anon, authenticated, service_role;
revoke all on function onepass_mailbox.api_org_sso_session(bytea, bytea, timestamptz, bytea, text, text)
from public, anon, authenticated, service_role;
revoke all on function onepass_mailbox.api_org_sso_gate(bytea, bytea, timestamptz, bytea, bytea, boolean)
from public, anon, authenticated, service_role;

grant execute on function onepass_mailbox.org_sso_lookup(bytea, bytea) to onepass_mailbox_api;
grant execute on function onepass_mailbox.api_org_sso_set(bytea, bytea, timestamptz, bytea, bytea, text, text, text, text, text[], smallint)
to onepass_mailbox_api;
grant execute on function onepass_mailbox.api_org_sso_get(bytea, bytea, timestamptz, bytea)
to onepass_mailbox_api;
grant execute on function onepass_mailbox.api_org_sso_session(bytea, bytea, timestamptz, bytea, text, text)
to onepass_mailbox_api;
grant execute on function onepass_mailbox.api_org_sso_gate(bytea, bytea, timestamptz, bytea, bytea, boolean)
to onepass_mailbox_api;
