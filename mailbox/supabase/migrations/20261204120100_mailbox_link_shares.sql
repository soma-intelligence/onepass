-- OnePass mailbox: temporary share links (spec
-- docs/superpowers/specs/2026-12-04-emergency-sheet-design.md, OP-40).
-- Follows the contract in the header of 20261031120100 and the design of
-- the invite drops (20261101120000): no credential, the random 16 byte link
-- id is the only key to the sealed bytes, which the client sealed under a
-- key the server never sees (it lives in the link's fragment).
--
-- What a drop lacks and a link share adds: a chosen life (at most 30 days),
-- an open limit (1 to 10) counted atomically before the bytes leave, and an
-- owner token (the server keeps its SHA-256) that reads the count and
-- revokes. The bytes are deleted as soon as the link expires, is used up or
-- is revoked; the row (no content) stays 7 days so the owner still reads
-- why it died, then link_maintenance deletes it.
--
--   link_put(id, owner_hash, data, ttl_secs, max_opens, ip_key): 'ok';
--     'conflict' when the id exists; 'malformed' (bad id, hash, ttl, limit
--     or no data); 'too_large' (over 16 384 bytes); 'rate_limited'.
--   link_open(id, ip_key): 'ok' with the bytes, the count after this open
--     and the limit; 'not_found' when absent, expired, revoked or used up.
--   link_status(id, owner_token, ip_key): 'ok' with opens, max_opens,
--     expires_at and state ('active', 'expired', 'used_up', 'revoked');
--     'not_found' for an unknown id or a wrong token (one answer for both).
--   link_revoke(id, owner_token, ip_key): 'ok' (again 'ok' when already
--     closed); 'not_found' as for status.
--   link_maintenance(now): postgres or the janitor only.
--
-- Limits per IP key: the minute bucket of the credential-less routes (raw
-- IP key, 60 a minute) for every call, plus 20 creations a day counted on
-- SHA-256('onepass/link' || IP key). A malformed IP key raises (OP400).

set role onepass_mailbox_owner;

-- ---------------------------------------------------------------- schema

create table onepass_mailbox.link_shares (
    link_id bytea primary key check (length(link_id) = 16),
    owner_hash bytea not null check (length(owner_hash) = 32),
    data bytea check (data is null or length(data) <= 16384),
    created_at timestamptz not null default now(),
    expires_at timestamptz not null,
    max_opens smallint not null check (max_opens between 1 and 10),
    opens smallint not null default 0 check (opens between 0 and max_opens),
    revoked_at timestamptz,
    -- When the bytes were deleted (expiry, last open or revoke).
    closed_at timestamptz
);
create index link_shares_expires_at_idx on onepass_mailbox.link_shares (expires_at);
create index link_shares_closed_at_idx on onepass_mailbox.link_shares (closed_at);

create function onepass_mailbox.current_link()
returns bytea
language sql
stable
set search_path = ''
as $$
    select case when s ~ '^[0-9a-fA-F]{32}$' then decode(s, 'hex') end
    from (select current_setting('onepass.link', true) as s) c;
$$;

alter table onepass_mailbox.link_shares enable row level security;
alter table onepass_mailbox.link_shares force row level security;

create policy link_shares_current on onepass_mailbox.link_shares
    for all to onepass_mailbox_owner
    using (link_id = (select onepass_mailbox.current_link()) or (select onepass_mailbox.in_maintenance()))
    with check (link_id = (select onepass_mailbox.current_link()) or (select onepass_mailbox.in_maintenance()));

-- The context reset every entry point starts with gains onepass.link.
create or replace function onepass_mailbox._enter(p_mailbox bytea)
returns void
language plpgsql
set search_path = ''
as $$
begin
    perform set_config('onepass.mailbox', coalesce(encode(p_mailbox, 'hex'), ''), true);
    perform set_config('onepass.rdv', '', true);
    perform set_config('onepass.invite', '', true);
    perform set_config('onepass.locator', '', true);
    perform set_config('onepass.parent', '', true);
    perform set_config('onepass.drop', '', true);
    perform set_config('onepass.link', '', true);
    perform set_config('onepass.maintenance', '', true);
end
$$;

-- ----------------------------------------------------------- entry points

-- The IP key check and the minute hit shared by the four entry points.
-- Returns retry_after when over the minute bucket.
create function onepass_mailbox._link_enter(p_ip_key bytea)
returns integer
language plpgsql
set search_path = ''
as $$
begin
    perform onepass_mailbox._enter(null);
    if p_ip_key is null or length(p_ip_key) <> 32 then
        perform onepass_mailbox._fail('malformed');
    end if;
    return onepass_mailbox._hit(p_ip_key, interval '1 minute', 60);
end
$$;

-- Deletes the bytes of the current link when it is dead (expired, used up
-- or revoked) and stamps closed_at once. The caller set onepass.link.
create function onepass_mailbox._link_close_if_dead(p_id bytea)
returns void
language plpgsql
set search_path = ''
as $$
begin
    update onepass_mailbox.link_shares l
    set data = null, closed_at = coalesce(l.closed_at, now())
    where l.link_id = p_id
      and (l.expires_at <= now() or l.opens >= l.max_opens or l.revoked_at is not null)
      and (l.data is not null or l.closed_at is null);
end
$$;

-- PUT /v1/links/{id}.
create function onepass_mailbox.link_put(
    p_id bytea, p_owner_hash bytea, p_data bytea, p_ttl_secs integer, p_max_opens smallint, p_ip_key bytea)
returns table (status text, retry_after integer)
language plpgsql
security definer
set search_path = ''
as $$
#variable_conflict use_column
declare
    v_retry integer;
    v_rows bigint;
begin
    v_retry := onepass_mailbox._link_enter(p_ip_key);
    if v_retry is not null then
        return query select 'rate_limited'::text, v_retry;
        return;
    end if;
    if p_id is null or length(p_id) <> 16
       or p_owner_hash is null or length(p_owner_hash) <> 32
       or p_data is null or octet_length(p_data) = 0
       or p_ttl_secs is null or p_ttl_secs < 60 or p_ttl_secs > 30 * 86400
       or p_max_opens is null or p_max_opens not between 1 and 10 then
        return query select 'malformed'::text, null::integer;
        return;
    end if;
    if octet_length(p_data) > 16384 then
        return query select 'too_large'::text, null::integer;
        return;
    end if;
    v_retry := onepass_mailbox._hit(
        extensions.digest('onepass/link'::bytea || p_ip_key, 'sha256'), interval '1 day', 20);
    if v_retry is not null then
        return query select 'rate_limited'::text, v_retry;
        return;
    end if;

    perform set_config('onepass.link', encode(p_id, 'hex'), true);
    insert into onepass_mailbox.link_shares (link_id, owner_hash, data, expires_at, max_opens)
    values (p_id, p_owner_hash, p_data, now() + make_interval(secs => p_ttl_secs), p_max_opens)
    on conflict (link_id) do nothing;
    get diagnostics v_rows = row_count;
    perform set_config('onepass.link', '', true);
    if v_rows = 0 then
        return query select 'conflict'::text, null::integer;
        return;
    end if;
    return query select 'ok'::text, null::integer;
end
$$;

-- POST /v1/links/{id}/open. Counts one open and returns the bytes in the
-- same row lock; the last allowed open deletes them.
create function onepass_mailbox.link_open(p_id bytea, p_ip_key bytea)
returns table (status text, retry_after integer, data bytea, opens smallint, max_opens smallint)
language plpgsql
security definer
set search_path = ''
as $$
#variable_conflict use_column
declare
    v_retry integer;
    v_data bytea;
    v_opens smallint;
    v_max smallint;
begin
    v_retry := onepass_mailbox._link_enter(p_ip_key);
    if v_retry is not null then
        return query select 'rate_limited'::text, v_retry, null::bytea, null::smallint, null::smallint;
        return;
    end if;
    if p_id is null or length(p_id) <> 16 then
        return query select 'malformed'::text, null::integer, null::bytea, null::smallint, null::smallint;
        return;
    end if;
    perform set_config('onepass.link', encode(p_id, 'hex'), true);
    update onepass_mailbox.link_shares l
    set opens = l.opens + 1
    where l.link_id = p_id
      and l.data is not null
      and l.revoked_at is null
      and l.expires_at > now()
      and l.opens < l.max_opens
    returning l.data, l.opens, l.max_opens into v_data, v_opens, v_max;
    perform onepass_mailbox._link_close_if_dead(p_id);
    perform set_config('onepass.link', '', true);
    if v_data is null then
        return query select 'not_found'::text, null::integer, null::bytea, null::smallint, null::smallint;
        return;
    end if;
    return query select 'ok'::text, null::integer, v_data, v_opens, v_max;
end
$$;

-- POST /v1/links/{id}/status.
create function onepass_mailbox.link_status(p_id bytea, p_owner_token bytea, p_ip_key bytea)
returns table (status text, retry_after integer, opens smallint, max_opens smallint,
               expires_at timestamptz, state text)
language plpgsql
security definer
set search_path = ''
as $$
#variable_conflict use_column
declare
    v_retry integer;
    v_row onepass_mailbox.link_shares;
    v_state text;
begin
    v_retry := onepass_mailbox._link_enter(p_ip_key);
    if v_retry is not null then
        return query select 'rate_limited'::text, v_retry, null::smallint, null::smallint, null::timestamptz, null::text;
        return;
    end if;
    if p_id is null or length(p_id) <> 16 or p_owner_token is null or length(p_owner_token) <> 32 then
        return query select 'malformed'::text, null::integer, null::smallint, null::smallint, null::timestamptz, null::text;
        return;
    end if;
    perform set_config('onepass.link', encode(p_id, 'hex'), true);
    perform onepass_mailbox._link_close_if_dead(p_id);
    select * into v_row from onepass_mailbox.link_shares l
    where l.link_id = p_id and l.owner_hash = extensions.digest(p_owner_token, 'sha256');
    perform set_config('onepass.link', '', true);
    if v_row.link_id is null then
        return query select 'not_found'::text, null::integer, null::smallint, null::smallint, null::timestamptz, null::text;
        return;
    end if;
    v_state := case
        when v_row.revoked_at is not null then 'revoked'
        when v_row.opens >= v_row.max_opens then 'used_up'
        when v_row.expires_at <= now() then 'expired'
        else 'active' end;
    return query select 'ok'::text, null::integer, v_row.opens, v_row.max_opens, v_row.expires_at, v_state;
end
$$;

-- POST /v1/links/{id}/revoke. Deletes the bytes at once.
create function onepass_mailbox.link_revoke(p_id bytea, p_owner_token bytea, p_ip_key bytea)
returns table (status text, retry_after integer)
language plpgsql
security definer
set search_path = ''
as $$
#variable_conflict use_column
declare
    v_retry integer;
    v_rows bigint;
begin
    v_retry := onepass_mailbox._link_enter(p_ip_key);
    if v_retry is not null then
        return query select 'rate_limited'::text, v_retry;
        return;
    end if;
    if p_id is null or length(p_id) <> 16 or p_owner_token is null or length(p_owner_token) <> 32 then
        return query select 'malformed'::text, null::integer;
        return;
    end if;
    perform set_config('onepass.link', encode(p_id, 'hex'), true);
    update onepass_mailbox.link_shares l
    set revoked_at = coalesce(l.revoked_at, now()), data = null, closed_at = coalesce(l.closed_at, now())
    where l.link_id = p_id and l.owner_hash = extensions.digest(p_owner_token, 'sha256');
    get diagnostics v_rows = row_count;
    perform set_config('onepass.link', '', true);
    if v_rows = 0 then
        return query select 'not_found'::text, null::integer;
        return;
    end if;
    return query select 'ok'::text, null::integer;
end
$$;

-- ----------------------------------------------------------- maintenance

-- Kept apart from maintenance() (three migrations chain it): its own
-- pg_cron job below. Deletes the bytes of expired links, then rows closed
-- more than 7 days ago.
create function onepass_mailbox.link_maintenance(p_now timestamptz default now())
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
    perform set_config('onepass.maintenance', 'on', true);
    if not onepass_mailbox.in_maintenance() then
        raise exception 'link maintenance runs as postgres or the janitor';
    end if;
    update onepass_mailbox.link_shares
    set data = null, closed_at = coalesce(closed_at, p_now)
    where expires_at <= p_now and (data is not null or closed_at is null);
    delete from onepass_mailbox.link_shares
    where closed_at is not null and closed_at <= p_now - interval '7 days';
    perform set_config('onepass.maintenance', '', true);
end
$$;

reset role;

-- ------------------------------------------------------------- grants

revoke all on function onepass_mailbox.current_link() from public;
revoke all on function onepass_mailbox._link_enter(bytea) from public, anon, authenticated, service_role;
revoke all on function onepass_mailbox._link_close_if_dead(bytea) from public, anon, authenticated, service_role;
revoke all on function onepass_mailbox.link_put(bytea, bytea, bytea, integer, smallint, bytea) from public, anon, authenticated, service_role;
revoke all on function onepass_mailbox.link_open(bytea, bytea) from public, anon, authenticated, service_role;
revoke all on function onepass_mailbox.link_status(bytea, bytea, bytea) from public, anon, authenticated, service_role;
revoke all on function onepass_mailbox.link_revoke(bytea, bytea, bytea) from public, anon, authenticated, service_role;
revoke all on function onepass_mailbox.link_maintenance(timestamptz) from public, anon, authenticated, service_role;
grant execute on function
    onepass_mailbox.link_put(bytea, bytea, bytea, integer, smallint, bytea),
    onepass_mailbox.link_open(bytea, bytea),
    onepass_mailbox.link_status(bytea, bytea, bytea),
    onepass_mailbox.link_revoke(bytea, bytea, bytea)
to onepass_mailbox_api;

-- ------------------------------------------------------------- schedule

do $$
begin
    if to_regprocedure('cron.schedule(text,text,text)') is null then
        raise warning 'pg_cron is not installed: schedule onepass_mailbox.link_maintenance() every minute by other means';
        return;
    end if;
    perform cron.schedule('onepass-mailbox-link-shares', '* * * * *', 'select onepass_mailbox.link_maintenance()');
end
$$;
