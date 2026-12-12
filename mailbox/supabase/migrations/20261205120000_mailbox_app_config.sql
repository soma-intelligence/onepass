-- Cleon mailbox: app configuration read by the apps without a session
-- (OP-44). Shaped like Soma News' somanews.app_config: one row per key, a
-- text value, the time of the last change. The only key today is
-- `pro_enabled`: 'true' turns the paid offer (paywall, plan rows, limits)
-- on in App Store builds, 'false' keeps every feature unlocked for everyone.
-- A fresh database starts with 'false'. Builds from source are never gated,
-- whatever the row says (spec 2026-12-03-cleon-pro-design.md, section 4).
--
-- The apps read it through the mailbox edge function, `GET /v1/offer`
-- (`{"proEnabled":bool}`, cached 60 s), which calls offer_config() below as
-- onepass_mailbox_api. The schema stays closed to the Data API and to anon
-- (privileges_test.sql): an unauthenticated read goes through the edge
-- function, like /v1/config and /v1/locate, never through a policy for anon.
--
-- Switch the offer on (one line, as postgres, maintenance mode like every
-- operator write in this schema):
--
--   begin; select set_config('onepass.maintenance', 'on', true); update onepass_mailbox.app_config set value = 'true' where key = 'pro_enabled'; commit;
--
-- and off again:
--
--   begin; select set_config('onepass.maintenance', 'on', true); update onepass_mailbox.app_config set value = 'false' where key = 'pro_enabled'; commit;
--
-- updated_at follows by trigger. Apps see the change within about two
-- minutes (60 s edge cache, then their next launch or return to the
-- foreground). Turning it off never removes anything in the apps: off reads
-- as the full plan there.

set role onepass_mailbox_owner;

create table if not exists onepass_mailbox.app_config (
    key text primary key check (key ~ '^[a-z][a-z0-9_]{0,63}$'),
    value text not null check (length(value) <= 256),
    updated_at timestamptz not null default now(),
    -- A typo must not read as "off" without anyone noticing: the offer
    -- switch takes exactly 'true' or 'false'.
    constraint app_config_pro_enabled_boolean check (key <> 'pro_enabled' or value in ('true', 'false'))
);

insert into onepass_mailbox.app_config (key, value) values ('pro_enabled', 'false')
on conflict (key) do nothing;

alter table onepass_mailbox.app_config enable row level security;
alter table onepass_mailbox.app_config force row level security;
create policy app_config_read on onepass_mailbox.app_config
    for select to onepass_mailbox_owner
    using (true);
create policy app_config_maintenance on onepass_mailbox.app_config
    for all to onepass_mailbox_owner
    using ((select onepass_mailbox.in_maintenance()))
    with check ((select onepass_mailbox.in_maintenance()));

create function onepass_mailbox._app_config_touch()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
    new.updated_at := now();
    return new;
end
$$;

create trigger app_config_touch
    before update on onepass_mailbox.app_config
    for each row execute function onepass_mailbox._app_config_touch();

-- GET /v1/offer. No argument, no rate limit (the edge caches the answer for
-- 60 s per isolate), no mailbox in scope. A missing row reads as off.
create function onepass_mailbox.offer_config()
returns table (status text, retry_after integer, pro_enabled boolean)
language plpgsql
security definer
set search_path = ''
as $$
begin
    perform onepass_mailbox._enter(null);
    return query
    select 'ok'::text, null::integer, coalesce(
        (select c.value = 'true' from onepass_mailbox.app_config c where c.key = 'pro_enabled'), false);
end
$$;

reset role;

revoke all on onepass_mailbox.app_config from public, anon, authenticated, service_role;
revoke all on function onepass_mailbox._app_config_touch() from public, anon, authenticated, service_role;
revoke all on function onepass_mailbox.offer_config() from public, anon, authenticated, service_role;
grant execute on function onepass_mailbox.offer_config() to onepass_mailbox_api;
