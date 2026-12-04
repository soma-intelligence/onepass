-- Cléon Business E5a: the org SSO configuration, sessions and the gate
-- (migration 20261204150000). Starts as the harness superuser, inside a
-- transaction the harness rolls back; calls under test run as
-- onepass_mailbox_api. now() is fixed for the whole transaction.
--
-- Contract: a manager of an org account mailbox sets the configuration
-- (api_org_sso_set), any credential reads it (api_org_sso_get, 'absent'
-- before), the edge opens a session for the caller once it verified a
-- token (api_org_sso_session), a manager gates a member credential
-- (api_org_sso_gate). A gated credential without a live session gets
-- forbidden on every route while session_hours > 0; managers are never
-- gated; link credentials are never touched.

create temporary table os_keys (name text primary key, pk bytea not null, cid bytea not null) on commit drop;
create temporary table os_mbx (name text primary key, id bytea) on commit drop;
create temporary sequence os_n start 950000;
grant all on os_keys, os_mbx to public;
grant usage on sequence os_n to public;

insert into os_keys (name, pk, cid)
select n, pk, substring(extensions.digest('onepass/mailbox-credential-id/v1'::bytea || pk, 'sha256') from 1 for 16)
from (select n, extensions.digest('onepass-org-sso-test-key/' || n, 'sha256') as pk
      from unnest(array['o', 'om', 'm', 'w', 'a']) as n) k;

create function onepass_test.os_pk(text) returns bytea language sql stable as $$ select pk from os_keys where name = $1 $$;
create function onepass_test.os_cid(text) returns bytea language sql stable as $$ select cid from os_keys where name = $1 $$;
create function onepass_test.os_mbx(text) returns bytea language sql stable as $$ select id from os_mbx where name = $1 $$;
create function onepass_test.os_n() returns bytea language sql volatile as $$ select onepass_test.nonce(nextval('os_n')) $$;
create function onepass_test.os_open(name text, key text, invite bytea) returns text language plpgsql volatile as $$
declare
    r record;
begin
    select * into r from onepass_mailbox.api_create_mailbox(
        onepass_test.os_pk(key), onepass_test.os_n(), now(), invite, '\x',
        decode(md5('org-sso/' || name) || md5('org-sso/' || name || '/'), 'hex'), true);
    if r.status = 'ok' then
        insert into os_mbx values (name, r.mailbox_id);
    end if;
    return r.status;
end
$$;
create function onepass_test.os_grant(cred text, mbx text, key text, role integer) returns text language sql volatile as $$
    select g.status from onepass_mailbox.api_grant_credential(
        onepass_test.os_cid(cred), onepass_test.os_n(), now(), onepass_test.os_mbx(mbx), onepass_test.os_pk(key),
        role::smallint, null, '\x') g
$$;
create function onepass_test.os_set(cred text, mbx text, provider text, issuer text, hours integer)
returns text language sql volatile as $$
    select s.status from onepass_mailbox.api_org_sso_set(
        onepass_test.os_cid(cred), onepass_test.os_n(), now(), onepass_test.os_mbx(mbx), '\x0102'::bytea,
        provider, '', issuer, 'client-1', array['acme.com'], hours::smallint) s
$$;
create function onepass_test.os_get(cred text, mbx text) returns text language sql volatile as $$
    select g.status from onepass_mailbox.api_org_sso_get(
        onepass_test.os_cid(cred), onepass_test.os_n(), now(), onepass_test.os_mbx(mbx)) g
$$;
create function onepass_test.os_session(cred text, mbx text) returns text language sql volatile as $$
    select s.status from onepass_mailbox.api_org_sso_session(
        onepass_test.os_cid(cred), onepass_test.os_n(), now(), onepass_test.os_mbx(mbx), 'sub-1', 'alice@acme.com') s
$$;
create function onepass_test.os_gate(cred text, mbx text, target text, gated boolean) returns text language sql volatile as $$
    select g.status from onepass_mailbox.api_org_sso_gate(
        onepass_test.os_cid(cred), onepass_test.os_n(), now(), onepass_test.os_mbx(mbx), onepass_test.os_cid(target), gated) g
$$;
create function onepass_test.os_info(cred text, mbx text) returns text language sql volatile as $$
    select i.status from onepass_mailbox.api_mailbox_info(
        onepass_test.os_cid(cred), onepass_test.os_n(), now(), onepass_test.os_mbx(mbx)) i
$$;
grant execute on all functions in schema onepass_test to public;

-- Fixtures: org mailbox O (o creator; om manage, m read, w write), an
-- account mailbox A on open signup (not an org).
insert into onepass_mailbox.invites (token_hash, plan, uses_left, expires_at)
values (extensions.digest('os-org-invite', 'sha256'), 'org', 1, now() + interval '1 day');
set local role onepass_mailbox_api;
select onepass_test.ok(
    onepass_test.os_open('O', 'o', convert_to('os-org-invite', 'UTF8')) = 'ok'
    and onepass_test.os_open('A', 'a', null) = 'ok'
    and onepass_test.os_grant('o', 'O', 'om', 3) = 'ok'
    and onepass_test.os_grant('o', 'O', 'm', 1) = 'ok'
    and onepass_test.os_grant('o', 'O', 'w', 2) = 'ok',
    'org_sso_fixtures');

-- Absent before anything is set.
select onepass_test.ok(onepass_test.os_get('m', 'O') = 'absent', 'org_sso_absent_before_set');

-- A manager sets it; anyone in the mailbox reads it back.
select onepass_test.ok(onepass_test.os_set('om', 'O', 'okta', 'https://acme.okta.com', 12) = 'ok', 'org_sso_set_by_manager');
select onepass_test.ok(
    (select g.status = 'ok' and g.signed = '\x0102'::bytea and g.provider = 'okta' and g.issuer = 'https://acme.okta.com'
            and g.client_id = 'client-1' and g.domains = array['acme.com'] and g.session_hours = 12
     from onepass_mailbox.api_org_sso_get(onepass_test.os_cid('m'), onepass_test.os_n(), now(), onepass_test.os_mbx('O')) g),
    'org_sso_read_back');

-- Refusals.
select onepass_test.ok(onepass_test.os_set('m', 'O', 'okta', 'https://acme.okta.com', 12) = 'forbidden', 'org_sso_set_read_role_forbidden');
select onepass_test.ok(onepass_test.os_set('w', 'O', 'okta', 'https://acme.okta.com', 12) = 'forbidden', 'org_sso_set_write_role_forbidden');
select onepass_test.ok(onepass_test.os_set('a', 'A', 'okta', 'https://acme.okta.com', 12) = 'forbidden', 'org_sso_set_not_an_org');
select onepass_test.ok(onepass_test.os_set('o', 'O', 'saml', 'https://acme.okta.com', 12) = 'malformed', 'org_sso_bad_provider');
select onepass_test.ok(onepass_test.os_set('o', 'O', 'okta', 'http://acme.okta.com', 12) = 'malformed', 'org_sso_http_issuer');
select onepass_test.ok(onepass_test.os_set('o', 'O', 'okta', 'https://acme.okta.com/?x', 12) = 'malformed', 'org_sso_issuer_query');
select onepass_test.ok(onepass_test.os_set('o', 'O', 'okta', 'https://acme.okta.com', 169) = 'malformed', 'org_sso_hours_cap');

-- Not gated: a member reads without a session.
select onepass_test.ok(onepass_test.os_info('m', 'O') = 'ok', 'org_sso_ungated_member_reads');

-- Gating: only a manager, never on a manager, never on another mailbox's key.
select onepass_test.ok(onepass_test.os_gate('m', 'O', 'w', true) = 'forbidden', 'org_sso_gate_needs_manager');
select onepass_test.ok(onepass_test.os_gate('o', 'O', 'om', true) = 'forbidden', 'org_sso_manager_never_gated');
select onepass_test.ok(onepass_test.os_gate('o', 'O', 'a', true) = 'not_found', 'org_sso_gate_other_mailbox_key');
select onepass_test.ok(onepass_test.os_gate('o', 'O', 'm', true) = 'ok', 'org_sso_gate_member');

-- Gated without a session: every route answers forbidden (raised).
select onepass_test.raises($$select onepass_test.os_info('m', 'O')$$, 'OP403', 'forbidden', 'org_sso_gated_member_refused');
-- The configuration stays readable: the member needs it to sign in.
select onepass_test.ok(onepass_test.os_get('m', 'O') = 'ok', 'org_sso_gated_member_reads_config');
-- The lookup answers for a live credential of the mailbox only.
select onepass_test.ok(
    (select l.issuer = 'https://acme.okta.com' and l.session_hours = 12
     from onepass_mailbox.org_sso_lookup(onepass_test.os_mbx('O'), onepass_test.os_cid('m')) l),
    'org_sso_lookup_member');
select onepass_test.ok(
    not exists (select 1 from onepass_mailbox.org_sso_lookup(onepass_test.os_mbx('O'), onepass_test.os_cid('a'))),
    'org_sso_lookup_foreign_credential');
select onepass_test.ok(
    not exists (select 1 from onepass_mailbox.org_sso_lookup(onepass_test.os_mbx('A'), onepass_test.os_cid('a'))),
    'org_sso_lookup_no_config');
-- The manager is untouched.
select onepass_test.ok(onepass_test.os_info('om', 'O') = 'ok', 'org_sso_manager_reads');

-- The session route is exempt; then the member reads.
select onepass_test.ok(onepass_test.os_session('m', 'O') = 'ok', 'org_sso_session_opened');
select onepass_test.ok(onepass_test.os_info('m', 'O') = 'ok', 'org_sso_member_reads_with_session');
reset role;
select onepass_test.ok(
    (select expires_at = now() + interval '12 hours' and subject = 'sub-1' and email = 'alice@acme.com'
     from onepass_mailbox.org_sso_sessions
     where mailbox_id = onepass_test.os_mbx('O') and credential_id = onepass_test.os_cid('m')),
    'org_sso_session_row');

-- An expired session gates again.
set local onepass.maintenance = 'on';
update onepass_mailbox.org_sso_sessions set expires_at = now() - interval '1 second'
where credential_id = onepass_test.os_cid('m');
set local onepass.maintenance = '';
set local role onepass_mailbox_api;
select onepass_test.raises($$select onepass_test.os_info('m', 'O')$$, 'OP403', 'forbidden', 'org_sso_expired_session_refused');

-- session_hours 0 turns the gate off, and sessions cannot be opened.
select onepass_test.ok(onepass_test.os_set('o', 'O', 'okta', 'https://acme.okta.com', 0) = 'ok', 'org_sso_hours_zero_set');
select onepass_test.ok(onepass_test.os_info('m', 'O') = 'ok', 'org_sso_hours_zero_no_gate');
select onepass_test.ok(onepass_test.os_session('m', 'O') = 'forbidden', 'org_sso_hours_zero_no_session');

-- Ungating.
select onepass_test.ok(onepass_test.os_set('o', 'O', 'okta', 'https://acme.okta.com', 12) = 'ok', 'org_sso_hours_back');
-- A gated member promoted to manager is no longer gated; ungating a
-- manager is allowed.
select onepass_test.ok(onepass_test.os_gate('o', 'O', 'w', true) = 'ok', 'org_sso_gate_writer');
select onepass_test.raises($$select onepass_test.os_info('w', 'O')$$, 'OP403', 'forbidden', 'org_sso_gated_writer_refused');
reset role;
set local onepass.maintenance = 'on';
update onepass_mailbox.credentials set role = 3 where id = onepass_test.os_cid('w');
set local onepass.maintenance = '';
set local role onepass_mailbox_api;
select onepass_test.ok(onepass_test.os_info('w', 'O') = 'ok', 'org_sso_promoted_manager_not_gated');
select onepass_test.ok(onepass_test.os_gate('o', 'O', 'w', false) = 'ok', 'org_sso_ungate_manager');
select onepass_test.ok(onepass_test.os_gate('om', 'O', 'm', false) = 'ok', 'org_sso_ungate');
select onepass_test.ok(onepass_test.os_info('m', 'O') = 'ok', 'org_sso_ungated_reads_again');
reset role;
