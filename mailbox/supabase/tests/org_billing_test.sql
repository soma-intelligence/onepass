-- Cléon Business billing (OP-34): the checkout record, the invite link, the
-- seat count, the subscription state and the privileges. Starts as the
-- harness superuser, inside a transaction the harness rolls back; the org
-- creation runs as onepass_mailbox_api, billing_* as onepass_mailbox_billing.

create temporary table ob_mbx (name text primary key, id bytea) on commit drop;
create temporary sequence ob_n start 950000;
grant all on ob_mbx to public;
grant usage on sequence ob_n to public;

-- Invite code text of the checkout `n`: inv- and 64 lowercase hex.
create function onepass_test.ob_code(n text) returns text language sql immutable security definer set search_path = onepass_test, pg_catalog as $$
    select 'inv-' || encode(extensions.digest('ob-code/' || n, 'sha256'), 'hex')
$$;
create function onepass_test.ob_hash(n text) returns bytea language sql immutable security definer set search_path = onepass_test, pg_catalog as $$
    select extensions.digest(convert_to(onepass_test.ob_code(n), 'UTF8'), 'sha256')
$$;
create function onepass_test.ob_pk(n text) returns bytea language sql immutable security definer set search_path = onepass_test, pg_catalog as $$
    select extensions.digest('ob-key/' || n, 'sha256')
$$;
create function onepass_test.ob_cid(n text) returns bytea language sql immutable security definer set search_path = onepass_test, pg_catalog as $$
    select substring(extensions.digest('onepass/mailbox-credential-id/v1'::bytea || onepass_test.ob_pk(n), 'sha256') from 1 for 16)
$$;
create function onepass_test.ob_nonce() returns bytea language sql volatile as $$ select onepass_test.nonce(nextval('ob_n')) $$;
-- The checkout `n` as billing_record_checkout records it.
create function onepass_test.ob_checkout(n text, status text default 'active') returns void language sql volatile as $$
    select onepass_mailbox.billing_record_checkout(
        'cs_' || n, 'cus_' || n, 'sub_' || n, status, 5, now() + interval '1 year',
        onepass_test.ob_hash(n), '\xdeadbeef')
$$;
-- The buyer's device creates the org mailbox with the code of checkout `n`.
create function onepass_test.ob_create(n text) returns text language plpgsql volatile as $$
declare
    r record;
begin
    select * into r from onepass_mailbox.api_create_mailbox(
        onepass_test.ob_pk(n || '-creator'), onepass_test.ob_nonce(), now(),
        convert_to(onepass_test.ob_code(n), 'UTF8'), '\x',
        decode(md5('ob/' || n) || md5('ob/' || n || '/'), 'hex'), true);
    if r.status = 'ok' then
        insert into ob_mbx values (n, r.mailbox_id);
    end if;
    return r.status;
end
$$;
-- A credential on the org mailbox of checkout `n`, granted by its creator
-- (or enrolled when granted is false).
create function onepass_test.ob_cred(n text, k text, rl integer, lbl text, age interval, granted boolean default true)
returns void language sql volatile as $$
    insert into onepass_mailbox.credentials (id, mailbox_id, public_key, label, role, granted_by, enrolled_by, created_at)
    values (onepass_test.ob_cid(k), (select id from ob_mbx where name = n), onepass_test.ob_pk(k), convert_to(lbl, 'UTF8'),
            rl::smallint,
            case when granted then onepass_test.ob_cid(n || '-creator') end,
            case when not granted then onepass_test.ob_cid(n || '-creator') end,
            now() - age)
$$;
grant execute on all functions in schema onepass_test to public;

-- Checkout: an org invite of 1 use and 30 days, and the billing row.
select onepass_test.ob_checkout('a');
select onepass_test.ok(
    (select plan = 'org' and uses_left = 1 and expires_at = now() + interval '30 days'
     from onepass_mailbox.invites where token_hash = onepass_test.ob_hash('a'))
    and (select status = 'active' and seats_billed = 5 and invite_sealed = '\xdeadbeef' and org_mailbox is null
                and stripe_customer = 'cus_a' and stripe_subscription = 'sub_a'
         from onepass_mailbox.org_billing where checkout_session = 'cs_a'),
    'record_checkout_mints_org_invite');

-- The same session again does nothing.
select onepass_test.ob_checkout('a');
select onepass_mailbox.billing_record_checkout(
    'cs_a', 'cus_a', 'sub_a', 'active', 5, now(), onepass_test.ob_hash('a-other'), '\x01');
select onepass_test.ok(
    (select count(*) = 1 from onepass_mailbox.org_billing where checkout_session = 'cs_a')
    and (select count(*) = 1 from onepass_mailbox.invites where plan = 'org')
    and not exists (select 1 from onepass_mailbox.invites where token_hash = onepass_test.ob_hash('a-other')),
    'record_checkout_idempotent');

-- Creating the org with the code links it and erases the sealed code.
select onepass_test.ob_checkout('b');
select onepass_test.ob_checkout('c');
set local role onepass_mailbox_api;
select onepass_test.ok(onepass_test.ob_create('a') = 'ok', 'create_org_with_billing_invite');
reset role;
select onepass_test.ok(
    (select org_mailbox = (select id from ob_mbx where name = 'a') and invite_sealed is null
     from onepass_mailbox.org_billing where checkout_session = 'cs_a')
    and (select state = 'created' and invite_sealed is null from onepass_mailbox.billing_claim('cs_a')),
    'create_links_org');

-- Another org invite (hosted-admin.sh style) links nothing, and the pending
-- checkouts stay as they were.
insert into onepass_mailbox.invites (token_hash, plan, uses_left, expires_at)
values (extensions.digest(convert_to('inv-' || repeat('ab', 32), 'UTF8'), 'sha256'), 'org', 1, now() + interval '1 day');
set local role onepass_mailbox_api;
select onepass_test.ok(
    (select status from onepass_mailbox.api_create_mailbox(
        onepass_test.ob_pk('other'), onepass_test.ob_nonce(), now(),
        convert_to('inv-' || repeat('ab', 32), 'UTF8'), '\x', decode(md5('ob/other') || md5('ob/other/'), 'hex'), true)) = 'ok',
    'create_org_with_other_invite');
reset role;
select onepass_test.ok(
    (select count(*) = 2 and bool_and(org_mailbox is null and invite_sealed = '\xdeadbeef')
     from onepass_mailbox.org_billing where checkout_session in ('cs_b', 'cs_c'))
    and (select count(*) = 1 from onepass_mailbox.org_billing where org_mailbox is not null),
    'create_other_invite_not_linked');

-- A plan that is not org never links, even with a matching hash.
insert into onepass_mailbox.plans (plan, max_bytes, max_records, max_credentials, req_per_min, max_commit_ops,
                                   max_children_shared, max_children_contact)
select 'ob_other', max_bytes, max_records, max_credentials, req_per_min, max_commit_ops, max_children_shared, max_children_contact
from onepass_mailbox.plans where plan = 'org';
update onepass_mailbox.invites set plan = 'ob_other' where token_hash = onepass_test.ob_hash('b');
set local role onepass_mailbox_api;
select onepass_test.ok(onepass_test.ob_create('b') = 'ok', 'create_with_non_org_plan_invite');
reset role;
select onepass_test.ok(
    (select org_mailbox is null and invite_sealed = '\xdeadbeef' from onepass_mailbox.org_billing where checkout_session = 'cs_b'),
    'create_non_org_plan_not_linked');
update onepass_mailbox.invites set plan = 'org' where token_hash = onepass_test.ob_hash('b');

-- Seat count: the creator alone is 1.
select onepass_test.ok(onepass_mailbox.org_seat_count((select id from ob_mbx where name = 'a')) = 1, 'seat_count_creator_alone');
select onepass_test.ob_cred('a', 'm2', 2, 'org-member', interval '1 day');
select onepass_test.ok(onepass_mailbox.org_seat_count((select id from ob_mbx where name = 'a')) = 2, 'seat_count_active_member');
select onepass_test.ob_cred('a', 'm3', 3, 'org-member', interval '1 day');
select onepass_test.ok(onepass_mailbox.org_seat_count((select id from ob_mbx where name = 'a')) = 3, 'seat_count_manager');
select onepass_test.ob_cred('a', 'm1', 1, 'org-member', interval '1 day');
select onepass_test.ok(onepass_mailbox.org_seat_count((select id from ob_mbx where name = 'a')) = 3, 'seat_count_suspended_not_counted');
select onepass_test.ob_cred('a', 'mr', 2, 'org-member', interval '1 day');
update onepass_mailbox.credentials set revoked_at = now() where id = onepass_test.ob_cid('mr');
select onepass_test.ok(onepass_mailbox.org_seat_count((select id from ob_mbx where name = 'a')) = 3, 'seat_count_revoked_not_counted');
select onepass_test.ob_cred('a', 'i2', 2, 'org-invite', interval '2 days');
select onepass_test.ok(onepass_mailbox.org_seat_count((select id from ob_mbx where name = 'a')) = 3, 'seat_count_recent_invite_link_not_counted');
select onepass_test.ob_cred('a', 'i9', 2, 'org-invite', interval '9 days');
select onepass_test.ok(onepass_mailbox.org_seat_count((select id from ob_mbx where name = 'a')) = 4, 'seat_count_old_invite_link_counted');
select onepass_test.ob_cred('a', 'dev', 3, 'device', interval '9 days', false);
select onepass_test.ok(onepass_mailbox.org_seat_count((select id from ob_mbx where name = 'a')) = 4, 'seat_count_enrolled_key_not_counted');
select onepass_test.ok(
    (select current_setting('onepass.mailbox', true) in ('', null)),
    'seat_count_clears_the_mailbox_setting');
-- seat_count_rules: an organisation with no granted key is 1.
select onepass_test.ok(
    onepass_mailbox.org_seat_count(decode(repeat('00', 16), 'hex')) = 1,
    'seat_count_rules');

-- Seat jobs: created and not canceled organisations only.
select onepass_test.ok(
    (select count(*) = 1 and bool_and(subscription = 'sub_a' and seats_billed = 5 and seats_now = 4)
     from onepass_mailbox.billing_seat_jobs()),
    'seat_jobs_created_orgs_only');
select onepass_mailbox.billing_set_seats('sub_a', 4);
select onepass_test.ok(
    (select seats_billed = 4 from onepass_mailbox.org_billing where checkout_session = 'cs_a'),
    'set_seats_updates_billed');
select onepass_mailbox.billing_apply_subscription('sub_a', 'canceled', 4, now(), now());
select onepass_test.ok(
    (select count(*) = 0 from onepass_mailbox.billing_seat_jobs()),
    'seat_jobs_skip_canceled');

-- Subscription state: canceled gives 14 days of grace, active clears it.
create temporary table ob_r (k text primary key, v boolean) on commit drop;
grant all on ob_r to public;
insert into ob_r values ('canceled', onepass_mailbox.billing_apply_subscription('sub_b', 'canceled', 5, now(), timestamptz '2026-12-01 10:00+00'));
select onepass_test.ok(
    (select v from ob_r where k = 'canceled')
    and (select status = 'canceled' and grace_until = timestamptz '2026-12-15 10:00+00'
         from onepass_mailbox.org_billing where checkout_session = 'cs_b'),
    'apply_subscription_canceled_grace');
insert into ob_r values ('active', onepass_mailbox.billing_apply_subscription('sub_b', 'active', 7, now() + interval '1 year', null));
select onepass_test.ok(
    (select v from ob_r where k = 'active')
    and (select status = 'active' and grace_until is null and seats_billed = 7
         from onepass_mailbox.org_billing where checkout_session = 'cs_b'),
    'apply_subscription_active_clears_grace');
select onepass_test.ok(
    onepass_mailbox.billing_apply_subscription('sub_unknown', 'active', 1, now(), null) = false,
    'apply_subscription_unknown_is_false');

-- Standing: the org mailbox's state, nothing for an org without billing.
select onepass_test.ok(
    (select status = 'canceled' and grace_until is not null from onepass_mailbox.billing_standing((select id from ob_mbx where name = 'a')))
    and (select count(*) = 0 from onepass_mailbox.billing_standing(decode(repeat('00', 16), 'hex'))),
    'standing_rows');

-- Events.
select onepass_test.ok(
    onepass_mailbox.billing_event_seen('evt_1') = false and onepass_mailbox.billing_event_seen('evt_1') = true
    and onepass_mailbox.billing_event_seen('evt_2') = false,
    'event_seen_once');
-- Separate statements: billing_event_known is stable, it sees the snapshot of
-- its statement.
select onepass_test.ok(
    onepass_mailbox.billing_event_known('evt_k') = false and onepass_mailbox.billing_event_known('evt_k') = false,
    'event_known_does_not_insert');
select onepass_test.ok(onepass_mailbox.billing_event_seen('evt_k') = false, 'event_known_then_seen');
select onepass_test.ok(onepass_mailbox.billing_event_known('evt_k') = true, 'event_known_after_seen');

-- Claim states.
select onepass_test.ok(
    (select state = 'pending' and invite_sealed is null from onepass_mailbox.billing_claim('cs_nope'))
    and (select state = 'ready' and invite_sealed = '\xdeadbeef' from onepass_mailbox.billing_claim('cs_c')),
    'claim_pending_and_ready');
update onepass_mailbox.invites set expires_at = now() - interval '1 second' where token_hash = onepass_test.ob_hash('c');
select onepass_test.ok(
    (select state = 'expired' and invite_sealed is null from onepass_mailbox.billing_claim('cs_c')),
    'claim_expired');
select onepass_test.ok(
    (select current_setting('onepass.invite', true) in ('', null)),
    'claim_clears_the_invite_setting');

-- Purge: events over 30 days and the sealed code of an old checkout.
update onepass_mailbox.stripe_events set received_at = now() - interval '31 days' where id = 'evt_1';
update onepass_mailbox.org_billing set created_at = now() - interval '31 days' where checkout_session = 'cs_c';
select onepass_mailbox.billing_purge();
select onepass_test.ok(
    not exists (select 1 from onepass_mailbox.stripe_events where id = 'evt_1')
    and exists (select 1 from onepass_mailbox.stripe_events where id = 'evt_2')
    and (select invite_sealed is null from onepass_mailbox.org_billing where checkout_session = 'cs_c'),
    'purge_old_events_and_sealed_codes');
select onepass_test.ok(
    exists (select 1 from cron.job where jobname = 'onepass-billing-purge' and command like '%billing_purge%'),
    'purge_is_scheduled');

-- Privileges: the billing role runs the entry points and reads nothing;
-- no other role reads the tables or runs a billing function.
set local role onepass_mailbox_billing;
select onepass_test.ok(onepass_mailbox.billing_event_seen('evt_3') = false, 'billing_role_runs_entry_points');
select onepass_test.ok(onepass_mailbox.billing_event_known('evt_3') = true, 'billing_role_runs_event_known');
select onepass_test.throws($$select * from onepass_mailbox.org_billing$$, '42501', 'billing_role_cannot_read_org_billing');
select onepass_test.throws($$select * from onepass_mailbox.stripe_events$$, '42501', 'billing_role_cannot_read_stripe_events');
select onepass_test.throws($$select onepass_mailbox.org_seat_count('\x00112233445566778899aabbccddeeff')$$, '42501', 'billing_role_cannot_run_seat_count');
select onepass_test.throws($$select onepass_mailbox.billing_purge()$$, '42501', 'billing_role_cannot_run_purge');
reset role;
do $$
declare
    r text;
begin
    foreach r in array array['onepass_mailbox_api', 'anon', 'authenticated'] loop
        execute format('set local role %I', r);
        perform onepass_test.throws($t$select * from onepass_mailbox.org_billing$t$, '42501', r || '_cannot_read_org_billing');
        perform onepass_test.throws($t$select * from onepass_mailbox.stripe_events$t$, '42501', r || '_cannot_read_stripe_events');
        perform onepass_test.throws($t$select onepass_mailbox.billing_event_seen('x')$t$, '42501', r || '_cannot_run_billing_event_seen');
        perform onepass_test.throws($t$select onepass_mailbox.billing_event_known('x')$t$, '42501', r || '_cannot_run_billing_event_known');
        perform onepass_test.throws($t$select * from onepass_mailbox.billing_claim('cs_a')$t$, '42501', r || '_cannot_run_billing_claim');
        perform onepass_test.throws($t$select * from onepass_mailbox.billing_seat_jobs()$t$, '42501', r || '_cannot_run_billing_seat_jobs');
        reset role;
    end loop;
end
$$;
select onepass_test.ok(
    not exists (select 1 from pg_proc p
                where p.pronamespace = 'onepass_mailbox'::regnamespace and p.proname like 'billing\_%'
                  and (has_function_privilege('onepass_mailbox_api', p.oid, 'execute')
                       or has_function_privilege('anon', p.oid, 'execute')
                       or has_function_privilege('authenticated', p.oid, 'execute')
                       or has_function_privilege('service_role', p.oid, 'execute')
                       or has_function_privilege('onepass_mailbox_janitor', p.oid, 'execute'))),
    'billing_privileges');
