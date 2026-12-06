-- App configuration without a session (OP-44): the offer switch
-- `pro_enabled`, read by GET /v1/offer through offer_config() as
-- onepass_mailbox_api, written by an operator in maintenance mode only.

-- A fresh database ships the offer off.
select onepass_test.ok(
    (select value from onepass_mailbox.app_config where key = 'pro_enabled') = 'false',
    'app_config_pro_enabled_starts_false');

set local role onepass_mailbox_api;
select onepass_test.ok(
    (select status = 'ok' and retry_after is null and pro_enabled = false from onepass_mailbox.offer_config()),
    'offer_config_off_by_default');

-- The api role reads the switch only through offer_config(): never the
-- table, never a write, and a preset maintenance setting opens nothing.
select onepass_test.throws($$select * from onepass_mailbox.app_config$$, '42501', 'app_config_not_readable_by_api');
select onepass_test.throws(
    $$update onepass_mailbox.app_config set value = 'true' where key = 'pro_enabled'$$, '42501',
    'app_config_not_writable_by_api');
set local onepass.maintenance = 'on';
select onepass_test.throws(
    $$update onepass_mailbox.app_config set value = 'true' where key = 'pro_enabled'$$, '42501',
    'app_config_session_variable_does_not_write');
select onepass_test.ok(
    (select pro_enabled = false from onepass_mailbox.offer_config()), 'offer_config_still_off_after_api_attempts');
reset onepass.maintenance;
reset role;

-- anon and the other Supabase roles reach neither the table nor the function.
select onepass_test.ok(
    not has_table_privilege('anon', 'onepass_mailbox.app_config', 'select')
    and not has_function_privilege('anon', 'onepass_mailbox.offer_config()', 'execute')
    and not has_function_privilege('authenticated', 'onepass_mailbox.offer_config()', 'execute'),
    'app_config_closed_to_anon');

-- Outside maintenance, even the owner role writes nothing (row level
-- security filters the update out).
set local role onepass_mailbox_owner;
update onepass_mailbox.app_config set value = 'true' where key = 'pro_enabled';
reset role;
select onepass_test.ok(
    (select value from onepass_mailbox.app_config where key = 'pro_enabled') = 'false',
    'app_config_owner_cannot_write_outside_maintenance');

-- The documented switch-on line, as postgres in maintenance mode (run here
-- through the owner role, as on a hosted project where postgres is not a
-- superuser). updated_at moves with the value.
update onepass_mailbox.app_config set updated_at = now() - interval '1 day' where key = 'pro_enabled';
select set_config('onepass.maintenance', 'on', true);
set local role onepass_mailbox_owner;
update onepass_mailbox.app_config set value = 'true' where key = 'pro_enabled';
reset role;
select set_config('onepass.maintenance', '', true);
select onepass_test.ok(
    (select value = 'true' and updated_at > now() - interval '1 minute'
     from onepass_mailbox.app_config where key = 'pro_enabled'),
    'app_config_switch_on_in_maintenance');

set local role onepass_mailbox_api;
select onepass_test.ok((select pro_enabled from onepass_mailbox.offer_config()), 'offer_config_on_after_switch');
reset role;

-- Only 'true' or 'false': a typo is refused instead of reading as off.
select onepass_test.throws(
    $$update onepass_mailbox.app_config set value = 'yes' where key = 'pro_enabled'$$, '23514',
    'app_config_pro_enabled_refuses_other_values');
select onepass_test.throws(
    $$insert into onepass_mailbox.app_config (key, value) values ('Bad Key', 'x')$$, '23514',
    'app_config_key_shape_checked');

-- And off again.
select set_config('onepass.maintenance', 'on', true);
set local role onepass_mailbox_owner;
update onepass_mailbox.app_config set value = 'false' where key = 'pro_enabled';
reset role;
select set_config('onepass.maintenance', '', true);
set local role onepass_mailbox_api;
select onepass_test.ok((select not pro_enabled from onepass_mailbox.offer_config()), 'offer_config_off_after_switch');
reset role;

-- A missing row reads as off, never as an error.
delete from onepass_mailbox.app_config where key = 'pro_enabled';
set local role onepass_mailbox_api;
select onepass_test.ok(
    (select status = 'ok' and pro_enabled = false from onepass_mailbox.offer_config()),
    'offer_config_missing_row_is_off');
reset role;

-- The seed insert is idempotent: running it again keeps an operator's value.
insert into onepass_mailbox.app_config (key, value) values ('pro_enabled', 'true');
insert into onepass_mailbox.app_config (key, value) values ('pro_enabled', 'false') on conflict (key) do nothing;
select onepass_test.ok(
    (select value from onepass_mailbox.app_config where key = 'pro_enabled') = 'true',
    'app_config_seed_insert_is_idempotent');
