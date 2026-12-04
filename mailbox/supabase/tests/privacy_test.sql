-- Privacy service schema (OP-19): address cap, rate counters, revocation cancels the queue
-- and blocks sends, cleanup drops sealed profiles, and the API role reaches nothing else.

set local role onepass_privacy_api;

insert into onepass_privacy.clients (key_id, public_key)
    values ('\x00000000000000000000000000000001', decode(repeat('11', 32), 'hex'));

do $$
begin
    for i in 1..5 loop
        insert into onepass_privacy.emails (key_id, email_hmac, email_sealed)
        values ('\x00000000000000000000000000000001', decode(lpad(to_hex(i), 64, '0'), 'hex'), '\x00');
    end loop;
    raise notice 'ok privacy_five_addresses_fit';
end
$$;

select onepass_test.throws(
    $$insert into onepass_privacy.emails (key_id, email_hmac, email_sealed)
      values ('\x00000000000000000000000000000001', decode(repeat('ff', 32), 'hex'), '\x00')$$,
    'OP429', 'privacy_sixth_address_refused');

do $$
declare
    w timestamptz := '2026-12-04 10:00:00+00';
    ok boolean;
begin
    for i in 1..8 loop
        select onepass_privacy.take('hibp', w, 8) into ok;
        if not ok then raise exception 'not ok privacy_take_eight (call %)', i; end if;
    end loop;
    raise notice 'ok privacy_take_eight';
    select onepass_privacy.take('hibp', w, 8) into ok;
    perform onepass_test.ok(not ok, 'privacy_take_ninth_refused');
    select onepass_privacy.take('hibp', w + interval '1 minute', 8) into ok;
    perform onepass_test.ok(ok, 'privacy_take_next_window');
end
$$;

insert into onepass_privacy.mandates
    (id, key_id, email_hmac, sealed_profile, mandate_version, text_sha256, signature, starts_at, ends_at)
values ('00000000-0000-0000-0000-0000000000aa', '\x00000000000000000000000000000001',
        decode(lpad('1', 64, '0'), 'hex'), '\x0102', 'mandate_v1', repeat('a', 64),
        decode(repeat('22', 64), 'hex'), '2026-12-04', '2027-12-03');

select onepass_test.throws(
    $$insert into onepass_privacy.mandates
        (key_id, email_hmac, mandate_version, text_sha256, signature, starts_at, ends_at)
      values ('\x00000000000000000000000000000001', decode(lpad('1', 64, '0'), 'hex'), 'mandate_v1',
              repeat('a', 64), decode(repeat('22', 64), 'hex'), '2026-12-04', '2028-12-04')$$,
    '23514', 'privacy_mandate_longer_than_a_year_refused');

insert into onepass_privacy.agent_requests (id, mandate_id, broker_id, broker_name, broker_email, law, language, next_at)
values
    ('00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-0000000000aa', 'acme-com', 'Acme', 'p@acme.com', 'ccpa', 'en', now()),
    ('00000000-0000-0000-0000-000000000002', '00000000-0000-0000-0000-0000000000aa', 'done-com', 'Done', 'p@done.com', 'ccpa', 'en', now());
update onepass_privacy.agent_requests set status = 'completed' where broker_id = 'done-com';

update onepass_privacy.mandates set revoked_at = now() where id = '00000000-0000-0000-0000-0000000000aa';

select onepass_test.ok(
    (select status from onepass_privacy.agent_requests where broker_id = 'acme-com') = 'cancelled',
    'privacy_revoke_cancels_queued');
select onepass_test.ok(
    (select status from onepass_privacy.agent_requests where broker_id = 'done-com') = 'completed',
    'privacy_revoke_keeps_closed');
select onepass_test.ok(
    (select count(*) from onepass_privacy.agent_events where kind = 'cancelled') = 1,
    'privacy_revoke_audited');
select onepass_test.throws(
    $$update onepass_privacy.agent_requests set status = 'sent' where broker_id = 'acme-com'$$,
    'OP403', 'privacy_no_send_after_revoke');

select onepass_privacy.cleanup(now() + interval '31 days');
select onepass_test.ok(
    (select sealed_profile is null and profile_deleted_at is not null
     from onepass_privacy.mandates where id = '00000000-0000-0000-0000-0000000000aa'),
    'privacy_cleanup_drops_sealed_profile');

select onepass_test.throws(
    $$select count(*) from onepass_mailbox.mailboxes$$, '42501', 'privacy_api_cannot_read_mailbox');

reset role;
