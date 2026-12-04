-- Temporary share links (OP-40, spec 2026-12-04). Starts as the harness
-- superuser, inside a transaction the harness rolls back; calls run as
-- onepass_mailbox_api, state is read back (and the clock simulated by
-- moving expires_at back) as the superuser.

create function onepass_test.lip(name text) returns bytea language sql immutable as $$
    select decode(md5('link' || name) || md5(name || '/link'), 'hex') $$;
create function onepass_test.lid(i integer) returns bytea language sql immutable as $$
    select onepass_test.nonce(3000000 + i) $$;
create function onepass_test.ltok(i integer) returns bytea language sql immutable as $$
    select decode(md5('tok' || i) || md5(i || 'tok'), 'hex') $$;
create function onepass_test.lput(l integer, data bytea, ttl integer default 3600, maxo integer default 2,
                                  ip text default 'ip')
returns text language sql volatile as $$
    select p.status from onepass_mailbox.link_put(
        onepass_test.lid(l), sha256(onepass_test.ltok(l)), data, ttl, maxo::smallint,
        onepass_test.lip(ip)) p $$;
create function onepass_test.lopen(l integer, ip text default 'ip')
returns table (status text, data bytea, opens smallint, max_opens smallint) language sql volatile as $$
    select o.status, o.data, o.opens, o.max_opens
    from onepass_mailbox.link_open(onepass_test.lid(l), onepass_test.lip(ip)) o $$;
create function onepass_test.lstatus(l integer, tok integer default null, ip text default 'ip')
returns table (status text, opens smallint, state text) language sql volatile as $$
    select s.status, s.opens, s.state
    from onepass_mailbox.link_status(onepass_test.lid(l), onepass_test.ltok(coalesce(tok, l)),
                                     onepass_test.lip(ip)) s $$;
create function onepass_test.lrevoke(l integer, tok integer default null, ip text default 'ip')
returns text language sql volatile as $$
    select r.status from onepass_mailbox.link_revoke(onepass_test.lid(l), onepass_test.ltok(coalesce(tok, l)),
                                                     onepass_test.lip(ip)) r $$;
grant execute on all functions in schema onepass_test to public;

set local role onepass_mailbox_api;

select onepass_test.raises(
    $$select * from onepass_mailbox.link_open(onepass_test.lid(1), '\x0102')$$,
    'OP400', 'malformed', 'link_open_with_malformed_ip_key_raises');

-- link_put shapes
select onepass_test.ok(onepass_test.lput(1, '\x0a0b') = 'ok', 'link_put_ok');
select onepass_test.ok(onepass_test.lput(1, '\x0c') = 'conflict', 'link_put_same_id_conflict');
select onepass_test.ok(onepass_test.lput(2, '\x01', 59) = 'malformed', 'link_put_ttl_under_a_minute_refused');
select onepass_test.ok(onepass_test.lput(2, '\x01', 30 * 86400 + 1) = 'malformed', 'link_put_ttl_over_30_days_refused');
select onepass_test.ok(onepass_test.lput(2, '\x01', 3600, 0) = 'malformed', 'link_put_zero_opens_refused');
select onepass_test.ok(onepass_test.lput(2, '\x01', 3600, 11) = 'malformed', 'link_put_eleven_opens_refused');
select onepass_test.ok(onepass_test.lput(2, '') = 'malformed', 'link_put_empty_data_refused');
select onepass_test.ok(
    (select status from onepass_mailbox.link_put('\x0102', sha256('\x00'::bytea), '\x01', 3600,
                                                 1::smallint, onepass_test.lip('ip'))) = 'malformed',
    'link_put_short_id_refused');
select onepass_test.ok(
    (select status from onepass_mailbox.link_put(onepass_test.lid(2), '\x0102', '\x01', 3600,
                                                 1::smallint, onepass_test.lip('ip'))) = 'malformed',
    'link_put_short_owner_hash_refused');
select onepass_test.ok(onepass_test.lput(3, convert_to(repeat('a', 16384), 'UTF8')) = 'ok', 'link_size_cap_exact_ok');
select onepass_test.ok(onepass_test.lput(4, convert_to(repeat('a', 16385), 'UTF8')) = 'too_large', 'link_size_cap_over_refused');

-- link_open counts and burns at the limit (link 1: two opens)
select onepass_test.ok(
    (select status = 'ok' and data = '\x0a0b' and opens = 1 and max_opens = 2 from onepass_test.lopen(1)),
    'link_open_first_counts_one');
select onepass_test.ok(
    (select status = 'ok' and opens = 1 and state = 'active' from onepass_test.lstatus(1)),
    'link_status_active_after_one_open');
select onepass_test.ok(
    (select status = 'ok' and opens = 2 from onepass_test.lopen(1)), 'link_open_second_counts_two');
select onepass_test.ok((select status from onepass_test.lopen(1)) = 'not_found', 'link_open_after_limit_not_found');
select onepass_test.ok(
    (select status = 'ok' and opens = 2 and state = 'used_up' from onepass_test.lstatus(1)),
    'link_status_used_up');
select onepass_test.ok((select status from onepass_test.lopen(99)) = 'not_found', 'link_open_unknown_not_found');
reset role;
select onepass_test.ok(
    (select data is null and closed_at is not null from onepass_mailbox.link_shares where link_id = onepass_test.lid(1)),
    'link_bytes_deleted_at_the_limit');

-- wrong token: same answer as an unknown id
set local role onepass_mailbox_api;
select onepass_test.ok((select status from onepass_test.lstatus(3, 999)) = 'not_found', 'link_status_wrong_token_not_found');
select onepass_test.ok(onepass_test.lrevoke(3, 999) = 'not_found', 'link_revoke_wrong_token_not_found');
select onepass_test.ok(
    (select status = 'ok' and opens = 0 and state = 'active' from onepass_test.lstatus(3)),
    'link_wrong_token_left_the_link_alive');

-- revoke deletes the bytes, is idempotent
select onepass_test.ok(onepass_test.lput(5, '\x05', 3600, 10) = 'ok', 'link_revoke_setup');
select onepass_test.ok(onepass_test.lrevoke(5) = 'ok', 'link_revoke_ok');
select onepass_test.ok(onepass_test.lrevoke(5) = 'ok', 'link_revoke_again_ok');
select onepass_test.ok((select status from onepass_test.lopen(5)) = 'not_found', 'link_revoked_not_openable');
select onepass_test.ok((select state from onepass_test.lstatus(5)) = 'revoked', 'link_status_revoked');
reset role;
select onepass_test.ok(
    (select data is null and revoked_at is not null from onepass_mailbox.link_shares where link_id = onepass_test.lid(5)),
    'link_revoke_deleted_the_bytes');

-- expiry: the deadline passes, the link is dead and says so
set local role onepass_mailbox_api;
select onepass_test.ok(onepass_test.lput(6, '\x06') = 'ok', 'link_expiry_setup');
reset role;
update onepass_mailbox.link_shares set expires_at = now() - interval '1 second' where link_id = onepass_test.lid(6);
set local role onepass_mailbox_api;
select onepass_test.ok((select status from onepass_test.lopen(6)) = 'not_found', 'link_expired_not_openable');
select onepass_test.ok((select state from onepass_test.lstatus(6)) = 'expired', 'link_status_expired');
reset role;
select onepass_test.ok(
    (select data is null from onepass_mailbox.link_shares where link_id = onepass_test.lid(6)),
    'link_expired_bytes_deleted_on_touch');

-- maintenance: expired bytes go, closed rows go after 7 days
set local role onepass_mailbox_api;
select onepass_test.ok(onepass_test.lput(7, '\x07') = 'ok', 'link_maintenance_setup');
select onepass_test.ok(onepass_test.lput(8, '\x08', 86400) = 'ok', 'link_maintenance_setup_long');
reset role;
select onepass_mailbox.link_maintenance(now() + interval '2 hours');
select onepass_test.ok(
    (select data is null and closed_at is not null from onepass_mailbox.link_shares where link_id = onepass_test.lid(7)),
    'link_maintenance_drops_expired_bytes');
select onepass_test.ok(
    (select data is not null from onepass_mailbox.link_shares where link_id = onepass_test.lid(8)),
    'link_maintenance_keeps_live_bytes');
select onepass_mailbox.link_maintenance(now() + interval '8 days');
select onepass_test.ok(
    not exists (select 1 from onepass_mailbox.link_shares where link_id in (onepass_test.lid(1), onepass_test.lid(7))),
    'link_maintenance_deletes_closed_rows_after_7_days');

-- link_maintenance is not for the api role
set local role onepass_mailbox_api;
select onepass_test.throws($$select onepass_mailbox.link_maintenance()$$, '42501', 'link_maintenance_not_for_api');
reset role;

-- RLS: under the owner, another link id sees nothing
set local role onepass_mailbox_owner;
select set_config('onepass.link', encode(onepass_test.lid(99), 'hex'), true);
select onepass_test.ok((select count(*) from onepass_mailbox.link_shares) = 0, 'link_rls_other_id_sees_nothing');
select set_config('onepass.link', '', true);
reset role;

-- 20 creations a day per IP key, then rate_limited
set local role onepass_mailbox_api;
select onepass_test.ok(
    (select bool_and(onepass_test.lput(100 + i, '\x01', 3600, 1, 'rate') = 'ok') from generate_series(1, 20) i),
    'link_rate_twenty_creations_ok');
select onepass_test.ok(
    (select status = 'rate_limited' and retry_after > 0
     from onepass_mailbox.link_put(onepass_test.lid(121), sha256(onepass_test.ltok(121)),
                                   '\x01', 3600, 1::smallint, onepass_test.lip('rate'))),
    'link_rate_per_ip_per_day');
select onepass_test.ok(onepass_test.lput(121, '\x01', 3600, 1, 'other') = 'ok', 'link_rate_other_ip_unaffected');
reset role;
