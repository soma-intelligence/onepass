-- OnePass mailbox: a read-only check of the Stripe events already processed
-- (OP-34, follows 20261204120000_mailbox_org_billing.sql).
--
-- billing_event_seen inserts the id. The org-billing webhook must mark an
-- event only after it was processed (a failed run is retried by Stripe), so
-- it asks billing_event_known first, processes the event, then calls
-- billing_event_seen. Processing is idempotent (billing_record_checkout once
-- per session, billing_apply_subscription writes the current state), so two
-- deliveries racing between the check and the mark do no harm.

do $$
begin
    if to_regprocedure('onepass_mailbox.billing_event_seen(text)') is null then
        raise exception 'apply 20261204120000_mailbox_org_billing.sql before 20261204130000_mailbox_org_billing_event_known.sql';
    end if;
end
$$;

set role onepass_mailbox_owner;

-- true when the event was already processed. Inserts nothing.
create function onepass_mailbox.billing_event_known(p_id text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
    select exists (select 1 from onepass_mailbox.stripe_events e where e.id = p_id);
$$;

reset role;

revoke all on function onepass_mailbox.billing_event_known(text) from public, anon, authenticated, service_role;
grant execute on function onepass_mailbox.billing_event_known(text) to onepass_mailbox_billing;
