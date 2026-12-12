-- OnePass mailbox: daily seat sync of the Cléon Business organisations
-- (OP-34, follows 20261204130000_mailbox_org_billing_event_known.sql).
--
-- pg_cron, as postgres: onepass-billing-seats posts to the org-billing edge
-- function every day at 04:23 UTC (POST /org-billing/v1/cron/seats), which
-- reads billing_seat_jobs and sets the Stripe quantity of each subscription.
-- Same pg_net + Vault pattern as mailbox-gc (20261031120400): the functions
-- URL (mailbox_functions_url) and the key (mailbox_cron_key) are read from
-- Vault at each run, and until both are set the job sends nothing. The job is
-- not named onepass-mailbox-*: the maintenance tests count exactly three of
-- those, and org-billing is optional for a self-hoster.

do $$
declare
    v_post text := $cmd$
select net.http_post(
    url := s.url || '/org-billing/v1/cron/seats',
    headers := jsonb_build_object('Authorization', 'Bearer ' || s.key, 'Content-Type', 'application/json'),
    body := '{}'::jsonb,
    timeout_milliseconds := 60000)
from (select (select decrypted_secret from vault.decrypted_secrets where name = 'mailbox_functions_url') as url,
             (select decrypted_secret from vault.decrypted_secrets where name = 'mailbox_cron_key') as key) s
where s.url is not null and s.key is not null
$cmd$;
begin
    if to_regprocedure('cron.schedule(text,text,text)') is null then
        raise warning 'pg_cron is not installed: call POST <functions base>/org-billing/v1/cron/seats daily by other means (Authorization: Bearer <cron key>)';
        return;
    end if;
    perform cron.schedule('onepass-billing-seats', '23 4 * * *', v_post);
end
$$;
