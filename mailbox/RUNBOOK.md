# Hosted mailbox runbook

The OnePass mailbox hosted by Soma Labs: one Supabase project, schema
`onepass_mailbox`, three edge functions, one private Storage bucket, three
pg_cron jobs. Self-hosting is in [README.md](README.md).

| | |
| --- | --- |
| Project | `one pass`, ref `aixgegcostjptashxlzf`, us-east-2, Postgres 17 |
| Client base URL | `https://aixgegcostjptashxlzf.supabase.co/functions/v1/mailbox` |
| Functions | `mailbox`, `mailbox-push`, `mailbox-gc`, all `verify_jwt = false` |
| Bucket | `onepass-mailbox`, private, 900 KiB per object |
| pg_cron | `onepass-mailbox-maintenance` (every minute), `onepass-mailbox-push` (10 s), `onepass-mailbox-gc` (hourly at :17) |
| Signup | closed: creating a mailbox needs an invite |
| Push | disabled (`MAILBOX_PUSH_PROVIDERS=none`): clients wake through Realtime and poll |

Every command runs from `mailbox/` with the CLI pinned in `supabase/config.toml`
(`npx --yes supabase@2.122.0`, written `supabase` below). Local secrets live in
`supabase/.env.hosted` (git ignored, mode 600); this page names its variables,
never their values.

## Access

`supabase login` once, then `supabase link --project-ref aixgegcostjptashxlzf`.
`db push --linked` and `db query --linked` then go through the Management API
with a temporary login role: no database password is typed or stored.
`scripts/hosted-admin.sh` wraps the operator gestures below on top of that.

The direct host `db.<ref>.supabase.co` is IPv6 only. From an IPv4 network use
the pooler `aws-0-us-east-2.pooler.supabase.com`: port 6543 (transaction mode)
for the functions, 5432 (session mode) for psql. Pooler users are
`<role>.<ref>`.

## First setup (done 2026-10-31)

1. Migrations, in order: `supabase db push --linked` (all files of
   `supabase/migrations/`).
2. Plans: `seed.sql` is not run by `db push`. Run its `insert into
   onepass_mailbox.plans` in a maintenance transaction (`begin; select
   set_config('onepass.maintenance', 'on', true); ...; commit;`) with
   `supabase db query --linked -f <file>`. Plans `free` and `selfhost` must
   exist before the first invite.
3. Roles: the schema migration creates `onepass_mailbox_api` and
   `onepass_mailbox_janitor` as `LOGIN` without a password. Generate two
   passwords (`openssl rand -hex 24`), keep them as `MAILBOX_API_DB_PASSWORD`
   and `MAILBOX_JANITOR_DB_PASSWORD` in `.env.hosted`, and set them with
   `alter role ... login password '...'` from a mode 600 file passed to
   `db query -f` (never on a command line).
4. Vault (same way): `select vault.create_secret('<MAILBOX_CRON_KEY>',
   'mailbox_cron_key')` and `select
   vault.create_secret('https://<ref>.supabase.co/functions/v1',
   'mailbox_functions_url')`. The pg_cron jobs read both at each run and send
   nothing while either is missing.
5. Function secrets, from a mode 600 env file
   (`supabase secrets set --project-ref <ref> --env-file <file>`, then delete
   the file):

   | Secret | Value |
   | --- | --- |
   | `MAILBOX_DB_URL` | `postgresql://onepass_mailbox_api.<ref>:<MAILBOX_API_DB_PASSWORD>@aws-0-us-east-2.pooler.supabase.com:6543/postgres?sslmode=require` |
   | `MAILBOX_JANITOR_DB_URL` | the same with `onepass_mailbox_janitor` and `MAILBOX_JANITOR_DB_PASSWORD` |
   | `MAILBOX_IP_HMAC_SECRET` | `openssl rand -hex 32`, kept in `.env.hosted` |
   | `MAILBOX_CRON_KEY` | `openssl rand -hex 32`, the same value as the Vault's `mailbox_cron_key` |
   | `MAILBOX_CLIENT_IP_HEADER` | `sb-forwarded-for` (see below) |
   | `MAILBOX_TRUSTED_HOPS` | `1` (unused for a single-value header) |
   | `MAILBOX_PUSH_PROVIDERS` | `none` |
   | `MAILBOX_PUBLISHABLE_KEY` | the project's `sb_publishable_...` key (public) |
   | `MAILBOX_REALTIME_URL` | `wss://<ref>.supabase.co/realtime/v1` |

   `MAILBOX_OPEN_SIGNUP` stays unset. `SUPABASE_URL` and
   `SUPABASE_SERVICE_ROLE_KEY` come from the platform. Every function refuses
   to boot without its required secrets: `mailbox` without
   `MAILBOX_CLIENT_IP_HEADER`, `mailbox-push` without an explicit
   `MAILBOX_PUSH_PROVIDERS`.
6. Functions: `supabase functions deploy mailbox mailbox-push mailbox-gc
   --project-ref <ref> --no-verify-jwt --use-api`.
7. Checks: `curl <base>/v1/config` answers 200; `POST` to `mailbox-push` or
   `mailbox-gc` without the key answers 401; `net._http_response` shows the
   push job's 200 summaries every 10 s; run the gc job's command once (as in
   `scripts/cron-check.sh`) and look for a 200 summary.
8. Realtime: the wake-up uses a public Broadcast channel, so "Allow public
   access" must stay on in Realtime settings. `realtime.messages` partitions
   appear only once Realtime has served a client; until then the maintenance
   logs a `WARNING` per missing day and wake-ups are lost (clients poll).
9. Advisors: `get_advisors` security and performance show nothing above INFO
   on `onepass_mailbox`.

### Client address

Probed on 2026-10-31 with real requests: the gateway drops any client
`X-Forwarded-For` and sends `x-forwarded-for: <client>,<client>, <internal
load balancer>`, so the rightmost entry is a Supabase address, never the
client. `sb-forwarded-for` and `cf-connecting-ip` carry the client address
alone, and a client-sent `sb-forwarded-for` is overwritten (a client-sent
`CF-Connecting-IP` is refused by Cloudflare). Hence
`MAILBOX_CLIENT_IP_HEADER=sb-forwarded-for`. If Supabase changes its gateway,
repeat the probe (a throwaway function echoing those headers, called with
spoofed values) before changing the setting.

## Invites and signup

- New invite: `scripts/hosted-admin.sh invite free <uses> <days>` prints the
  token once; only its SHA-256 is stored.
- Signup is open only when both the function's `MAILBOX_OPEN_SIGNUP=true` and
  the database row `onepass_mailbox.settings (name 'open_signup', value 'on')`
  say so. The row is written by an operator in maintenance mode, never by the
  API role, so whoever holds only the function's environment cannot open the
  instance. `scripts/hosted-admin.sh signup on|off` writes or deletes the row.
  Keep it off on the hosted instance unless the founder decides otherwise (spec
  D.6 plans open hosted signup with per-IP limits; not enabled yet). The
  default is closed and nothing below turns it on by itself.
- Opening signup, once decided: `scripts/hosted-admin.sh signup-plan free`
  (plan open signup gives; `default` = selfhost), `create-cap <n>` (global
  mailboxes per UTC day, `none` = no cap), then `signup on` and
  `MAILBOX_OPEN_SIGNUP=true` on the function. Per-IP limits (60 a minute, 5 a
  day) use the client IP from `MAILBOX_CLIENT_IP_HEADER`, HMAC'd with
  `MAILBOX_IP_HMAC_SECRET`. At the cap, creation answers `503 retry` (no
  retry-after) until the next UTC day or a higher cap. A refused creation is
  not counted. A valid invite always keeps its own plan and is exempt from the cap
  (it neither checks nor counts). An `open_signup_plan` naming no plan makes creation
  fail with 503 until fixed. Closing again: `signup off`.

## Paid offer switch (OP-44)

- `scripts/hosted-admin.sh offer on|off` writes the row `pro_enabled` of
  `onepass_mailbox.app_config` (`'false'` after the migration). App Store
  builds of Cleon read it from `GET /v1/offer` at launch and on return to the
  foreground (60 s edge cache): on shows the paywall and the plan rows and
  applies the Pro limits; off, an error or a timeout keeps every feature
  unlocked and switches nothing off. Builds from source never ask.
- The same by hand, as postgres: `begin; select set_config('onepass.maintenance', 'on', true); update onepass_mailbox.app_config set value = 'true' where key = 'pro_enabled'; commit;`
- Before turning it on: the six products `me.somalabs.onepass.pro.*` and
  `me.somalabs.onepass.family.*` approved in App Store Connect, this
  migration and the `mailbox` function deployed, and the store builds in
  review or on sale archived from `OnePassAppStore.xcodeproj`
  (`CLEON_STORE_BUILD=YES`). A build archived before that never shows the offer.

## Freezing a mailbox

`scripts/hosted-admin.sh freeze <mailbox hex>` (and `unfreeze`) sets
`mailboxes.frozen`: reads and writes answer `403 frozen`, nothing is deleted,
wake-ups stop. Write down who froze which mailbox, when and why in the
operations log.

## Abandoned mailboxes and locators

A client abandons a mailbox it has just created when it loses a migration
race (`DELETE /v1/mailboxes/{m}`, spec D.5): only the creator credential,
still a manager, within 24 hours, while no other credential has made a
request or enrolled. `mailboxes.deleted_at` is then set. Every request on it
answers `404 not_found` (a record that a live mailbox does not hold answers
`404 absent` instead, so the two never mix). About 3 hours later (past the 2 hour life of an upload
URL signed before the deletion) `maintenance` purges it: its
credentials, records, locators and blob rows go (the blob objects through
`blob_graves` and mailbox-gc), the empty `mailboxes` row stays. From then on
its requests answer `403 unknown_credential`. Both answers mean the same
thing, the mailbox is gone; clients treat them alike and support should too.
Nothing restores an abandoned mailbox.

`POST /v1/locate` (unsigned, the locator in the body) answers up to 8 live
mailboxes for a locator. It counts on the same per-IP minute window as
mailbox creation, enroll and rendezvous (60 a minute together), plus 30 an
hour of its own, so a burst of lookups from one address can delay a creation
or an enroll from that address by up to a minute, and the other way round.
A mailbox keeps its two latest locators; several mailboxes may share one.

## Child mailboxes

Shared vaults, families and contact zones live in child mailboxes
(`POST /v1/mailboxes/{m}/children`, sharing spec 13.3): kind 2 on plan
`shared`, kind 3 on plan `contact`, `mailboxes.parent_id` naming the account
mailbox they were created under. Migration `20261031235000` writes the
plan rows itself: it adds `shared` and `contact` and gives `free` and
`selfhost` their `max_children_shared` and `max_children_contact` (16 and
256, 1 024 and 4 096) while both are still 0, so no seed run is needed and
caps set by hand are kept. Without those rows every creation answers
`403 quota` (cap 0) or `503 retry` (child plan missing). A parent
creates 20 children a UTC day at most (`429`). An enroll ticket on a child
is `403 forbidden`: members come in through grants by the owner. The owner
deletes its child at any time (`DELETE /v1/mailboxes/{m}`, purged an hour
later like an abandoned mailbox); an account mailbox with a live child is
never abandoned. A child also refuses a recovery locator
(`PUT .../locator`) and the revocation of its owner, the owner included:
deletion is how an owner leaves.

The same migration renames `api_abandon_mailbox` to `api_delete_mailbox`
and makes the record route answer `absent`. Apply it and deploy the
`mailbox` function back to back: between the two, the old function calls a
dropped SQL function on `DELETE /v1/mailboxes/{m}` (`503 retry`), and the
new function cannot reach `api_create_child` or `api_delete_mailbox`.
Deletions and child creations fail in that window; nothing else does, and
nothing is lost. An old client reads a record route `absent` as an unknown
error until it updates.

## Rotating `MAILBOX_IP_HMAC_SECRET`

The secret only keys the per-IP rate windows (no address is stored), so a
rotation resets them and costs nothing else. Generate a new value, replace it
in `.env.hosted`, `supabase secrets set MAILBOX_IP_HMAC_SECRET=...` from an env
file, then redeploy `mailbox` so running workers pick it up. Old windows age
out within two days. Rotate the cron key the same way, Vault and function
secret together (`mailbox_cron_key` and `MAILBOX_CRON_KEY`); role passwords
with `alter role` then `MAILBOX_DB_URL` or `MAILBOX_JANITOR_DB_URL`.

## Backup and restore

- The database is covered by the project's Supabase backups (daily on paid
  plans; the Free plan has none, so take `supabase db dump --linked
  --data-only -s onepass_mailbox` yourself until the project is on Pro).
  Storage objects are not in database backups: list and copy the bucket
  separately.
- After a restore, every mailbox must get a new `incarnation` so clients
  reset their zone instead of trusting cursors the server forgot:
  `update onepass_mailbox.mailboxes set incarnation = (('x' ||
  encode(extensions.gen_random_bytes(8), 'hex'))::bit(64)::bigint &
  9223372036854775807)` in a maintenance transaction.

## Dashboard

Supabase dashboard of the project: Edge Functions (logs and invocations of the
three functions; alert on bursts of `503`), Database > Cron (job runs),
Logs > Postgres (maintenance `WARNING`s, `OP` SQLSTATEs), Advisors, Storage
(bucket size). `net._http_response` keeps the janitor functions' answers.

## End-to-end run against the hosted instance

```
scripts/hosted-admin.sh e2e-setup        # plan conformance + a 2 h invite, prints it
cd ../core && ONEPASS_MAILBOX_E2E_URL=<client base URL> \
  ONEPASS_MAILBOX_E2E_INVITE=<invite> \
  ONEPASS_MAILBOX_E2E_ADMIN="$PWD/../mailbox/scripts/hosted-admin.sh" \
  cargo test -p onepass-mailbox --features testing --test conformance_e2e
cd ../mailbox && scripts/hosted-admin.sh e2e-teardown   # mailboxes, objects, plan, invites
```

`reset-rate`, called by the suite before every case, empties all rate windows:
run the suite only while nobody else uses the instance.

## Organisation mailboxes (OnePass Business)

- Plan `org`: 16 GiB, 200 000 records, 4096 credentials, 600 requests a minute, batches of 20 000 operations, no children.
- Create the mailbox with `scripts/hosted-admin.sh invite org 1 7`, and give the invite to the organisation's first owner only. Never set `open_signup_plan` to `org`.
- Kinds 29 and 30 (org lineage and roster) are write-once: a put on an existing key is a `conflict` carrying the current row, a delete is `403 forbidden`.
- The trigger `records_org_immutable` refuses any other change to those rows outside maintenance, which is what lets the purge of a deleted mailbox remove them (migration 20261113120000).
- Plan `managed`: a managed member's own account mailbox on the organisation's server. The `free` row with 32 credentials (256 MiB, 100 000 records, 120 requests a minute, 16 shared and 256 contact children). Migration 20261113130000 writes the row itself.
- Its invites are minted by the organisation, not by the operator: a manager (role 3) of the org mailbox calls `POST /v1/mailboxes/{m}/org-invites` (`api_org_invite`), one use, valid 1 to 168 hours, 200 a UTC day per org mailbox (`429` after). Any other caller, a role below 3, a mailbox not on plan `org` or a child answers `403 forbidden`. The member's device spends the token with the ordinary create call. Never set `open_signup_plan` to `managed`, and do not mint `managed` invites with `hosted-admin.sh` unless an organisation asks for it.
- Member credentials on the org mailbox itself come and go with the existing grant, role change and revoke calls (`api_grant_credential`, `api_set_credential_role`, `api_revoke_credential`), made by the organisation's managers. Nothing to do on the operator side.
- Invitees post their join request with a Write credential limited to kind 32 (`put_kinds`). Such a writer may announce blobs (`api_blob_announce`, migration 20261114120000: a reader is still refused, `403 forbidden`), because a join request is larger than the inline limit. The commit still refuses any put of another kind and any delete, so a blob only ever lands under kind 32. Nothing to do on the operator side.
- A live join request is replaced only by the credential that wrote it first: `records.first_writer` keeps the credential whose put created the key (or landed on a tombstone), and a put of kind 32 by any other credential on a live row of another (or unknown) first writer is `403 forbidden`, managers included (migration 20261114130000, R42). A manager may still delete the row (Decline). Rows written before that migration have no first writer, so nobody can rewrite them: delete the row (a manager) if an invitee needs to post again. Nothing else to do on the operator side.

## Facturation Business (org-billing)

Edge function `org-billing` (OP-34, spec `docs/superpowers/specs/2026-12-04-cleon-business-stripe-design.md`): Stripe Checkout for Cléon Business, the invite code of the organisation, the billing standing the app reads, and the daily seat sync. Hosted only. Stripe test mode until the owner decides otherwise.

- Migrations `20261204120000`, `20261204130000` and `20261204140000` create the billing tables, the role `onepass_mailbox_billing` and the jobs `onepass-billing-purge` (03:23 UTC) and `onepass-billing-seats` (04:23 UTC, `POST /org-billing/v1/cron/seats` with the Vault `mailbox_functions_url` and `mailbox_cron_key`, same as mailbox-gc). Neither job is named `onepass-mailbox-*`.
- Role password, from a file, never a command line, like the other roles: `alter role onepass_mailbox_billing login password '...'` (`scripts/hosted-admin.sh` or `supabase db query --linked -f`). The function connects with it through the pooler (port 6543, user `onepass_mailbox_billing.<ref>`).
- Secrets (`supabase secrets set --env-file`, never echoed): `STRIPE_SECRET_KEY` (`sk_test_...`; a live key is refused unless `ORG_BILLING_LIVE=true`), `STRIPE_WEBHOOK_SECRET`, `ORG_BILLING_DB_URL` (role above), `ORG_BILLING_SEAL_KEY` (base64 of 32 random bytes; it seals the invite code at rest, losing it loses unclaimed codes), `MAILBOX_CRON_KEY` (the Vault `mailbox_cron_key`), `ORG_BILLING_SUCCESS_URL`, `ORG_BILLING_CANCEL_URL`, `MAILBOX_PUBLIC_URL` (the server address shown to the buyer, exactly the hosted one). Optional `STRIPE_PRICE_BUSINESS` (Price lookup key, `cleon_business_annual` by default).
- Deploy: `supabase functions deploy org-billing --no-verify-jwt`. The function refuses to start when a secret is missing.
- Stripe objects, once per Stripe account:
  ```
  STRIPE_SECRET_KEY=sk_test_... deno run --allow-env --allow-net scripts/stripe-setup.ts \
    --webhook-url https://<ref>.supabase.co/functions/v1/org-billing/v1/stripe/webhook
  ```
  It finds or creates the product "Cléon Business" and the Price (7200 cents USD a year per unit, lookup key `cleon_business_annual`), and creates the webhook endpoint for `checkout.session.completed` and `customer.subscription.created`, `.updated`, `.deleted`. The signing secret is printed once: set it as `STRIPE_WEBHOOK_SECRET`. `--dry-run` prints the parameters without network or key. A live key needs `--live`.
- Customer portal: configure it in the Stripe dashboard (Settings > Billing > Customer portal): update payment method, view invoices, cancel at period end. Seat counts are not editable there: they follow the roster (daily sync, increases invoiced at once, decreases without credit).
- Replay an event: Stripe dashboard > Developers > Events > the event > Resend to the endpoint. Processing is idempotent (an event is marked only once processed, `stripe_events` keeps 30 days). To force a seat sync now: `curl -X POST -H "Authorization: Bearer $KEY" <functions base>/org-billing/v1/cron/seats` with the cron key from a file.
- Grace: a canceled subscription keeps Business until `grace_until` (end of period + 14 days). Logs never carry an invite code, a key or an email.
- Stripe retry setting (once per Stripe account, dashboard Settings > Billing > Subscriptions and emails > Manage failed payments): "If all retries for a payment fail" must be **cancel the subscription**. "Mark the subscription as unpaid" or "leave it past due" keeps Business forever: `unpaid` maps to `past_due`, which grants Business (spec D5), and the subscription never ends, so no grace starts.
- Seat decreases wait for the renewal (ruling R10): the daily sync raises the Stripe quantity at once (prorated, invoiced now) but lowers it only in the last 2 days before the period end (no proration), so the next yearly invoice follows the roster. Until then Stripe and `seats_billed` keep the higher count already paid.

### Reattach a canceled organisation to a new subscription

A canceled organisation stays canceled: a new purchase on the Business page makes a new subscription, a new `org_billing` row and a new one-use code that would create a second, empty organisation. When the admin buys again to keep the existing organisation, move the new subscription onto the old row and delete the new row and its invitation, in one transaction, before the new code is used.

1. Find the two rows. The old one by its Stripe customer (the dashboard finds it by email) or by its org mailbox; the new one by the `cs_` id of the new checkout (dashboard > Payments > the payment > Checkout session):
   ```sql
   select id, stripe_customer, stripe_subscription, status, grace_until, encode(org_mailbox, 'hex') as org, checkout_session
   from onepass_mailbox.org_billing
   where stripe_customer in ('cus_OLD', 'cus_NEW') or checkout_session = 'cs_NEW';
   ```
   The old row must be `canceled` with an `org_mailbox`; the new row must have `org_mailbox` null (its code not used yet). If the new code already created an organisation, stop: that is a second organisation, handled by hand with the admin.
2. Put the two values in this file and run it as the owner (`scripts/hosted-admin.sh` or `supabase db query --linked -f`). It turns on maintenance mode for its transaction (the invites policy needs it, as in `hosted-admin.sh`), locks both rows, fails as a whole if either is not as expected (`select ... into strict`), deletes the new row before the update (customer, subscription and session are unique), and removes the new invitation so the new code can no longer create anything:
   ```sql
   begin;
   do $$
   declare
       v_old uuid := 'OLD_BILLING_ID';   -- org_billing.id of the canceled organisation
       v_session text := 'cs_NEW';       -- checkout session of the new purchase
       o onepass_mailbox.org_billing%rowtype;
       n onepass_mailbox.org_billing%rowtype;
   begin
       -- Maintenance mode for this transaction: the invites policy lets the owner touch only the
       -- current invite otherwise (as in scripts/hosted-admin.sh).
       perform set_config('onepass.maintenance', 'on', true);
       select * into strict o from onepass_mailbox.org_billing
       where id = v_old and status = 'canceled' and org_mailbox is not null for update;
       select * into strict n from onepass_mailbox.org_billing
       where checkout_session = v_session and org_mailbox is null and id <> o.id for update;
       delete from onepass_mailbox.org_billing where id = n.id;
       delete from onepass_mailbox.invites where token_hash = n.invite_hash and plan = 'org';
       update onepass_mailbox.org_billing
       set stripe_customer = n.stripe_customer,
           stripe_subscription = n.stripe_subscription,
           status = n.status,
           seats_billed = n.seats_billed,
           period_end = n.period_end,
           grace_until = null,
           checkout_session = n.checkout_session,
           invite_sealed = null,
           updated_at = now()
       where id = o.id;
   end
   $$;
   commit;
   ```
3. Check: the old row now shows the new subscription and `active`, the new row and its invitation are gone. The welcome page of the new session answers "already created", the members' apps get Business back at their next hourly read, and later webhooks and the seat sync of the new subscription land on the old row. Tell the admin the code shown on the welcome page is void.

### Periodic check: paid subscriptions without an organisation

An org mailbox that is deleted sets `org_billing.org_mailbox` to null (`on delete set null`); the seat sync then skips the row and the customer keeps paying for an organisation that no longer exists. Run monthly, as the owner:

```sql
select id, stripe_customer, stripe_subscription, status, period_end, created_at
from onepass_mailbox.org_billing
where org_mailbox is null and status <> 'canceled' and invite_sealed is null;
```

A row with `invite_sealed` still set is a code not used yet (or within its 30 days): not a problem. Any row returned is a live subscription with no organisation: cancel it in the Stripe dashboard (or refund, with the owner's decision) and tell the customer.

## Troubleshooting

### Revoked credentials and the credential row cap

A revoked credential keeps its row for 7 days (its device is told `403 revoked_credential`), then
`maintenance` deletes it (clearing the `enrolled_by` / `granted_by` of credentials that named it);
after that its device gets `403 unknown_credential`, which clients treat the same way. Grants and
enrollments answer `422 quota` while a mailbox holds 4 times its plan's `max_credentials`
credentials that are active or were revoked within the last 7 days, so a grant and revoke loop
cannot grow the table. Device upgrades never reach it. A mailbox that hits it frees up at the
latest 7 days after its last revocations (migration 20261108130000).

### Deadlocks (40P01) on credential changes

A revoke or a role change takes the mailbox row lock, then updates the target's `credentials` row. Any signed request first updates its own `credentials` row (`last_used_at`, at most once a minute) in `_authenticate`, then takes the mailbox lock in the entry point. Two such requests on one mailbox, in the same instant, can wait on each other: Postgres aborts one with `40P01 deadlock detected`, the edge function answers `503 retry`, and the client retries. A few of these in the logs are expected and harmless. A steady stream on one mailbox means something hammers its credentials (a loop of grants, role changes or revokes): look at that mailbox's request log. Reordering the locks is a known follow-up (migration 20261031233000, header note), not done yet.

