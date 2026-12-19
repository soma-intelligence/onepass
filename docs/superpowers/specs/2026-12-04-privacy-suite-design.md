# Cléon privacy suite (Incogni-like): design

Date: 2026-12-04. Card: OP-19. Status: written by an agent while the founder was away, from his four final decisions. Every open question was decided with the most prudent and reversible option and is recorded as a `Ruling:` line (decision, why, cost if wrong). Research behind it (brokers dataset, legal notes, HIBP terms, code map) lives outside the repo in the coordinator's notes; the facts this spec relies on are restated here.

## 1. Goal and founder decisions

Cléon already checks passwords against Have I Been Pwned (k-anonymity, free). This suite adds four things, all inside Cléon Pro (no add-on):

1. **Email breach check.** The addresses found in the vault are checked against HIBP through a Soma server proxy that holds the paid HIBP key. The person proves they own each address with a code sent to it. Addresses are never logged. Results carry the HIBP attribution.
2. **Data broker removal, mode A (local assistant).** Cléon lists data brokers from a signed catalog, writes a personalised GDPR or CCPA letter, the person sends it from their own mail app, and Cléon reminds them at the legal deadlines. The tracking of each request is encrypted in the vault.
3. **Data broker removal, mode B (managed, "do it for me").** The person signs a limited mandate; a Soma server acts as their authorized agent, sends the letters and the follow-ups. The identity data the server needs is sealed. Built in parallel with mode A.
4. **Over-sharing view.** For sites where the person has an account, Cléon shows which personal data it filled there (name, birth date, passport number...) and flags what that kind of site should not need.

Founder rule kept from the Pro spec (`2026-12-03-cleon-pro-design.md`): security is never paid. The existing password breach check and its alerts stay free. The new email breach check is part of the Pro privacy suite (decision 3); it is a new service with a running cost per lookup, not a security alert of the vault.

Out of scope: phone number breach search (HIBP has none), DROP submission on the person's behalf (no consumer or agent API exists, section 6.4), inbound mail parsing for mode B replies, App Store Server verification of the plan on the server (needs OP-2), the published privacy policy page (another repository, section 9), Android and the web.

## 2. Architecture overview

| Layer | Part | New code |
|---|---|---|
| Rust core (`onepass-core`, no network) | `privacy` module: vault emails, breach report, broker catalog pack, letters, deadlines, request tracker, privacy key and sealing, over-sharing store | `core/onepass-core/src/privacy/*`, `repo/privacy.rs`, `repo/oversharing.rs` |
| Bridge | records the roles a fill gave a site | `onepass-bridge` `note_fill` calls `record_shared_fields` |
| FFI | Swift entry points | `core/onepass-ffi/src/privacy.rs` |
| Server (Supabase edge function, self-host optional) | HIBP proxy, ownership codes, managed agent | `mailbox/supabase/functions/privacy/*`, migration `*_privacy.sql`, schema `onepass_privacy` |
| VaultKit (Swift) | service client (URLSession, signed by the core), broker pack store, reminders | `apple/VaultKit/Sources/VaultKit/Privacy/*` |
| App (SwiftUI) | Privacy page, sheets, Pro gate | `apple/App/Privacy/*`, `ProFeature.privacySuite` |
| Tools | broker catalog builder and signer | `scripts/broker_pack.py`, `scripts/test_broker_pack.py`, `data/brokers/` |

Ruling: one server function `privacy` (routes for breach and agent) in the mailbox Supabase tree, in its own schema `onepass_privacy` with its own database role, never touching `onepass_mailbox` tables. Why: the mailbox README forbids PII in the sync database and the function stays optional for self-hosters. Cost if wrong: splitting into two functions later is a file move.

## 3. Identity of a Cléon client toward the privacy service

The service needs to know "the same person" across calls (verified addresses, mandates) without an email account, a Cléon login or the sync mailbox (many Pro users sync through iCloud only).

- **Privacy key.** Each account derives one Ed25519 key: seed = HKDF-SHA256(salt `onepass.privacy.key.v1`, ikm = the account KEM secret, info = account id). Every device of the account derives the same key, so a verified address is verified on all of them, and nothing is stored.
- **Requests are signed** with the mailbox signature scheme (spec 4.7 of the mailbox: `Signature-Input` with created, nonce, keyid; `Signature`; `Content-Digest`), computed by `onepass-mailbox-proto`. The client adds `Privacy-Key: <base64url of the 32-byte public key>`. The server checks keyid = credential id of that key (same fingerprint function as the mailbox), the signature, the 300 s skew, and refuses a nonce it has seen in the last 10 minutes.
- The public key is a pseudonym: the server stores it, never a name for it. Swift does the HTTP (URLSession, ephemeral, like the Watchtower fetcher); the core only signs, so the core stays offline.

Ruling: trust on first use of the privacy key, no entitlement check on the server. Why: the plan lives in StoreKit on the device and the server that could verify App Store transactions (OP-2) does not exist yet; ownership codes plus quotas bound the cost (HIBP Core 1 is a flat 10 requests per minute). Cost if wrong: a non-paying client that calls the API by hand gets at most 10 lookups a day for addresses it proves it owns; add an App Store JWS check on the same routes when OP-2 ships.

## 4. Email breach check

### 4.1 Which addresses

`privacy::emails::vault_emails(items)` returns the distinct addresses (trimmed, lowercased, syntactically checked) found in live items: the `email` field of Logins and Identities, a Login `username` that is an address, and the relay address of provider logins (Hide My Email). Each comes with the number of items using it and whether it is a relay address. Trashed items and the hidden system items are skipped. The list never leaves the device until the person picks an address and taps Verify.

### 4.2 Ownership code

1. `POST /v1/emails/code {email}`: the server makes a 6-digit code, stores SHA-256(code, key id, email HMAC) with a 10-minute expiry and 5 attempts, and emails it (section 8.3 mailer). Limits: 5 codes per hour per key and per client IP (IP stored as an HMAC), 5 addresses per key.
2. `POST /v1/emails/verify {email, code}`: on a match the address becomes verified for that key. The address is stored as HMAC-SHA256 under `PRIVACY_EMAIL_HMAC_SECRET` (lookup) plus an AES-256-GCM copy under `PRIVACY_AT_REST_KEY` (needed to call HIBP again and to send mode B mail), never in clear.
3. `POST /v1/emails/remove {email}` deletes it and its cached result.

### 4.3 Lookup

`POST /v1/emails/check {email}` (verified addresses only) calls `GET https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false` with `hibp-api-key` and `user-agent: Cleon-Privacy/1 (+https://somalabs.me)`. The server keeps only the list of breach names and `checked_at` per verified address (needed to notify on new names) and answers from it for 24 hours. A global limit of 8 HIBP calls per minute (one row per minute in the database) sits under the 10 RPM of Core 1; over it, or on HIBP 429/503, the answer is `{"status":"pending","retry_after":s}` and the app says "check later", never loops. Per key: 10 lookups a day.

Answer: `{status: "ok", checked_at, breaches: [{name, title, domain, breach_date, added_date, pwn_count, data_classes[], is_verified, is_fabricated, is_spam_list, description}]}` (description stripped of HTML on the server). 404 from HIBP is `breaches: []`.

Logging: the server logs a route label, the status, the latency and a request id. Never the address: the HIBP URL contains it, so the fetch wrapper never logs URLs, and errors are mapped to codes before logging.

HIBP terms respected: queries only for addresses of our own users who proved ownership (2.1.4.4), no public lookup API, the key stays on the server (2.1.1.3), no corpus queryable by address (2.1.1.5: cached names are reachable only by the owning key), and attribution "Data from Have I Been Pwned" linked to https://haveibeenpwned.com on every result screen (CC BY 4.0).

### 4.4 In the app

`privacy::breaches::report(response, items)` turns the answer into findings: per breach the severity (high when `data_classes` holds Passwords, medium for other credentials or financial data, low for spam lists and fabricated breaches), and the vault items whose site matches the breach domain (same registrable domain as the Watchtower host matching) with the advice "change the password of this site" when passwords leaked. Wording is neutral: "appeared in the X breach", never "you were hacked". Sensitive breaches are not returned by HIBP: the screen says some breaches can only be seen on haveibeenpwned.com after signing in there.

Ruling: the email breach results are a Privacy page section, not a new Watchtower `Check`. Why: a `Check` changes the Watchtower score and the free security surface of every user; the result is per address, not per item. Cost if wrong: promoting it to a check later means one enum variant and one card.

Ruling: no background re-check in this version; the page re-checks (served from the 24 h cache) when opened. Why: the app has no background task and the vault is locked in the background. Cost if wrong: new breaches show only when the page is opened; a weekly server re-check with push can come with OP-2 push.

## 5. Broker catalog (signed pack)

### 5.1 Data

Source: the research dataset (636 records). Shipped: the California data broker registry facts (government public record) and facts read on vendors' own pages. Never shipped: the 42 records taken from BADBOOL (CC BY-NC-SA, `source_license` set), nor anything from Privacy Rights Clearinghouse, Optery or eraser. The builder refuses any input row that carries `source_license` or a `verification` of `community_list_not_rechecked`.

Ruling: the filtered source is committed as `data/brokers/brokers.json` with its provenance in `data/brokers/README.md` and `NOTICE`. Why: the pack must be reproducible from the repository like the site pack; registry facts are public records. Cost if wrong: counsel may ask to drop the file; the pack then builds from the registry CSV at release time instead.

Registry emails are the registrant's contact, not a confirmed deletion channel: the pack keeps the `email_note`, and the app shows the opt-out page first when one exists and says "this address is the broker's declared contact" when it offers the email.

### 5.2 Format 1

`cleon-brokers-<version>.json`, compact JSON, sorted keys, at most 4 MiB and 5,000 brokers:

```json
{
  "format": 1,
  "version": 2026120401,
  "brokers": [
    {"id": "acxiom-com", "name": "Acxiom", "domain": "acxiom.com", "regions": ["US"],
     "category": "marketing", "method": "email_and_form", "email": "...", "url": "https://...",
     "laws": ["CCPA", "DELETE_ACT"], "drop": true, "email_is_registry_contact": true,
     "requires_id": false, "captcha": false, "sources": ["https://cppa.ca.gov/..."]}
  ]
}
```

Rules checked at build and again at load (core): id `[a-z0-9-]{1,80}`; domain a registrable domain or absent; email a plain address or absent; url https only; at least one of email and url; regions from `US`, `EU`, `UK`; a broker failing its checks is skipped, the pack is refused only for bad JSON, wrong format, missing version or a cap overrun.

Manifest `broker-pack-manifest.json` (format, version, date, pack file, size, SHA-256, count) and `broker-pack-manifest.json.sig` (hybrid ML-DSA-87 + Ed25519 under the domain `onepass/broker-pack/manifest/v2`, base64 then newline), exactly as the site pack (`docs/site-pack.md`, signed by `pack_sign --kind broker`). Its own key `BROKER_PACK_SIGNING_KEY`, never the site pack, icon pack or Sparkle key.

Ruling: no signing key and no publishing workflow in this branch; the app ships the bundled pack and `BrokerPackStore.publicKey` is nil, so no download happens. Why: the signing key belongs to the founder (OP-9 handles pack keys); tests use the RFC 8032 test key. Cost if wrong: catalog updates wait for an app release until the key exists.

Ruling: the core verify code for the broker pack is a separate small function, not a refactor of `site_pack::verify_signed`. Why: OP-3 is changing the site pack on another branch; a shared refactor would collide. Cost if wrong: about 40 duplicated lines to merge later.

### 5.3 Selection in the app

The person picks where they live (EU, UK, California, another US state). The list shows brokers of that region, people-search first, then marketing, risk, other; a search field; for California residents a first card "Use DROP" deep-linking to https://consumer.drop.privacy.ca.gov with the steps (one request reaches every registered broker).

## 6. Letters and reminders (mode A)

### 6.1 Templates

Rendered by the core (`privacy::letters`), from the legal research templates, with the person's data filled in:

| Id | Law | Language |
|---|---|---|
| `gdpr_fr`, `gdpr_en` | GDPR art. 17, 21, 19, 12 | French, English |
| `ccpa_en`, `ccpa_fr` | CCPA 1798.105, 1798.120, 11 CCR 7060 | English (default for US businesses), French copy |
| `followup_gdpr_fr`, `followup_gdpr_en`, `followup_ccpa_en` | reminder after the deadline | |

Inputs: full name, the address used with the broker, optional other identifiers (customer number, phone, postal address), the date, the authority (CNIL by default for French residents). Ground for erasure: consent withdrawn (art. 17(1)(b)) plus objection (art. 21(2)); the template no longer offers alternatives in braces. No identity document is ever attached or asked; the letter says so and cites art. 12(6) or 11 CCR 7060. Placeholders left unfilled refuse the render (no letter with `{full_name}` in it). Texts contain no em dash.

Sending: the app opens the mail app with `mailto:` (to, subject, body percent-encoded), or copies the letter, or shares it. For a broker with only a web form, Cléon opens the form and offers to copy the letter. The person then taps "I sent it", which dates the request.

Ruling: the person always sends from their own mail app; Cléon never sends mail in mode A and never reads the mailbox. Why: decision 1, and no mail entitlement exists in the app. Cost if wrong: none.

### 6.2 Deadlines

`privacy::deadlines::schedule(law, sent_at)`:

- GDPR: answer due one calendar month after sending (same day next month, clamped to the month's last day), follow-up reminder that day; outer limit three months after (when the controller notified an extension); then the complaint path (CNIL link).
- CCPA: opt-out due 15 business days after (Monday to Friday, holidays ignored), deletion due 45 days after, outer limit 90 days.
- Other US states: 45 days, outer limit 90. Iowa: 90 days.

Ruling: business days ignore public holidays. Why: holiday calendars differ by state and the reminder is a nudge, a day early is harmless. Cost if wrong: a reminder a day or two before the true deadline.

Reminders are local notifications (`UNCalendarNotificationTrigger`, ids `privacy.request.<id>.<kind>`), scheduled only when notifications are already allowed (asked once on the first "I sent it"), removed when the request is closed or deleted. Their text names no broker and no person: "A privacy request is due for a follow-up."

### 6.3 Tracking in the vault

Requests live in one hidden item per account (`PRIVACY_TAG = "onepass:privacy"`, id derived from the account id like the profile item, SecureNote, never listed, never filled, never exported as an item, skipped by Watchtower, MCP and search: the same paths that hide the profile item, generalized by `Item::is_hidden_system()`). It holds a versioned JSON list of requests `{id, broker_id, broker_name, law, channel, to, template, sent_at, status, status_at, follow_ups, mode, note}` in one field. Status: draft, sent, acknowledged, needs_confirmation, completed, refused, closed. "Overdue" is computed from the deadlines, never stored.

Ruling: last writer wins on the whole tracker item across devices (the item merge rule). Why: requests are edited rarely and by hand; per-request merge needs a new trailer format. Cost if wrong: an edit made on two devices within one sync cycle keeps only one of the two; the lost one is a status change the person can redo.

Ruling: at most 1,000 requests and 512 KiB of JSON; older closed requests are dropped first when the cap is reached.

### 6.4 DROP

The California DROP accepts consumer requests only through the consumer's own account (residency is checked by the state); the agent rule (11 CCR 7621) allows an agent to "aid", named in the consumer's DROP account. Cléon links to DROP with the steps and, in mode B, tells the person which agent details to enter (Soma Labs, Inc., the agent contact) if they want Soma to follow up. Cléon never cancels a DROP request.

## 7. Managed service (mode B)

### 7.1 Mandate

The mandate text is the one of the legal research (French and English, section 5 there), versioned (`mandate_v1`). Scope: erasure, objection, notification of recipients (GDPR), deletion and opt-out of sale or sharing (CCPA), follow-ups. Not covered: access requests, contracts, anything else. Duration: 12 months at most, revocable at any time in the app. The app shows the full text, the brokers selected, and the data sent; the person types their full name and confirms (Face ID or password in the app, like any sensitive action).

The client signs `cleon-privacy-mandate-v1\n<sha256 of the exact text shown>\n<start>\n<end>\n<sha256 of the sealed profile>\n<sha256 of the broker list>` with the privacy key. The server stores the signature, the text version and hash, the dates, an HMAC of the client IP, the app version and the time: the audit trail of the electronic signature.

Ruling: the mandate requires a verified address (section 4.2) that becomes the contact address brokers may use to confirm the mandate. Why: 11 CCR 7063 lets businesses confirm directly with the consumer, and CNIL asks that the mandataire can prove the mandant's identity. Cost if wrong: one extra step for the person.

### 7.2 Sealed profile

The data the agent needs (full name, verified address, other identifiers, city, state or country, residency) is sealed on the device to the service's hybrid key (published by `GET /v1/config`: ML-KEM-1024 encapsulation key, 1568 bytes, then X25519 public key, 32): blob `0x02 || ct_mlkem (1568) || eph_x25519 (32) || nonce (12) || AES-256-GCM`, key HKDF-SHA256 (salt `onepass.privacy.seal.v2`, input `ss_mlkem || ss_x25519`, info `ct_mlkem || eph_x25519 || recipient_x25519`), the header as additional data (`privacy::key::seal_to`). Version 1 (X25519 alone) was dropped on 2026-12-18 (issue #47): a profile recorded in transit or in a backup would have opened to whoever breaks X25519 later. The server stores the sealed blob only. The worker opens it in memory when it composes a letter and drops it after; the private key is the secret `PRIVACY_AGENT_SEAL_KEY`. No identity document is ever collected.

Ruling: the server can open the profile (it must, to write the letters); sealing protects the stored rows and backups, not against the running service. Why: an agent that writes letters must read the name. Cost if wrong: none relative to any agent service; documented honestly in the privacy notes.

### 7.3 Sending and follow-ups

`POST /v1/agent/tick` (pg_cron, `Authorization: Bearer <PRIVACY_CRON_KEY>`) sends at most 20 letters per run: the initial letter of each queued request, then follow-ups due by the deadlines of section 6.2 (one follow-up per deadline, two at most), one message per broker per mandate. Letters are the B templates (sent by Soma as mandataire, mandate attached as a text attachment with the signature fingerprint), English to US businesses, French or English to EU ones by the broker's region. From: `Soma Labs (Cléon privacy agent) <PRIVACY_AGENT_FROM>`; Reply-To: `PRIVACY_AGENT_REPLY_TO` with `+<request id prefix>` plus-addressing; never the person's address as From.

Status: queued, sent, follow_up_sent, needs_confirmation, completed, refused, cancelled. An operator (or a later inbound parser) sets reply statuses through `POST /v1/agent/requests/{id}/status` with `Authorization: Bearer <PRIVACY_OPERATOR_KEY>`. The app reads `GET /v1/agent/mandates/{id}` and mirrors statuses into its tracker (mode `managed`).

Revocation (`POST /v1/agent/mandates/{id}/revoke`, signed by the same key) stops every queued send at once, marks pending requests cancelled, and deletes the sealed profile 30 days later (time to answer brokers who replied). A mandate past its end date behaves as revoked. Audit events (request id, kind, time; never PII) are kept 3 years.

Ruling: no automatic sending to brokers whose only channel is a web form or postal mail; those requests stay "needs_action" and the app tells the person to do them in mode A. Why: filling third-party forms needs a browser automation the service does not have, and CAPTCHAs must not be bypassed. Cost if wrong: about 5% of the catalog stays manual.

Ruling: mode B ships behind a server switch `PRIVACY_AGENT_ENABLED` (off by default) and the app hides the managed section when `/config` says off. Why: counsel review of the mandate (EU representative, DPF/SCC, CCPA agent duties) must come before the first letter is sent for anyone. Cost if wrong: none, the switch is one secret.

### 7.4 Mail provider

`Mailer` is an interface; the first adapter calls an HTTP mail API (Resend-compatible `POST /emails`, key `PRIVACY_MAIL_API_KEY`, base `PRIVACY_MAIL_API_URL`). Tests use a fake. The sending domain needs SPF, DKIM and DMARC (section 10).

## 8. Server details

### 8.1 Routes (`/functions/v1/privacy` base)

| Method | Path | Auth | Body cap |
|---|---|---|---|
| GET | `/v1/config` | none | |
| POST | `/v1/emails/code` | signed | 1 KiB |
| POST | `/v1/emails/verify` | signed | 1 KiB |
| POST | `/v1/emails/check` | signed | 1 KiB |
| POST | `/v1/emails/remove` | signed | 1 KiB |
| POST | `/v1/agent/mandates` | signed | 128 KiB |
| GET | `/v1/agent/mandates/{uuid}` | signed | |
| POST | `/v1/agent/mandates/{uuid}/revoke` | signed | 1 KiB |
| POST | `/v1/agent/tick` | cron bearer | |
| POST | `/v1/agent/requests/{uuid}/status` | operator bearer | 1 KiB |

Bodies are JSON. Errors are `{"error": "<code>"}` with codes `bad_signature`, `stale_request`, `replayed`, `not_verified`, `quota`, `pending`, `not_configured`, `bad_request`, `not_found`, `disabled`. Handler built with injected dependencies (db, hibp, mailer, clock, secrets) so `routes_test.ts` runs without network, like the mailbox function.

`/config` advertises `{hibp: bool, agent: bool, agent_seal_key, mandate_version}`; a self-hosted server without the HIBP key says `hibp: false` and the app hides the section with "not available on this server".

### 8.2 Schema `onepass_privacy`

Tables: `clients(key_id, public_key, created_at)`, `nonces(key_id, nonce, seen_at)`, `emails(key_id, email_hmac, email_sealed, verified_at, checked_at, breach_names)`, `codes(key_id, email_hmac, code_hash, expires_at, attempts)`, `rate(bucket, window_start, n)` (HIBP minute bucket, per-key daily lookups, per-key and per-IP hourly codes), `mandates(id, key_id, email_hmac, sealed_profile, mandate_version, text_sha256, signature, starts_at, ends_at, revoked_at, ip_hmac, app_version, created_at, profile_deleted_at)`, `agent_requests(id, mandate_id, broker_id, broker_name, broker_email, law, language, status, sent_at, next_at, follow_ups, updated_at)`, `agent_events(request_id, at, kind)`. Constraint triggers: 5 addresses per key; a revoked or ended mandate refuses new sends (`tick` filters on it and a trigger refuses status `sent` on a revoked mandate). Role `onepass_privacy_api` with rights on this schema only. One pg_cron job calls tick every 10 minutes; each tick also runs the cleanup (nonces older than 10 minutes, expired codes, rate rows older than 2 days, sealed profiles of mandates revoked 30 days ago).

### 8.3 Secrets

`PRIVACY_DB_URL`, `PRIVACY_HIBP_API_KEY` (absent = `hibp: false`), `PRIVACY_EMAIL_HMAC_SECRET` (>= 32 chars), `PRIVACY_AT_REST_KEY` (32 bytes base64), `PRIVACY_IP_HMAC_SECRET`, `PRIVACY_CLIENT_IP_HEADER`, `PRIVACY_MAIL_API_URL`, `PRIVACY_MAIL_API_KEY`, `PRIVACY_CODE_FROM`, `PRIVACY_AGENT_ENABLED`, `PRIVACY_AGENT_SEAL_KEY` (ML-KEM-1024 decapsulation key, 3168 bytes, then X25519 private key, 32; base64), `PRIVACY_AGENT_FROM`, `PRIVACY_AGENT_REPLY_TO`, `PRIVACY_AGENT_POSTAL` (Soma's postal address printed in letters), `PRIVACY_CRON_KEY`, `PRIVACY_OPERATOR_KEY`. The function refuses to start when a required one is missing or short.

## 9. Over-sharing

### 9.1 What is recorded

When the browser extension notes a fill (`note_fill` in the bridge), the roles of the filled form are already known. The bridge now also calls `record_shared_fields(site, item_id, roles, at)`, which keeps, per site (registrable domain), the item and the set of personal roles given: names, birth data, sex, nationality, phone, postal address, email, passport, licence, VAT and company ids, job, card holder and card number (never the values; never passwords, usernames, one-time codes or the CSC).

Ruling: a device-local store, sealed under a key derived from the account (like the autofill history), kept in the local meta of the store, not synced, at most 500 sites, 365 days, and obeying the autofill history switch (off erases it, Travel Mode writes nothing). Why: no change to the synced item format, same consent as the existing history. Cost if wrong: each device knows only its own fills; promoting it to a synced trailer later is additive.

Ruling: only fills through the browser extension are recorded in this version (not the system AutoFill, which gives no roles, nor the Mac Fill helper). Cost if wrong: the view misses some sites; it says "fills made with the Cléon extension".

### 9.2 The view

`oversharing_report()` lists sites where the person has an account (a live Login whose site matches) and that received personal roles, most sensitive first. Each role has a sensitivity: high (passport, licence, birth date, birth place, nationality, card number, company or VAT id for a personal account), medium (postal address, phone, sex, birth name), low (name, email). A role is flagged "more than needed" when it is high and the fill's intent did not call for it: a card number on a non-checkout fill, an identity document number anywhere but a travel or government site of the site category list. The UI shows, per site, the chips of what was given, the flags, a link to the account's item, "Write to this site" (opens a mode A letter addressed to the site, GDPR or CCPA by region; the person adds the address of the site's privacy contact), and "Forget this site".

Ruling: no site category list in this version; "needed" is judged by the fill intent only (checkout justifies card data, address and checkout justify the postal address). Why: a reliable category list is a new data source to license and maintain. Cost if wrong: identity document numbers given to a legitimate travel site are flagged; the person can dismiss a flag (dismissals stored in the same local store).

## 10. Privacy, store and legal documents

Updated in this branch: README "Privacy" section, `docs/guides/email-breach-check.md` (new), `docs/guides/data-broker-removal.md` (new), `docs/privacy-suite-policy.md` (text for the published policy), the Watchtower "what is sent" popover (now points to the email check being separate), `PrivacyInfo.xcprivacy` of the app (collected: email address, name, physical address, other user contact info; linked; app functionality; not tracking), `NOTICE` (broker data sources). The published policy page lives in the Soma_Landing_Page repository, edited by other sessions: this branch gives the text, it does not edit that repository.

## 11. Pro gate

`ProFeature.privacySuite` with `minimumTier = .pro`, its own `case` line and its own `switch` arm so it merges cleanly with other new features; paywall name and perk line in every language. Gate points: opening the Privacy page sections that call the server or write letters (`guard model.unlock(.privacySuite)`), never a view's rendering. Source builds unlock everything (existing `Entitlement` rule).

## 12. What the founder must buy or configure (no action taken here)

1. HIBP API key, Core 1 ($4.39/month billed yearly, $52.68/year, 10 RPM) on a Soma account; set `PRIVACY_HIBP_API_KEY`.
2. A transactional mail provider with a verified sending domain (SPF, DKIM, DMARC) for codes and agent letters, e.g. Resend; set the mail secrets. Decide the agent addresses (From, Reply-To with plus-addressing) and a mailbox where a person reads broker replies.
3. Generate the secrets of section 8.3, apply the migration on the mailbox project, deploy the `privacy` function, schedule the tick cron job (every 10 minutes).
4. Broker pack signing key (with OP-9), then a publishing workflow like the site pack.
5. Counsel review before mode B is switched on: mandate text, EU representative (art. 27) and transfers, CCPA agent duties, whether any state registration applies, liability for a wrong-person deletion, use of the CA registry data in a commercial app.
6. App Store Connect "App Privacy" answers: email address, name, physical address, other contact info collected, linked to the user, for app functionality.
7. Update the published Cléon privacy policy (text in `docs/privacy-suite-policy.md`).

## 13. Implementation notes

- Server routes live under the `privacy` function: the client calls `<base>/functions/v1/privacy/v1/...`, and the function strips the `/privacy` prefix. The cleanup runs inside each `tick`, so one cron job is enough.
- The bridge records what a site received at `note_fill` through `VaultAccess::record_shared_fields` (default no-op). The FFI exposes the same call as `record_shared_fields(site, item_id, roles, intent, at)` for app-side fill paths that do not go through the bridge.
- `ProFeature.privacySuite` is listed among the paywall perks, after Travel Mode attachments and before developer tools.
