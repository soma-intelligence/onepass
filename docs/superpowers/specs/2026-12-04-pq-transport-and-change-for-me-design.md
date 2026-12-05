# Post-quantum transport check and "Change it for me" (OP-43)

Date: 2026-12-04. Status: design approved in conversation by Quentin, awaiting review of this file.

## 1. Why

On 2026-12-04 the NSA called for a faster move to post-quantum cryptography, and Cloudflare's CEO
advised treating RSA and elliptic curves as at risk. Cleon itself is already hybrid
(`docs/security/crypto-review.md`). The sites in a user's vault are not: many still negotiate a
classic key exchange, so a password typed today can be recorded now and decrypted later ("harvest
now, decrypt later"). Changing the password does not fix the site. What helps is:

- on a classic site: stop sending a reusable secret (passkey), or make a recorded password useless
  alone (2FA);
- on a site that has just moved to post-quantum key exchange: change the password, because the old
  one may already sit in someone's recording.

Two deliverables, two pull requests:

1. **Part A**: Watchtower check 18, "Transport encryption", built now from `main`.
2. **Part B**: "Change it for me" (Pro), an agent inside Cleon that changes a site password. Built
   after OP-32 (agent fill missions) is stable, on a branch from `feat/agent-fill-missions`.

## 2. Decisions taken with Quentin

| # | Question | Decision |
|---|----------|----------|
| D1 | How to learn the negotiated key exchange group (Apple exposes no API for it: `sec_protocol_metadata` has version, cipher suite and peer chain only, checked in the iOS 27.2 SDK) | ClientHello probe: Rust builds the ClientHello and parses the ServerHello, Swift moves the bytes over a plain TCP connection |
| D2 | Who drives the site page for "Change it for me" | An agent built into Cleon (WKWebView, deterministic, no LLM), made robust by training on odd forms |
| D3 | What the "3 test sites" are | Local test sites on `localhost`, one trap each, replayable in automated tests |
| D4 | Order, given that OP-32 is not on `main` | Part A first from `main`; Part B branches from `feat/agent-fill-missions` and reuses its `Mission` and approval |
| D5 | Probe privacy | Opt-in: off by default, the user turns it on from the Watchtower card (and in Settings) |

## 3. Part A: Watchtower check 18 "Transport encryption"

### 3.1 Data flow

```
Swift TransportProbe (device)            Rust core (no I/O)
  hosts of login items  ------------->  transport::probe_targets(items)
  for each host:
    client_hello(host) <--------------  transport::client_hello(host, rng)
    TCP 443: send, read <= 16 KiB
    server bytes      --------------->  transport::parse_server_hello(bytes)
    HEAD https://host/ (URLSession)
      leaf key, TLS version, HSTS
  observations JSON   --------------->  Sources.transport -> Check::Transport findings
                                        TransportHistory (device-local sealed blob)
```

No domain goes through a Soma server. Every probe goes from the device straight to the site.

### 3.2 Which hosts

- The host of each URL of every login item that Watchtower analyses (not trashed, not archived).
- Deduplicated by host, then port (the URL's port, otherwise 443).
- Skipped: IP literals, `localhost`, `*.local`, `*.localhost`, `*.test`, `*.internal`, private and
  link-local ranges, any scheme other than `https`/`http`. An `http://` URL is probed on 443 too
  (the `insecure_url` check already reports the scheme).
- `transport::probe_targets` in Rust returns this list, so the rules are tested once.

### 3.3 Probe, connection 1: the key exchange group (TCP, no TLS)

- Swift opens `NWConnection` with `NWParameters.tcp` to `host:port`, timeout 5 s.
- It sends the bytes of `transport::client_hello(host)`:
  - a TLS 1.3 ClientHello inside a TLS 1.0 record header, `legacy_version` 0x0303;
  - `supported_versions`: TLS 1.3, TLS 1.2;
  - `supported_groups`: `X25519MLKEM768` (0x11EC), `x25519`, `secp256r1`, `secp384r1`;
  - `key_share`: one `X25519MLKEM768` share (a real throwaway ML-KEM-768 encapsulation key plus an
    X25519 public key, 1216 bytes) and one `x25519` share;
  - SNI, ALPN `h2` and `http/1.1`, the usual `signature_algorithms`, TLS 1.3 and TLS 1.2 cipher
    suites so a TLS 1.2 server still answers with a ServerHello.
  The private keys are dropped at once: the handshake is never finished.
- Swift reads until `parse_server_hello` says it has a whole ServerHello (or alert), at most
  16 KiB, then cancels the connection.
- `parse_server_hello(bytes) -> ServerHelloInfo`:
  - `version`: from `supported_versions`, else `legacy_version` (TLS 1.2 or older);
  - `group`: the `key_share` group of a TLS 1.3 ServerHello, or the group a HelloRetryRequest
    asks for (identified by its fixed random); `None` for TLS 1.2 (the group is in the later,
    unparsed ServerKeyExchange; TLS 1.2 is classic in any case);
  - `alert`: level and description when the server answers with an alert;
  - `Incomplete` when more bytes are needed, `Malformed` otherwise.
- Verdict: `pq` when the group is `X25519MLKEM768` (or another hybrid ML-KEM group from the IANA
  registry: 0x11EB `SecP256r1MLKEM768`, 0x11ED `SecP384r1MLKEM1024`); `classic` for any other
  group or TLS 1.2; `unknown` on timeout, alert, or malformed reply.

### 3.4 Probe, connection 2: certificate, version, HSTS

- `HEAD https://host:port/` with an ephemeral `URLSession`: no cookies, no cache, 5 s timeout, no
  credential, redirects not followed.
- The server trust challenge is evaluated normally (default handling: a bad certificate stays an
  error), and before that the leaf certificate's key is read with `SecTrustCopyCertificateChain`,
  `SecCertificateCopyKey` and `SecKeyCopyAttributes`: RSA with bit size, EC with curve size,
  Ed25519.
- `URLSessionTaskMetrics` give the negotiated TLS version.
- The `Strict-Transport-Security` header gives HSTS (present, `max-age`, `includeSubDomains`).
- A trust failure is recorded as `cert_error` (the site is then shown as "unknown", never as safe).

### 3.5 Scheduling and opt-in

- Off by default. The Watchtower card shows "Check the encryption of your sites" with one line on
  privacy: "Cleon contacts each site directly from this device. Your network can see which sites
  you contact, as when icons load." A Settings switch mirrors it.
- Strict offline mode turns the probe off whatever the switch says.
- When on: a host is probed at most once every 7 days; at most 4 probes at a time; a whole run
  stops after 3 minutes and resumes on the next Watchtower run.
- Platforms: iOS, iPadOS, macOS. Not watchOS.

### 3.6 Observations and history

- Swift hands the core a JSON list of `TransportObservation { host, port, observed_at,
  tls_version, kex: pq | classic(group) | unknown(reason), cert_key, hsts }`. The FFI gains
  `FfiWatchtowerOptions.transport: Option<Vec<u8>>` (`#[uniffi(default = None)]`), parsed into
  `Sources.transport`.
- The core keeps a `TransportHistory` per host: last observation and `pq_since` (first observation
  as `pq` after an earlier `classic` one). It is a device-local sealed blob
  (`BlobKind::TransportHistory`, same pattern as `key_use_queue`): sealed under a key derived from
  the account keyset, never synced, erased by Travel Mode. The list of a user's sites never sits in
  the clear on disk.
- A site seen `pq` on its first probe has no `pq_since` (we cannot know when it moved), so it gets
  no "change your password" finding. Ruling: no finding without an observed transition - false
  alarms on every modern site would bury the real ones - cost if wrong: a few users keep a password
  that was exposed before we started watching.

### 3.7 Findings

One new `Check::Transport` (`"transport"`), `Check::ALL` grows to 18. Per login item, using the
observation of its primary host. Rows are read top to bottom; the first match wins:

| Site state | Item state | Finding | Advice |
|------------|------------|---------|--------|
| classic | has a passkey | none | |
| classic | site accepts passkeys (site directory) | yes | "Switch to a passkey" |
| classic | no 2FA on the item, site supports 2FA | yes | "Turn on two-factor authentication" |
| classic | no 2FA, site support unknown | yes | "Turn on two-factor authentication if the site offers it" |
| classic | has 2FA | yes, low | "Your 2FA protects this account; switch to a passkey when the site allows it" |
| pq with `pq_since` | password last changed before `pq_since` | yes | "This site is now quantum-safe. Change your password: the old one may have been recorded." |
| pq | otherwise | none | |
| unknown | | none | |

`Detail::Transport { kex, tls_version, cert_key, hsts, pq_since, advice }`. The card also shows,
as information on the same row and never as separate findings: RSA certificate, TLS 1.2, no HSTS.
The password change date is the newest `replaced_at` in `password_history`, otherwise the item's
`created_at`.

### 3.8 Importance

- New bundled file `data/site-categories.json`: about 500 domains (eTLD+1) tagged `bank`, `email`,
  `health`, `government`. Built by hand from public lists, reviewed, sorted, with a test that every
  entry is a valid eTLD+1 and appears once.
- Also counted: the item type Bank; and keywords in the host (`bank`, `banque`, `credit`, `mail`,
  `health`, `sante`, `clinic`, `hopital`, `pharma`, `impots`, `gouv`, `gov`).
- Severity: classic site with no 2FA and category bank, email or health = `High`; other classic
  site with no 2FA = `Medium`; classic site with 2FA = `Low`; the "now quantum-safe" finding =
  `Medium`. The card sorts by severity, then category, then name.
- The score (`score.rs`) weighs `transport` like `missing_2fa` (it does not double count an item
  already flagged `missing_2fa`: the higher of the two counts).

### 3.9 Swift surfaces

- `TransportProbe` actor in VaultKit, next to `WatchtowerFetcher`, with a protocol for tests (a
  fake that returns canned bytes).
- `WatchtowerModel.run`: the probe runs only when opted in, after the offline pass, in parallel
  with the HIBP fetch; then the second pass.
- `WatchtowerCard.Source.transport` with its `unavailableNote` ("Turn on the encryption check to
  see this"), one card in `all`, strings in fr/en/es/it (de/ko/zh-Hans `needs_review`), an asset
  `watchtower-transport`.
- Row detail: state ("Quantum-safe since 3 Dec", "Classic: X25519"), certificate, TLS, HSTS, and
  the advice with its action button (add passkey, set up 2FA: existing flows). In Part B the "now
  quantum-safe" row gains "Change it for me".

### 3.10 Testing (Part A)

- Rust unit tests: `client_hello` structure (lengths, extensions, the 1216-byte share, SNI);
  `parse_server_hello` on recorded fixtures: a Cloudflare TLS 1.3 PQ ServerHello, a classic
  `x25519` ServerHello, a HelloRetryRequest for `X25519MLKEM768`, a TLS 1.2 ServerHello, an alert,
  split records, truncated and garbage input (never a panic).
- A fuzz-style property test on `parse_server_hello` (random bytes, never panics).
- Check logic: every row of the table in 3.7, severity and ordering, history transitions, score.
- Fixture capture: a small script records real ServerHello bytes from public hosts once, and the
  fixtures are committed. The tests never touch the network.
- Swift: `TransportProbe` against a local TLS server in the VaultKit tests (classic only, since the
  test server cannot speak ML-KEM); trust parsing on bundled certificates; opt-in and offline
  gates in `WatchtowerModel`.
- One manual run on the simulator with three real sites (one PQ, one classic, one TLS 1.2 if
  found), screenshot of the card.

## 4. Part B: "Change it for me" (Pro)

### 4.1 Trigger and gates

- A button on a login item's detail and on the "now quantum-safe" finding.
- Pro: new `ProFeature.changeForMe` (tier Pro), gated with `AppModel.unlock(.changeForMe)`.
- A mission in the OP-32 shape: `sites` = the item's eTLD+1, duration 10 minutes, request hash.
  Opened with the same approval race as OP-32 and OP-28 (external action, strong auth, never
  remembered): Face ID on the iPhone; from the Mac, the request goes to the iPhone over the
  existing channel.
- One change at a time per account.

### 4.2 Flow

The page runs in a WKWebView inside Cleon (macOS and iOS), with a non-persistent
`WKWebsiteDataStore`, visible to the user the whole time.

1. Open `https://<site>/.well-known/change-password`. Follow redirects within the mission's site.
   If the answer is 404, or lands on the home page with no password form, hand over: "Go to the
   password change page, I will take it from there." (No per-site URL list in this version.
   Ruling: well-known only, then hand over - the list would rot - cost if wrong: more hand-overs.)
2. If a login form appears, fill it with the item's current credentials (the existing `fill_plan`
   engine), submit, then go on.
3. Generate the new password with the site's rules (`site_password`, `passwordrules`).
4. **Save before submit.** The item is saved with the new password as its current password; the
   old one goes to `password_history` (automatic on save); the tag `onepass:pending-change` is
   set. If the app stops at any point, both values are in the vault and synced. The user is never
   locked out.
5. Fill current, new and confirmation fields (`fill_plan`, intent `Reset`) and submit.
6. Decide the outcome from the page: the password fields are gone, or a success URL or text
   appears, and no error text near the fields. On success: remove the tag. On a rule rejection:
   put the old password back as current, draw a new one, retry once, then hand over. On anything
   unclear: keep both values, keep the tag, and say so ("I could not confirm. Try logging in with
   the new password; the old one is in history.").

### 4.3 Hand over, never bypass

- CAPTCHA (reCAPTCHA, hCaptcha, Turnstile frames, challenge text): pause, banner "Your turn", the
  user solves it in the same view; the agent resumes when the challenge is gone. The agent never
  tries to solve or skip a CAPTCHA.
- 2FA code: if the item holds a TOTP secret, Cleon fills the code (the user's own data). Otherwise
  hand over.
- Email confirmation: hand over. The item keeps `onepass:pending-change`, and the existing
  `pending_unused` style check reminds the user after 7 days.
- The mission ends at success, cancel, or after 10 minutes. The page cannot leave the mission's
  site: navigation elsewhere ends the mission and hands over.

### 4.4 Robust to odd forms

- New change-password variants in the lab generator (`extension/lab/gen`): two steps (current
  password first), shadow DOM, iframe, fields with no `name` or `autocomplete`, labels in fr, en,
  es, it, de, hidden confirmation field, icon-only buttons, password rules shown only after a
  failed submit.
- Retrain the field classifier with these variants (`ml/`), compare on the bench
  (`ml/onepass_ml/bench_compare.py`) with the current model, keep it only if no existing class
  gets worse.
- Five local test sites served on `localhost`, one trap each:
  1. classic form with `autocomplete` (baseline);
  2. two steps plus shadow DOM, no `name` attributes;
  3. form inside an iframe, rules shown after a failed submit;
  4. TOTP step before the change;
  5. CAPTCHA, then email confirmation.
- The page script is shared JavaScript, tested with Playwright against the five sites, plus one
  XCTest that drives a WKWebView against site 1.
- Done when sites 1 to 3 change the password end to end (vault updated, tag removed, the site
  accepts the new password), site 4 completes with the item's TOTP, and site 5 hands over cleanly
  at the CAPTCHA and at the email step.

## 5. Out of scope

- Probing from the Watch, the browser extension, or Android.
- Per-site change-password URL list.
- An MCP `change_password` tool for external agents (possible after OP-32 merges).
- Any server-side probing or crowd data of site states.

## 6. Risks

- Middleboxes or servers that reject a ClientHello with a large key share: the verdict is
  `unknown`, never `classic`, so no wrong advice.
- iOS 26 "temporary compatibility mode" changes nothing here: the probe uses its own ClientHello.
- The "now quantum-safe" finding needs two probes over time, so it shows only after the user has
  had the probe on for a while. The card says so.
- Part B depends on OP-32 landing; if OP-32 changes `Mission`, Part B follows it.
