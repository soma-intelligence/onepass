# Cléon Business: roster-bound member access (E2 part) and SSO membership (E5a)

Card OP-4. Builds on the enterprise spec `2026-10-30-enterprise-design.md`
(sections 5, 6 and 8) and on the E0 and E1 code already on main. Written
2026-12-04 while the founder was away: every open question was decided by
the most prudent, reversible option and recorded as a ruling (`Ruling:
decision - why - cost if wrong`).

## 1. Where things stand

- E0 (org store on the mailbox) and E1 (identity, lineage, signed roster,
  roles, managed accounts, pinning, native console v0) are on `origin/main`
  (merge `f926a49ff`). The proto wasm was rebuilt by CI (`b697c8ddf`); the
  mailbox workflow is green on main, `org_e2e`, `deno check` and the SQL
  suite included. The board line "branch not pushed, CI red" is stale.
- The native console already signs every member change: invite, accept,
  roles, suspend, reactivate, remove, make owner (`OrgMemberDetailView`,
  `OrgClient.edit_roster`).
- Open from E1 (R38, R42): which org mailbox credential belongs to which
  member is known only from the stored join request and the accepting
  device's local file. A device that did not accept the member, or a
  hostile server, can point an access change at the wrong credential.

## 2. Member credential in the roster (E2 part)

`OrgMember` gains `mailbox_credential: [u8; 32]`, the Ed25519 public key of
the member's org mailbox credential, appended after `devices`.

- Shape: zero while `Invited`; zero allowed on any other state (founding and
  lineage owners use the mailbox they created and have no member
  credential); a non-zero key is unique in the roster.
- Activation (`activate_member`) copies the verified join request's
  `mailbox_credential`.
- Changing a non-zero key later needs the same right as taking over the
  member's devices (R7a: the signer can grant every role the member holds);
  an Admin never changes an Owner's key; a member never changes its own.
- `Removed` keeps the key, so any admin device knows what to revoke.
- Access follows the signed roster: `follow_access` takes the credential
  from the pinned roster when it is non-zero, and falls back to the E1 path
  (recorded grant, then verified request) only for a zero key.

Ruling B1: change the postcard format in place, no new `ORG_FORMAT` - no
organisation exists on any server yet (migrations never applied), so there
is nothing to stay compatible with - cost if wrong: an org created from a
dev build before this change must be recreated.

Ruling B2: store the public key, not a hash - granting needs the key itself,
32 bytes, no secret - cost if wrong: none (a hash would hide nothing the
server does not already hold).

## 3. SSO membership (E5a)

### 3.1 What SSO does and does not do

SSO answers one question: "is this person, right now, an active user of the
company's identity provider?". It is used for two things:

1. **Joining**: an organisation can require that a join request carry an ID
   token from its IdP. An admin device verifies the token itself (issuer
   pinned in a signed record, signature against the IdP's own JWKS fetched
   by the device, nonce bound to the join request) before it can accept.
2. **Online access gate**: an organisation can require a live SSO session
   for members to read the org mailbox. The server verifies an ID token and
   opens a session for that credential for `session_hours`; without one,
   reads answer `forbidden`. Disabling the user in the IdP closes online
   access when the session ends.

SSO never holds, wraps or releases a vault key. Accounts keep their own
2SKD unlock. The server and the IdP together still cannot decrypt anything.

Ruling S1: ship SSO as membership proof and online gate first (E5a); the
cryptographic unlock of spec 6.4 (ARK, `k_loc`, `k_srv`) comes in E5b - it
reuses E5a's verifier and config untouched, and needs Secure Enclave work
and a new account parameter format that must be tested on devices - cost if
wrong: until E5b, members still type their own password; SSO does not
replace it.

Ruling S2: the online gate is a server check, not cryptography, and the app
says so (spec E17) - a hostile server can skip it, as it can already refuse
or serve reads - cost if wrong: none beyond what the server can already do.

### 3.2 Providers

OIDC only (spec E28: SAML later). Three presets plus generic:

| Provider | Issuer | Domain check |
| --- | --- | --- |
| Google Workspace | `https://accounts.google.com` | `hd` claim must equal an allowed domain |
| Microsoft Entra ID | `https://login.microsoftonline.com/{tenant}/v2.0` | `tid` must equal the tenant; email or `preferred_username` domain allowed |
| Okta | `https://{org}.okta.com` or a custom authorization server URL | email domain allowed, `email_verified` true |
| Generic OIDC | any `https` issuer | email domain allowed, `email_verified` true |

Ruling S3: one IdP per organisation (spec E27) - simpler, matches v1 - cost
if wrong: groups with two directories wait.

Ruling S4: the app is a public client with PKCE (S256), redirect
`me.somalabs.onepass.sso:/callback`; no client secret anywhere - a secret in
an app is not secret - cost if wrong: an IdP that refuses public clients
needs E8's server-side exchange.

### 3.3 Signed SSO configuration (record kind 33)

```
SsoConfigBody { format: 1, org_id, seq, prev_hash, roster_seq,
                provider: Google | Entra { tenant } | Okta | Generic,
                issuer, client_id, domains: Vec<String>,
                join: Off | Required, session_hours: u16 (0 = no gate) }
SignedSsoConfig { body, signer: DevicePublic, sig: HybridSignature }
```

- Signed under `onepass/org-sso/v1` by a device of an Active `Owner` or
  `Admin` of the roster at `roster_seq` (the pinned roster or older).
- Chained like the roster: `seq` grows by one, `prev_hash` is the previous
  body hash; a lower `seq` or a fork is refused (`OrgRosterRollback` reused
  as rollback).
- Strict shape: issuer `https://`, at most 256 bytes, no fragment, no
  query; client id 1 to 256 printable bytes; 1 to 16 domains, lower case,
  each a hostname; `session_hours` at most 168; Google issuer fixed,
  Entra issuer must name the tenant.
- Stored as mailbox record kind 33, id zero, written by the admin device
  through the existing commit path; the server also keeps a JSON copy for
  its gate (3.5).

Ruling S5: only Owner and Admin publish SSO settings, not PolicyManager -
policies (E3) do not exist yet and the SSO issuer decides who may join -
cost if wrong: a PolicyManager asks an Admin.

### 3.4 Join proof

- `SignedJoinRequest` gains `sso_proof: Vec<u8>` (empty: none, at most
  8 KiB), outside the signed body.
- Nonce: `base64url(SHA-256("onepass/org-sso-join/v1" || postcard(body)))`.
  The member's app runs the OIDC flow with that nonce after building the
  body and before posting.
- The admin device verifies: compact JWS, `alg` RS256 or ES256 only (no
  `none`, no HMAC), `kid` found in the JWKS it fetched itself from the
  pinned issuer's discovery document, issuer equal to the signed config,
  `aud` contains the client id (and `azp` equals it when there are several
  audiences), `exp` in the future and `iat` not more than 5 minutes ahead
  (5 minutes of skew), nonce equal, provider domain rule (3.2). Result:
  `issuer`, `subject`, `email`.
- With `join: Required`, Accept refuses a request without a verified proof
  (`Integrity(OrgSsoRequired)`); the console shows "Vérifié par Google
  Workspace : alice@corp.com".

Ruling S6: the ID token travels unsigned next to the signed body - its own
IdP signature and the nonce bind it to that exact body - cost if wrong:
none (a replayed token names a different nonce).

Ruling S7: an expired proof is still accepted at review time if it was
valid when the request was issued (`exp` checked against the body's
`issued_at` plus the skew), so an admin can review a request the next day -
cost if wrong: a user disabled in the IdP after joining is caught by the
online gate, not by the review.

### 3.5 Server

Migration `20261204120000_mailbox_org_sso.sql`:

- `org_sso(mailbox_id, issuer, client_id, provider, tenant, domains[],
  session_hours, updated_at)`: written by `api_org_sso_set` (manager of an
  org account mailbox), read by `api_org_sso_get` (any credential).
- `org_sso_sessions(mailbox_id, credential_id, subject, email, expires_at)`:
  written by `api_org_sso_session` after the edge function verified the
  token; a credential has at most one session.
- `_authenticate` gains the gate: on an org account mailbox whose
  `session_hours > 0`, a caller below the manager role without a live
  session gets `forbidden`, except on the session route itself.

Edge function (JSON, spec 7.6), all signed like every mailbox route:

- `PUT /v1/mailboxes/{m}/org-sso` (manager): set or clear the config.
- `GET /v1/mailboxes/{m}/org-sso`: read it.
- `POST /v1/mailboxes/{m}/org-sso/session` `{ id_token }`: the function
  fetches the issuer's discovery document and JWKS (cached 10 minutes,
  `https` only, 64 KiB cap, 5 s timeout), verifies the token as 3.4 does
  (nonce: `base64url(SHA-256("onepass/org-sso-session/v1" || credential id
  || request nonce))`), then opens the session. Answer: `{ expires_at }`.

Ruling S8: the session nonce is bound to the credential and the signed
request's own nonce - a token stolen from another flow does not open a
session for another credential - cost if wrong: none.

Ruling S9: JSON routes, no proto wasm change - avoids recommitting the wasm
artifact for three admin routes, as spec 7.6 already allows JSON for
administration - cost if wrong: two encodings on the server.

### 3.6 App

- Organisation settings, for Owner and Admin: a "Connexion unique (SSO)"
  section: provider, tenant or domain, client id, allowed domains, "Exiger
  le SSO pour rejoindre", "Session SSO obligatoire" with hours. Publishing
  asks for presence, signs the record, then sets the server copy.
- Join sheet: when the org's SSO config says Required, "Continuer avec
  Google Workspace" runs `ASWebAuthenticationSession` (PKCE, nonce of 3.4)
  and attaches the ID token.
- Join request sheet (admin): shows the verified IdP identity or the
  refusal reason.
- Member side: before reading the org mailbox, when the config has
  `session_hours > 0` and no live session, the app runs the OIDC flow with
  the session nonce and posts it.

### 3.7 What Quentin must do before a real company uses it

Register an OAuth client per provider (Google Cloud console, Entra app
registration, Okta app) with the redirect `me.somalabs.onepass.sso:/callback`,
apply the migrations to the hosted project, deploy the edge function. None
of this is done by this change.

## 4. Tests

- Core: roster shape and rules for `mailbox_credential` (zero while
  invited, unique, set on activation, takeover rules, owner protection);
  OIDC verifier with RSA and P-256 keys made in the test (good token, every
  claim wrong one at a time, `alg` none and HS256, unknown `kid`, bad
  signature, Entra tenant, Google `hd`); SSO config shape, signer roles,
  chain and rollback.
- FFI: `org_e2e` extended: access follows the roster key; SSO config
  published and read back; Accept refused without proof when required.
- SQL: config set/get roles, session gate on and off, manager exempt,
  expired session refused.
- Deno: token verification, discovery and JWKS fetch with a fake fetch,
  route answers.
