# Emergency sheet and temporary share links

Date: 2026-12-04. Status: decided in autonomy (fan-out run of 2026-12-04, the founder away; every open question is settled by a Ruling in section 8, picking the most prudent and reversible option). Card: OP-40.

## 1. Goal

Two features that answer "someone needs one of my secrets now":

1. **Emergency sheet ("Urgence").** The user marks existing items as emergency items and, inside each, the fields that matter (the alarm code, the blood type note, the insurance number, the guest Wi-Fi password). An "Urgence" view lists those items with only the marked fields. It reads from the local vault, so it works offline. The Apple Watch shows the same sheet read-only. Nothing of it ever reaches a lock screen without unlock.
2. **Temporary share link.** The user shares one item (or a few of its fields) through a link that a person without Cleon can open. The link dies by itself after a time and/or a number of opens, and the owner can revoke it. The owner always sees the list of active links, is told when a link is opened, and revokes in one gesture.

Out of scope for this card (section 7 writes it as a later phase): delayed emergency access for a trusted contact (an inheritance-like flow).

## 2. Finding: there is no share link on main

The brief asked to extend the existing share link. On `origin/main` (d546f1d84) there is none:

- `ProFeature.shareLink` exists, but it gates adding a contact *by link* to a shared vault (`ShareVaultSheet`), a Cleon-to-Cleon share.
- `send::ItemSend` sends a signed copy of one item to a *contact* (a Cleon account), with an expiry up to 30 days.
- The mailbox has **invite drops** (`20261101120000_mailbox_drops.sql`, `onepass-mailbox::drops`, `ContactInviteDrops`): a 16 byte random id that travels in a link is the only key, the server holds opaque bytes for 72 hours, a delete closes the drop.
- Project memory of 2026-11-07 says the share link for people without Cleon was brainstormed (Supabase, key in the URL fragment, server keeps ciphertext, expiry and an atomic open counter) with no spec or code.

So this card **extends the invite drop design** (same server, same "the id is the only key" rule, same IP rate limits, same client layering core client, FFI, VaultKit protocol with an in-memory fake) with a new object, the link share, that adds what a drop lacks: a chosen expiry, an atomic open counter, an owner token to revoke and read status.

## 3. Emergency sheet

### 3.1 Core model

Reserved tags, like `onepass:travel-hidden`:

- `onepass:emergency` on an item: it is on the emergency sheet.
- `onepass:emergency-field:<field id>` once per marked field.

`Item::is_emergency()`, `set_emergency(bool)`, `emergency_fields() -> Vec<String>`, `set_emergency_fields(&[String])` read and write them without duplicates. No item format change: the marks are sealed and synced with the item, and an older client keeps them intact (it never drops unknown tags). On the FFI, `FfiItem` gains `emergency: bool` and `emergency_fields: Vec<String>`, and `FfiItemSummary` gains `emergency: bool` (all defaulted); the reserved tags are removed from `tags` on the way out and put back from the fields on the way in, as for Travel Mode.

`emergency::sheet(items)` builds the sheet: live items (not trashed, not archived, not behind a reprompt, not travel guarded while travelling, not in a vault hidden from the device) that carry the tag, sorted by title, each with its title, subtitle and the marked fields in section order. A marked field that no longer exists, is empty, or has a kind that is never shown (passkey, SSH key, file, item link, one-time code seed) is skipped. Secret kinds (password, concealed, card number and PIN, recovery phrase) come out flagged `concealed`: the view masks them until a tap.

### 3.2 App

- Item detail, "..." menu and the editor's options card: "Fiche d'urgence" toggle; when on, a list of the item's showable fields with a checkbox each.
- An "Urgence" entry in the browse list (phone and Mac) opens the sheet: one card per item, the marked fields only, concealed ones masked with tap to reveal, a copy button per field. Empty state explains how to mark an item.
- The sheet is a view of the unlocked vault. No widget, no Control, no Live Activity, no notification and no Spotlight entry carries it.

### 3.3 Apple Watch

The companion payload (`companion::CompanionPayload`) gains a trailing `emergency: Vec<CompanionEntry>` built from the same sheet (at most 20 entries, values over 1 KiB skipped). Older payloads decode through a legacy fallback (no `emergency`). The Watch shows an "Urgence" section above the list when it is not empty, read-only, concealed values behind a tap. The Watch already shows nothing before its own passcode unlock and before the phone sent a payload sealed to the Watch key; the sheet follows those states, and the Watch widgets never get it.

## 4. Temporary share links

### 4.1 Flow

1. In item detail, "Partager par lien" (Pro, `ProFeature.shareLink`): the user picks the fields to include (title always), an expiry preset and an open limit.
2. The core seals the selection under a fresh random 32 byte key, picks a random 16 byte link id and a random 32 byte owner token.
3. The app uploads `(link id, SHA-256(owner token), ciphertext, expiry, max opens)` to the mailbox (`PUT /v1/links/{id}`), then shows the link once in the share sheet: `https://<viewer host>/s#1.<id b64url>.<key b64url>`. The key lives only in the fragment, which browsers never send to a server.
4. The device keeps a local registry entry: link id, owner token, item id, title, server, created, expiry, max opens, last seen opens, revoked. It never keeps the content key: a lost link is revoked and made again.
5. The guest opens the link; the viewer page asks for a tap ("Afficher"), then `POST /v1/links/{id}/open`, which atomically counts one open and returns the ciphertext; the page opens it with the key from the fragment. When the count reaches the limit the server deletes the ciphertext at once.
6. The owner's app polls `POST /v1/links/{id}/status` (owner token in the body) for every active entry when it comes to the front and on background refresh; a higher count posts a local notification "Lien ouvert : <title> (n sur m)". "Liens actifs" lists every entry with its state; a swipe or one button revokes (`POST /v1/links/{id}/revoke`, which deletes the ciphertext).

### 4.2 Wire format

- Plaintext: postcard of `LinkSharePayload { v: 1, title, item_type, fields: [ { label, value, concealed } ] }`, at most 8188 bytes (`link_share::MAX_PLAINTEXT`), so the sealed blob with padding stays under the 16 KiB server cap. A field whose value is over 2048 bytes is left out (never cut).
- Blob: the core blob format (`crypto::aead::seal`, AES-256-GCM-SIV with key commitment and padding), `BlobKind::LinkShare = 24`, AAD `blob_id = link id`, no vault id, schema 1. No new cryptography.
- Link fragment: `1.<base64url(link id)>.<base64url(key)>`, no padding. `link_share::parse_fragment` refuses anything else.
- PUT body: `owner_hash (32 bytes) || ttl_secs (u32 big endian) || max_opens (u8) || sealed`. The 37 byte header is checked before SQL.
- Open: `POST /v1/links/{id}/open` with an empty body. `200` with `application/octet-stream` and headers `x-onepass-opens` and `x-onepass-max-opens`; `404` once the link is expired, used up or revoked. There is no GET route, so a link preview bot cannot burn an open.
- Status: `POST /v1/links/{id}/status`, body = the 32 byte owner token. Answer: 11 bytes, `opens (u8) || max_opens (u8) || expires_at (i64 big endian, Unix seconds) || state (u8: 0 active, 1 expired, 2 used_up, 3 revoked)`.
- Revoke: `POST /v1/links/{id}/revoke`, body = the owner token, `204`; again `204` when already closed.

### 4.3 Server (mailbox migration `20261204120000_mailbox_link_shares.sql`)

Table `onepass_mailbox.link_shares (link_id bytea(16) pk, owner_hash bytea(32), data bytea null, created_at, expires_at, max_opens smallint 1..10, opens smallint, revoked_at, closed_at)`, RLS keyed on a new `onepass.link` context like drops. Functions, all with an IP key and the shared minute bucket, granted to `onepass_mailbox_api` only:

| Function | Result |
|---|---|
| `link_put(id, owner_hash, data, ttl_secs, max_opens, ip_key)` | `ok`; `conflict` when the id exists; `malformed`; `too_large` (over 16 KiB); `rate_limited` (also 20 creations a day per IP key) |
| `link_open(id, ip_key)` | `ok` with the bytes, `opens` and `max_opens`; `not_found` when absent, expired, revoked or used up. The count and the burn happen in one row lock. |
| `link_status(id, owner_token, ip_key)` | `ok` with `opens`, `max_opens`, `expires_at`, `state` (`active`, `expired`, `used_up`, `revoked`); `not_found` for an unknown id or a wrong token (one answer for both) |
| `link_revoke(id, owner_token, ip_key)` | `ok` (idempotent); `not_found` as above |
| `link_maintenance(now)` | janitor or postgres only: drops the bytes of expired rows, deletes rows closed more than 7 days ago |

A new pg_cron job `onepass-mailbox-link-shares` runs `link_maintenance()` every minute when pg_cron is present; the main `maintenance()` is not replaced. The edge function `mailbox` routes `PUT /v1/links/{id}` (body capped at 16 KiB plus a small header, read before SQL), `POST /v1/links/{id}/open`, `POST /v1/links/{id}/status`, `POST /v1/links/{id}/revoke`. Nothing is deployed by this card.

## 5. Abuse safeguards (council finding)

- The owner always sees active links (registry on the device that made them, listed in "Liens actifs", badge count in Settings).
- Every open is counted server side before the ciphertext leaves; the owner is notified on the next poll.
- Revoke is one gesture and deletes the ciphertext on the server at once.
- Hard limits: at most 30 days, at most 10 opens, at most 16 KiB, 20 links a day per IP.
- The link holds only the fields chosen at share time, not the item: later edits never leak, and no secret beyond the chosen fields ever leaves the device.
- A link preview robot cannot burn an open: the viewer fetches only on a tap, with a POST.

## 6. Security notes

- The server never sees the key, the title or the fields; it sees the link id, a hash of the owner token, sizes, times and IPs (as for drops).
- Anyone holding the full link reads the content until it dies: that is the feature. The UI says so next to the share button.
- The owner token only reads status and revokes; losing it (device lost) leaves the link to die on its own expiry, at most 30 days.
- Emergency sheet values are as protected as the vault: they appear only in the unlocked app and on the unlocked Watch.

## 7. Later phase (not built): delayed emergency access for a trusted contact

Kept for a later card, with these safeguards fixed now:

1. The owner names a trusted contact (an existing verified Cleon contact) and a delay (24 hours to 30 days, default 7 days).
2. The contact can *request* access; nothing is released before the delay runs out.
3. The owner is notified at the request, then daily until the delay ends, on every device, by push and email.
4. The owner can veto with one gesture at any time before release; a veto ends the request and tells the contact.
5. What is released is a chosen set of items (the emergency sheet by default), sealed to the contact's pinned KEM key, never the account.
6. The UI never presents this as a will or a legal instrument: no "heritage", "testament" or "legal" wording, a note that it has no legal value.
7. Abuse checks: a contact added less than 7 days ago cannot request; every request, veto and release is in the item timeline and the account's security log.

## 8. Rulings

- Ruling: build the link share on the invite drop design as a new `link_shares` object, not as extra drop slots - drops have a fixed 72 h life, no counter and no owner, and changing them would touch contact invitations - cost if wrong: one more table and four routes to merge later.
- Ruling: emergency marks are reserved tags (`onepass:emergency`, `onepass:emergency-field:<id>`) - no vault format change, synced and sealed, old clients keep them - cost if wrong: a later migration to a typed field, mechanical.
- Ruling: only marked fields are shown; an item marked with no field shows its title only - the brief says only fields the user marks - cost if wrong: none, a default can be added.
- Ruling: passkeys, SSH keys, files, item links and one-time code seeds are never on the sheet or in a link, even if a tag names them - they are useless to a reader in an emergency and dangerous in a link - cost if wrong: a later opt-in.
- Ruling: items behind a reprompt and items with Travel Mode protection are left off the sheet and the Watch - the sheet must not bypass a protection the user chose - cost if wrong: a user unmarks the reprompt to see it there.
- Ruling: the sheet never reaches a lock screen, a widget, a notification or Spotlight - the brief forbids the lock screen and a medical-ID style surface needs its own threat model - cost if wrong: a later opt-in surface.
- Ruling: the Watch gets the sheet as a trailing list in the existing sealed companion payload, at most 20 entries - no new channel, the payload already follows the Watch unlock state - cost if wrong: entries beyond 20 missing on the Watch only.
- Ruling: link content is a snapshot of chosen fields, not a live item - edits after sharing must not leak - cost if wrong: the user shares again.
- Ruling: expiry presets 1 hour, 24 hours (default), 7 days, 30 days; open limits 1 (default), 3, 5, 10; no unlimited - prudent defaults, a burned link costs a new share - cost if wrong: presets are one table.
- Ruling: the device never keeps the content key - a stolen registry cannot read shared content - cost if wrong: the owner cannot show a link again and must share again.
- Ruling: the registry of active links is local to the device that made them - syncing owner tokens needs a vault record design - cost if wrong: on another device the owner does not see the link (it still expires).
- Ruling: the owner is notified by polling status plus a local notification, not by server push - push would bind a link to a mailbox and leak who owns it - cost if wrong: a notification arrives only when the app runs.
- Ruling: the link UI ships behind `LinkShareFeature.isEnabled = false` until the viewer page is hosted and the migration deployed - a link nobody can open must not reach users - cost if wrong: one flag to flip.
- Ruling: the viewer page is not built here; its host is still the open question of 2026-11-07 (somalabs.me/s, a subdomain or GitHub Pages) and it needs the core blob opener in WASM (WebCrypto has no AES-GCM-SIV) - no new crypto in JavaScript - cost if wrong: a later card builds it.
- Ruling: the emergency sheet is free, the share link is Pro (`ProFeature.shareLink`) - safety never pays (Cleon Pro spec rule 4), sharing is already Pro - cost if wrong: one line in `ProFeature`.
- Ruling: a wrong owner token and an unknown id get the same `not_found` - no oracle on which ids exist - cost if wrong: none.
- Ruling: link cleanup runs in its own `link_maintenance()` and cron job, not in a new `maintenance()` - replacing the main maintenance again is risky (three migrations chain it) - cost if wrong: one more cron line.

## 9. Tests

- Core: tag round trips, no duplicates, the sheet's filters and order, concealed kinds, excluded kinds; companion payload with emergency entries and the legacy decode; link seal and open round trip, wrong key, wrong link id, fragment parse and refusal, presets and limits.
- Mailbox SQL (`tests/link_shares_test.sql`): put, conflict, size cap, open counts and burns at the limit, expiry, revoke with the right and wrong token, status states, maintenance purge, grants.
- Mailbox routes (`routes_test.ts`): body cap without SQL, status mapping of the four routes.
- VaultKit: registry add, update from status, notification only on a higher count, revoke, prune of dead entries.
