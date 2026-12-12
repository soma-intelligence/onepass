# Wireless transfer to a device outside the Apple ecosystem (OP-18)

Date: 2026-12-04. Status: decided (owner away, rulings below), phase 1 built on `feat/wireless-transfer`.

## 1. Need

Send a few items from an unlocked Cleon on iPhone or Mac to an Android phone, a Windows or Linux PC, without iCloud and without any Apple service. End-to-end encrypted, no account needed on the receiving side. Receiving side: a web page or the existing CLI.

Backlog entry: `docs/backlog.md`, "Transfert sans fil vers un appareil hors écosystème Apple" (2026-10-26). That entry describes a full device transfer (pairing, LAN, ML-KEM channel, Secret Key delivery); it needs a Cleon client on the target, which does not exist outside Apple yet (no Android app, Windows CLI not ported, no standalone extension). This card is the smallest secure subset that works today: items, not the vault.

## 2. Options weighed

| Option | Verdict |
|---|---|
| Local HTTP server on the sender, QR with URL and key | Refused. A page served over plain `http://192.168.x.y` is not a secure context: no WebCrypto in the browser; and a LAN attacker can serve its own script and read the key from the fragment. An HTTPS page cannot fetch from it (mixed content, Private Network Access). |
| Relay server holding the ciphertext, key in the QR | Refused for phase 1: needs a deployed service (owner step, cost, App Privacy change). The share-link plan of 2026-11-07 covers it later. |
| Bluetooth (Web Bluetooth) | Refused: the browser can only be a central, the iPhone app would have to be a peripheral with a custom GATT service; no support on Firefox or iOS browsers, flaky on Windows. |
| Receiver shows a public key QR, sender encrypts to it, then shows the result as QR | Refused for phase 1: the receiving browser must scan QR codes with its camera (`BarcodeDetector` is missing on Windows and Linux Chrome and on Firefox), so a JS QR decoder would be vendored. |
| **QR codes carrying the encrypted items, opened by a static HTTPS page** | **Chosen.** Works with the camera app of any phone and with any desktop browser (open the link). No server sees anything: the frame is in the URL fragment, which browsers never send. No new dependency. |

## 3. Design

### 3.1 Frames

The sender turns the chosen items into `TransferItem { t: title, f: [{ l: label, v: value, c: concealed }], u: [urls], n: notes }`. Passkeys, SSH private keys, files and locations stay behind.

Items are packed greedily into frames of at most 1,200 characters of link, at most 16 frames. Each frame is self-contained:

```
https://somalabs.me/t/#CT1.<index>.<count>.<key>.<sealed>
key    = base64url(32 random bytes), fresh per frame
sealed = base64url(nonce (12) || AES-256-GCM(key, nonce, aad, json({exp, items})))
aad    = "cleon/transfer/v1" || (index - 1) || count
exp    = now + 600 s
```

The AAD binds a frame to its position; the JSON is checked field by field on open. The Rust core (`onepass_core::transfer_link`) and the page (`web/transfer/transfer-core.mjs`) implement the same rules; a vector sealed by the core is opened by both test suites.

### 3.2 Receiver page

`web/transfer/`: `index.html`, `transfer-core.mjs` (pure), `transfer-page.mjs` (DOM), `style.css`. No dependency, no build step.

- The fragment leaves the address bar (`history.replaceState`) before decryption.
- CSP `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'none'; img-src 'none'`: the page can make no request at all. `referrer` no-referrer, `noindex`.
- Text only (`textContent`), never `innerHTML`: item content cannot inject markup.
- Concealed values masked until "Show"; "Copy" per field. No download, no storage.
- French, English, Spanish, Italian, picked from the browser languages.
- An expired frame still shows, with a warning: expiry is a reminder, not a protection (the key is in the frame).

### 3.3 CLI

`onepass transfer open` reads a frame link from standard input (never from the command line: process lists are readable by other accounts) and prints the items, concealed values included only with `--reveal`.

### 3.4 Apple side

- `Session.transferFrames(itemIds, base)` (FFI) returns the links; `VaultSession.transferFrames(itemIDs:)` (VaultKit).
- `TransferQRCode.image(for:)` renders a link as a QR code (Core Image, correction level M).
- Phase 1 has no screen yet: see section 5.

## 4. Rulings

- T1. Ruling: phase 1 transfers items, not the vault and not the Secret Key. - Why: there is no Cleon client to receive a vault outside Apple; a Secret Key on a foreign device would be the most sensitive move of all. - Cost if wrong: users wanting a full device setup wait for the Android or Windows client, which will reuse the pairing protocol (backlog).
- T2. Ruling: the QR code is the secret, and the UI says so: shown only after an explicit tap on one item list, full screen, hidden after 60 s or when the app goes to the background, never in a screenshot-able share sheet. - Why: anyone who photographs the screen reads the items, exactly as with a revealed password. - Cost if wrong: if a stronger channel is wanted, the receiver-key option of section 2 replaces the frame format, the page stays.
- T3. Ruling: the receiver page is hosted at `https://somalabs.me/t/` as four static files, by the owner. - Why: our domain, HTTPS (WebCrypto needs a secure context), no server logic. Hosting is an outward action outside this agent's mandate. - Cost if wrong: the base URL is one constant; until hosted, the page works from a local copy (`file://` is a secure context in Chrome and Firefox) and the CLI receives.
- T4. Ruling: AES-256-GCM with a fresh random key per frame, not the core's blob format. - Why: the page must decrypt with WebCrypto alone; GCM is the one AEAD every browser has; a fresh key per frame makes nonce reuse moot. - Cost if wrong: none for security; a format change bumps `CT1`.
- T5. Ruling: 1,200 characters per link, 16 frames, an item larger than one frame refused. - Why: phone cameras read such codes at arm's length; long notes or keys are better sent another way. - Cost if wrong: a big item needs splitting by hand; chunking across frames can come later.
- T6. Ruling: no download or "save as CSV" on the page. - Why: a plaintext file on a foreign disk outlives the tab. - Cost if wrong: users copy field by field.
- T7. Ruling: browser history may keep the first URL with its fragment on some browsers despite `replaceState`; the page tells the user to close the tab, and the guide suggests a private tab. - Why: no page can erase history entries. - Cost if wrong: a later visitor of that browser's history could reopen the items; short of a relay (section 2), only the receiver-key option avoids it.

## 5. Out of scope for phase 1, left in the card

- The SwiftUI screen (choose items, full-screen QR carousel with the warnings of T2) and its entry in the item menu.
- Hosting the page (T3) and a guide page in `docs/guides/`.
- The receiver-key and relay variants of section 2.

## 6. Tests

- Core: round trip, packing into ordered frames under the link limit, refusals (empty, too large, too many), tampering (moved frame, flipped byte), bad shapes, field selection from an item, the shared vector.
- Page: `node --test web/transfer/test`: the core's vector opens, round trip, moved frame refused, bad shapes, wrong item shapes.
- FFI: frames for saved items open again.
- CLI: `transfer open` on standard input.
