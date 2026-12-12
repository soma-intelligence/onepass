# High-security vault locked by a hardware key (OP-17)

Date: 2026-12-04. Status: decided (owner away, rulings below), phase 1 built on `feat/yubikey-vault`.

## 1. Need

A personal vault marked "high security" opens only with a hardware security key (YubiKey or any FIDO2 key with the `hmac-secret` / WebAuthn PRF extension), on top of the normal unlock. Without the physical key, its content stays unreadable even with the master password, the Secret Key and a copy of the store. The rest of the account keeps the master password and Face ID / Touch ID. iPhone reads the key over NFC (or USB-C / Lightning), the Mac over USB.

Backlog entry: `docs/backlog.md`, "Coffre haute sécurité verrouillé par YubiKey" (2026-10-28).

## 2. What exists

- Vault key: a random 256-bit key, delivered to the account as a hybrid KEM envelope (`vault.rs`, context `"vault:" || vault_id`), stored in the `VaultKey` record. Items have their own keys wrapped by the vault key; the vault meta and manifest are sealed or signed with it.
- No hardware-key code anywhere. The core already serves the WebAuthn PRF extension for its own passkeys (`webauthn.rs`), and the cross-platform spec plans `hmac-secret` for Linux unlock (2026-10-30, question 9).
- Apple SDK: `ASAuthorizationSecurityKeyPublicKeyCredentialProvider` exposes `prf` on registration and assertion requests from iOS 26.4 and macOS 26.4 (headers of the 27.2 SDK). It speaks NFC on iPhone and USB on Mac.
- Memory of 2026-11-07: "if the key is lost, the Emergency Kit is enough" was ruled for hardware-key *account unlock* (a third factor added to the password). This card is different: the point of the vault is that the password and Secret Key are not enough. See ruling R3.

## 3. Design

### 3.1 The gated envelope

A gated vault stores, in place of the KEM envelope of its `VaultKey` record:

```
"OPHG" || 0x01 || postcard(GatedEnvelope)

GatedEnvelope {
  vault_id: Id,
  slots: Vec<GateSlot>,          // 1..=8
  recovery_salt: [u8; 32],
  recovery: Vec<u8>,             // seal(KEK_rec, HardwareGate, G)
  inner: Vec<u8>,                // seal(G, HardwareGate, kem_envelope)
}
GateSlot {
  kind: u8,                      // 1 = FIDO2 PRF (hmac-secret); others refused
  credential_id: Vec<u8>,        // 1..=1023 bytes
  label: String,                 // <= 64 bytes, "YubiKey 5C" ...
  salt: [u8; 32],                // the PRF input asked of the key
  wrapped: Vec<u8>,              // seal(KEK_slot, HardwareGate, G)
}
```

- `G` is a random 256-bit gate key, one per vault, never stored in clear.
- `KEK_slot = HKDF-SHA256(salt = slot.salt, ikm = prf_output, info = "onepass/hwgate/slot/v1" || vault_id || credential_id)`. `prf_output` is the 32-byte output the key returns for `slot.salt`.
- `KEK_rec = HKDF-SHA256(salt = recovery_salt, ikm = recovery_code (20 bytes), info = "onepass/hwgate/recovery/v1" || vault_id)`.
- Every seal is a regular committing blob (`crypto::seal`) of the new kind `BlobKind::HardwareGate = 25` (24 went to `LinkShare`, OP-40), AAD bound to the vault id.
- Decoding is strict: magic, version, whole buffer, every length bound. A buffer that starts with the magic but does not decode is `InvalidFormat("gated envelope")`, never a plain envelope.

Opening a gated vault: PRF output (or recovery code) -> `G` -> `inner` -> the ordinary KEM envelope -> `Vault::open`. The core is the only place that sees `G`, the KEKs and the vault key; Swift hands over the PRF output and drops it.

### 3.2 Repository behaviour

- `Repository` keeps the gate keys of this session in memory (`gate_keys: BTreeMap<Id, GateKey>`), never persisted.
- `vaults()` / `personal_vaults()` / `open_vaults()`: a gated vault whose gate key is not in memory is left out, like a vault parked by Travel Mode (no `VaultMissing`). With the gate key it is listed like any vault, with `Vault::is_gated() == true`.
- `gated_vaults()`: every gated vault on the store, with its slots (kind, credential id, label, salt) and whether it is unlocked. Enough for the app to ask the right key for the right salt.
- `create_gated_vault(meta, slot, prf_output) -> (Vault, RecoveryCode)`: a new vault, gated from its first write. Its gate stays unlocked for the session.
- `unlock_gate(vault_id, credential_id, prf_output)`, `unlock_gate_with_recovery(vault_id, code)`, `lock_gate(vault_id)`, `lock_all_gates()`.
- `add_gate_slot`, `remove_gate_slot` (never the last one), `renew_gate_recovery` (new code, old one dead): need the gate unlocked; each rewrites the `VaultKey` record at version + 1, same `G`, same vault key.
- Moving an item into a gated vault seals it under a fresh item key (the old item key may sit in older copies of the source vault).
- Refused on a gated vault: sharing it (`share_vault`), and a key rotation while one gated vault is locked (`Validation("vault", "hardware key locked")`). A rotation with every gate unlocked re-gates each new vault key under the same `G` and slots.
- Archives (backup, export, CSV) never contain a gated vault, unlocked or not: an archive would be a way around the key.

### 3.3 Apple side (phase 1)

- `HardwareKeyPRF` (VaultKit): registers a FIDO2 credential with the PRF extension and asks the key for `PRF(salt)` through `ASAuthorizationSecurityKeyPublicKeyCredentialProvider` (iOS / macOS 26.4+). Relying party: `somalabs.me`.
- `VaultSession` methods mirror the repository calls; the PRF output travels as `Data` into the FFI call and is not kept.

## 4. Rulings

- R1. Ruling: gating is set at vault creation only, never on an existing vault in place; items come in by a move with a fresh item key. - Why: the vault key of an existing vault already sits ungated in older records, iCloud history, retained rows of other devices and backups; gating it in place would protect nothing against those copies. - Cost if wrong: the user moves items instead of flipping a switch; an in-place option can be added later with a forced vault key rotation.
- R2. Ruling: no "turn off the key" in phase 1; the user moves items out to leave. - Why: lowering protection silently is the riskier direction, and moving out is already possible. - Cost if wrong: one more step for a rare action.
- R3. Ruling: recovery is a dedicated 160-bit recovery code per vault (32 base32 characters in groups of 4), shown once at creation and printable on its own sheet, not on the Emergency Kit. - Why: the brief says the content stays unreadable with the password and Secret Key; putting recovery on the Emergency Kit would void that. The 2026-11-07 ruling covered hardware-key account unlock, not this vault. - Cost if wrong: a user who loses every key and the sheet loses the vault (stated plainly in the UI); putting the code on the kit later is one line in the kit renderer.
- R4. Ruling: up to 8 keys per vault, at least 1; the UI asks for a second key right after creation but does not force it. - Why: the recovery code is the safety net; forcing two keys blocks users with one key. - Cost if wrong: more lost vaults without a spare key; making it mandatory is a UI change.
- R5. Ruling: FIDO2 PRF / `hmac-secret` only; the YubiKey OTP challenge-response (HMAC-SHA1) slot is reserved (kind 2) but refused. - Why: one mechanism, standard, works on every FIDO2 key and with Apple's API; OTP challenge-response needs vendor APIs on iOS. - Cost if wrong: owners of OTP-only keys cannot use the feature until kind 2 lands.
- R6. Ruling: the unlocked gate lives in memory for the app session and is dropped on lock, on background lock and after 5 minutes without use (app side timer), whichever comes first. - Why: short exposure, as the backlog asks. - Cost if wrong: one more NFC tap.
- R7. Ruling: AutoFill, Safari extension, Watch, MCP, CLI and every other process see no gated vault (their sessions hold no gate key). - Why: refuse by default; each process would need its own key tap. - Cost if wrong: users copy by hand from the app for these items.
- R8. Ruling: archives never include a gated vault. - Why: see 3.2. - Cost if wrong: a backup misses that vault; the vault still syncs and the recovery code still opens it on a new device.
- R9. Ruling: a key rotation (including `recover_rotate` after a loss) is refused while a gated vault is locked; the user unlocks it first (normal kit restore, unlock with the key or the code, then rotate). - Why: rotating without `G` would either drop the vault or leave it under retired keys. - Cost if wrong: one more step in a stolen-device flow.
- R10. Ruling: a device on an older build sees a gated `VaultKey` it cannot read and its vault listing fails until it updates. - Why: no data is lost and the alternative formats (item trailers) risk silent loss when an old build re-saves an item. - Cost if wrong: mixed-version households see an error until the update; the app warns at creation that every device must be on this version.
- R11. Ruling: issuing a restore epoch is refused while a gated vault is locked. - Why: the epoch must name every vault's head; without the gate the vault's head cannot be verified. - Cost if wrong: the epoch waits for one key tap.
- R12. Ruling: relying party id `somalabs.me` for the security key credential; the PRF salt is random per slot, not derived. - Why: the domain we own; a random salt keeps slots independent. - Cost if wrong: credentials made under another RP id must be re-enrolled; associated domain setup is an owner step.

- R13. Ruling: removing a key rewrites the record without its slot, but older copies of the record (other devices' retained rows, iCloud history) still hold that slot; for a lost or stolen key the app says to move the items into a new gated vault. - Why: the store cannot erase history; saying so beats a false sense of revocation. - Cost if wrong: an attacker with the lost key, an old record copy and the account keys reads the vault as it was; a forced vault key rotation on removal can close it later.
- R14. Ruling: the other places that open a vault key with a retired KEM key (identity replay, follow of another device's rotation) treat a gated record as unreadable and skip it, as they skip any record they cannot open. - Why: those paths run without the user and cannot tap a key. - Cost if wrong: after an identity change on another device, a gated vault waits for a manual unlock and rotation here.

## 5. Out of scope for phase 1, left in the card

- The SwiftUI screens (create, unlock sheet, manage keys, recovery sheet) and the Settings entry.
- `libfido2` path for the Linux CLI, Windows Hello.
- Associated domain `webcredentials:somalabs.me` and its `apple-app-site-association` (owner step: hosting).
- Formal model of the gate in `formal/`.

## 6. Tests

- Core unit tests (`hwgate`): round trip, wrong PRF, wrong credential, wrong vault id, recovery, add / remove slot, last slot refused, renewed recovery kills the old code, strict decode (truncated, trailing bytes, bad magic, too many slots, oversized fields), kind 2 refused.
- Repository tests (`repo/hwgate.rs`): create gated, hidden when locked and no `VaultMissing`, unlock by key and by code, lock again, items round trip, move into a gated vault gives a fresh item key, share refused, restore epoch refused while locked, rotation refused while locked.
- Fuzz target `gated_envelope` on the decoder.
