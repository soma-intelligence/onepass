# Passkey import from other password managers (OP-37)

Date: 2026-12-04. Status: built on `feat/passkey-import`.

Goal (Quentin): "pouvoir importer les passkeys depuis d'autres gestionnaires de mots de passe"
(1Password, Bitwarden, Apple Passwords, Proton Pass, Dashlane, Chrome, ...).

## 1. What already existed before this card

An audit of `origin/main` found most of the path already built:

| Path | State before OP-37 |
|---|---|
| System Credential Exchange (iOS, macOS, visionOS 26) | Built. `NSUserActivityTypes: [ASCredentialExchangeActivity]` in the app, `SupportsCredentialExchange` + `SupportedCredentialExchangeVersions: ["1.0"]` in the AutoFill extension, `RootView.onContinueUserActivity` opens `ImportSheet(credentialExchange:)`, `CredentialExchangeImport.receive(token:)` calls `ASCredentialImportManager().importCredentials(token:)` and re-encodes the `ASExportedCredentialData` as CXF JSON for the core. |
| CXF JSON file | Built: `core/onepass-core/src/import/cxf.rs` (passkeys with key, passwords, TOTP, Wi-Fi, cards, notes). |
| Bitwarden unencrypted JSON | Built: `fido2Credentials` (credential id as base64url, `b64.` prefix or GUID; `keyValue` PKCS#8). |
| 1Password 1PUX | Passkey metadata only, warning `passkey_needs_cxf`, guided "passkeys left in 1Password" screen. |
| Storage and serving | `FieldValue::Passkey(PasskeyCredential)`, PKCS#8 DER ES256 key; assertions in `webauthn.rs`; AutoFill serves them. |

API names were checked against the installed SDK (Xcode, iPhoneOS 27.2 SDK,
`AuthenticationServices.swiftmodule/arm64e-apple-ios.swiftinterface`):
`ASCredentialExchangeActivity`, `ASCredentialImportToken`, `ASCredentialImportManager.importCredentials(token:) async throws -> ASExportedCredentialData`,
`ASImportableCredential.Passkey { credentialID, relyingPartyIdentifier, userName, userDisplayName, userHandle, key, fido2Extensions (26.4) }`,
`ASImportableFIDO2Extensions { hmacCredentials, largeBlob }`. Both constants print their own name
(`ASCredentialExchangeActivity`), so the literal in `project.yml` is right. All are available on
iOS, macOS and visionOS 26, unavailable on watchOS and tvOS.

## 2. Gaps this card closes

1. **Unusable keys were stored as passkeys.** Any base64 bytes became a `Passkey`; a key that is not
   ES256 PKCS#8 (another algorithm, a truncated export) only failed later, at sign-in on the site.
2. **KeePassXC and Strongbox passkeys** (`KPEX_PASSKEY_*` entry attributes, private key as PKCS#8
   PEM) were imported as plain hidden extras, never as passkeys.
3. **CXF FIDO2 extensions** (`hmacCredentials` for PRF / hmac-secret, `largeBlob`) were dropped
   silently.
4. **No passkey count in the summary**: the preview and the result only counted items by type.
5. **No per-source answer to "can my passkeys come over?"** in the Import screen.

## 3. Design

### Core (`onepass-core`)

- `webauthn::is_usable_key(&[u8]) -> bool`: the same check signing uses (`EcdsaKeyPair::from_pkcs8`,
  P-256 SHA-256). aws-lc accepts PKCS#8 with or without the embedded public key (tested).
- `import/passkey.rs`, `place(draft, credential, entry, out)`: every importer hands its decoded
  passkey to this one function. A usable key becomes `FieldValue::Passkey` in the template field
  `passkeys`. An unusable one is kept, base64url, as a hidden field in `imported` labelled
  `Passkey <rp id>`, with warning `passkey_unsupported`. The bytes are never re-encoded.
- Bitwarden, CXF and 1PUX route through `place`.
- KeePass XML: an entry with `KPEX_PASSKEY_PRIVATE_KEY_PEM` and `KPEX_PASSKEY_CREDENTIAL_ID`
  becomes a login holding the passkey (`KPEX_PASSKEY_RELYING_PARTY`, `KPEX_PASSKEY_USERNAME`,
  `KPEX_PASSKEY_USER_HANDLE`, or the legacy `KPEX_PASSKEY_GENERATED_USER_ID`). The PEM is decoded
  without a new dependency (base64 between the `BEGIN PRIVATE KEY` lines). The attributes used are
  removed from the extras so the private key is not duplicated in `imported`. A broken one keeps
  the old behaviour (extras) plus `field_moved`.
- CXF: a passkey with a non-empty `fido2Extensions.hmacCredentials` or `largeBlob` is still
  imported, with warning `passkey_extension_dropped`.
- FFI: `FfiImportSummary.passkeys`: passkeys with a usable private key in the file.

### App (`apple/App/Settings/ImportSheet.swift`)

- Preview and result: a line "N passkeys with their private key" when `passkeys > 0`.
- Warning lines for `passkey_unsupported` and `passkey_extension_dropped`.
- Each source's export steps end with one line saying how its passkeys come over (see section 4).
- All strings in French, English, Spanish, Italian.

### Security

- Private keys never logged: warnings carry entry index and a static code only; `PasskeyCredential`'s
  `Debug` hides the key; no new `print`/`log`.
- Import bytes: Swift wipes the buffer after preview, import, failure or close
  (`ImportBuffer.wipe`, `VaultSession.wipeImportBuffer`); the FFI wraps the bytes in `Zeroizing`.
  The decoded key lives in `Zeroizing<Vec<u8>>`; PEM text is decoded from a `Zeroizing<String>`.
- Unknown fields are ignored (serde `default` + lenient containers); a malformed passkey or entry is
  skipped or moved, never fails the file.

## 4. Which managers can hand over passkeys (December 2026)

| Manager | Passkeys come over? | How |
|---|---|---|
| Apple Passwords | Yes | iOS/macOS 26: Passwords > Export Data to Another App > Cleon (Credential Exchange). The CSV has no passkeys. |
| 1Password | Yes, by Credential Exchange only | iOS/macOS 26 system export to Cleon. 1PUX and CSV never carry the private key. |
| Bitwarden | Yes | Unencrypted `.json` export (`fido2Credentials`). Also Credential Exchange where Bitwarden offers it. Password-protected and account-encrypted JSON are refused. |
| KeePassXC, Strongbox | Yes | KeePass 2 XML export (`KPEX_PASSKEY_*`). |
| Any CXF exporter | Yes | `.json` in Credential Exchange Format, or the system flow. |
| Dashlane | Only by Credential Exchange where offered; CSV/zip exports carry no passkeys. |
| Proton Pass | Not from a file today (unverified, see Rulings); Credential Exchange if Proton offers it. |
| Google Password Manager, Chrome, Edge, Brave, Firefox | No: browser CSV exports carry no passkeys and Google passkeys are not exportable. |
| NordPass, LastPass, Keeper, RoboForm, Enpass | No known export with private keys. |

## 5. Rulings

- Ruling: an imported passkey whose key does not sign is kept as a hidden `imported` field with `passkey_unsupported`, not stored as a passkey and not discarded - nothing is lost and AutoFill never offers a passkey that cannot sign - cost if wrong: a key format aws-lc rejects but a site accepts would need a later migration that re-reads that field.
- Ruling: only ES256 (P-256) keys are usable; Ed25519 / RS256 passkeys fall into `passkey_unsupported` - Cleon's authenticator signs ES256 only and nearly every exporter uses ES256 - cost if wrong: a few rare passkeys wait for a second algorithm in `webauthn.rs`.
- Ruling: CXF `hmacCredentials` and `largeBlob` are dropped with a warning, the passkey itself is imported - the model has no slot for them and Cleon's PRF derives from the private key, so a site using PRF (end-to-end encryption) will see a different secret - cost if wrong: such a site's PRF data needs a re-enrolment; a later model field can carry the secrets.
- Ruling: Bitwarden password-protected JSON stays refused (explicit message) - decrypting it needs a password prompt, PBKDF2/Argon2 and AES-CBC-HMAC code paths for little gain over the unencrypted JSON the user deletes afterwards - cost if wrong: Bitwarden users write a plaintext export for a moment.
- Ruling: Proton Pass JSON passkeys are not parsed - the passkey `content` blob is a Proton-internal serialization that could not be verified from a public spec, and Proton's own docs do not say the export carries the key - cost if wrong: Proton users wait for Credential Exchange or a follow-up card.
- Ruling: Cleon does not delete the user's export file itself - the picked URL is the user's original (Files, Desktop), deleting it silently is destructive; the bytes Cleon holds are wiped and the privacy note already says to delete the file - cost if wrong: a plaintext export may stay on disk if the user forgets.
- Ruling: the summary counts passkeys read from the file (`passkeys`), also after the import - simplest honest number; re-imports that change nothing still show it - cost if wrong: a re-import shows passkeys "imported" that were already there.
- Ruling: KeePass entries are matched on the KeePassXC attribute names only (Strongbox writes the same) - documented, stable names - cost if wrong: another KeePass client's passkeys stay hidden extras, as before.

## 6. Tests

Rust (TDD): `import::passkey` (usable, unusable, no public key), KeePass KPEX entry, broken KPEX,
CXF unusable key, CXF extensions warning, Bitwarden unusable key, FFI summary `passkeys`. Fixtures
now carry a throwaway P-256 test key generated for the tests (never a real secret).
