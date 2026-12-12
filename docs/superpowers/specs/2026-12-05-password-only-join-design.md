# Password-only join on a new Apple device (OP-43)

Date: 2026-12-05. Extends `2026-11-25-onboarding-icloud-join-design.md`.

## Goal

A person who already has a Cleon account on one Apple device opens Cleon on a new Apple device.
The account is offered by default and only the master password is typed. No QR, no setup again.

Before this change the path worked for one case only: a personal CloudKit account whose Secret Key
copy sits in iCloud Keychain. It now also covers:

1. accounts synced through a Cleon server (mailbox),
2. organisation (managed) accounts,
3. several accounts in one iCloud Keychain.

## Detection

- `ICloudKeychainSecretKeys.entries()` lists every synchronizable generic password of service
  `me.somalabs.onepass.icloud` with `kSecMatchLimitAll` and attributes only. No secret is read
  before the person picks an account.
- Detection no longer needs the account in CloudKit first. The CloudKit `joinable` / `needsKey`
  logic stays as it was for the CloudKit case.
- Accounts already on this device are filtered out.

## Label beside the key

`SyncedSecretKeyLabel` is non-secret metadata written beside the key:
owner first name, kind (personal or org), org name, org ID, server URL, sync home
(iCloud, mailbox, unknown).

- `kSecAttrGeneric` keeps the plain owner name, so older builds still read it.
- `kSecAttrComment` holds the versioned JSON label (`v`, `owner`, `kind`, `org`, `orgID`, `server`,
  `sync`). Decoding is lenient: an unknown kind reads as personal, an unknown home as unknown,
  invalid JSON falls back to the legacy name.
- A copy without a label reads as personal with the legacy owner name. The next unlock writes the
  label.

## Restore paths

- Personal, CloudKit: the existing iCloud join, now keyed by the chosen account ID.
- Personal, mailbox: read the key, `locateAccount` (locator, spec D.4), then the existing Emergency
  Kit mailbox restore with that key. Primary slot only (the mailbox restore serves the primary).
- Organisation: a new managed slot, `MailboxRestore` against the org server from the label
  (never the hosted Cleon server, never iCloud), then `attachManagedMailbox`.
- Wrong password: the existing lockout and messages.

## Organisation policy

- New signed lineage change `SecretKeyCopyPolicy { icloud_keychain }`. Default on.
- Only the owner quorum can sign it (sole owner today, like `set_owners`).
- `OrgLineage` gains `secret_key_icloud_copy`. `ORG_PIN_VERSION` goes to 2; version 1 pins still
  decode with the policy on.
- When the policy is off: no copy is written, an existing copy is deleted at the next unlock, members
  keep the QR path. Shared-device mode never writes a copy, whatever the kind.
- Settings: a toggle in the organisation page, owner only, behind a confirm sheet.

## UI

- One account found: straight to its password step.
- Several: the welcome lists one row per account ("Coffre de Quentin", "Soma Labs (pro)").
  Tap one, type its password. QR and Emergency Kit stay under "Autres façons".
- After the first account opens, the "C'est prêt" step offers the others, one password each,
  skippable.

## Rulings

- Ruling: JSON label in `kSecAttrComment`, plain name kept in `kSecAttrGeneric` - old builds keep
  reading the owner name - cost if wrong: a later move of the label to another attribute, with a
  lenient reader both ways.
- Ruling: policy as a signed lineage change, pin version bumped with V1 decode - every member device
  sees the same signed value, no server trust - cost if wrong: an older client rejects a lineage
  with the new variant (Business is unreleased, so no field client today).
- Ruling: owner quorum signs the policy, same as `set_owners` - matches existing org governance -
  cost if wrong: relax to admins later, an additive change.
- Ruling: remaining accounts offered on the done step, not in a loop before it - the first vault
  opens fast and the rest stays skippable - cost if wrong: a UI move only.
- Ruling: org restore talks only to the org server named in the label - avoids leaking the org
  locator to the hosted server or iCloud - cost if wrong: an org whose label lacks a server keeps
  the QR path.
- Ruling: work stacked on `feat/cleon-welcome` (PR #40) - it rewrites `WelcomeScreen.swift` - cost if
  wrong: a rebase onto main if #40 changes shape.

## Security trade-off

Same as the CloudKit case, now wider: anyone holding the Apple ID and a device passcode needs only
the master password, for personal, mailbox and organisation accounts. The label (names, org ID,
org server URL) sits in plain text in iCloud Keychain attributes, which are end-to-end encrypted by
Apple but readable by any process in the shared access group. An organisation that does not accept
this turns the policy off.
