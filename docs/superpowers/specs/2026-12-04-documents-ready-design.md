# Papers ready to show (OP-39)

Date: 2026-12-04. Status: built on `feat/documents-ready`, not merged.

## 1. Goal

"Papiers prêts à présenter": the official papers kept in Cléon (passport, ID card, driving
licence, insurance, membership card, scanned document) are never found expired at the wrong
moment, and can be shown at a counter or a border in two taps, offline.

Three parts:

1. Expiry reminders: a local notification 90 days and 30 days before a paper expires, and on the
   day it expires. Scheduled on the device only.
2. Trip check: when a planned trip (Travel Mode trips, `TravelTrip`) ends after a passport or ID
   card expires, the item says so: "Ton passeport expire avant ton voyage du 12 mars."
3. Present view: a full screen page, screen at full brightness, the scan or photo of the paper
   and its key fields, opened from the item detail or from a Shortcut ("Présenter un document").

Privacy: nothing leaves the device. No server, no sync of reminders, no analytics. A notification
names the type of paper only ("Passeport", "Expire dans 30 jours"): never the title, the number,
the name or the date, since it shows on the lock screen.

## 2. What main already has

- Templates (`core/onepass-core/src/model/templates.rs`) already carry an expiry date on the paper
  types: `expiry` on Passport, IdCard, DriverLicense, Membership and Document; `renewal_date`
  ("Échéance") on Insurance. `FfiItem.expires` is the item level expiry.
- Watchtower (`core/onepass-core/src/watchtower/checks.rs`, `EXPIRY_FIELDS`) reports Expired and
  Expiring (30 days) findings, and "Me prévenir" posts one count-only notification after a report.
  It does not schedule anything ahead of time.
- `TravelTrip` (VaultKit `Travel/TravelTrip.swift`) is on main: start, end, source (manual,
  calendar, airport). `TravelDetection.trips` holds them, read from the local encrypted file.
  PR #26 (calendar detection) only adds trips to the same list, so the check below works with it
  and without it.
- `TravelTripReminders` + `TravelReminderCenter` is the pattern for local reminders: VaultKit
  computes what to schedule, the app implements the center with `UNUserNotificationCenter`.

## 3. Design

### 3.1 VaultKit (pure, tested)

`apple/VaultKit/Sources/VaultKit/Documents/`:

- `DocumentDeadlines`: the paper types and their expiry field; `deadline(of: FfiItem)` returns
  the date (a `monthYear` counts as the last day of its month, like Watchtower), else
  `FfiItem.expires`, else nil.
- `DocumentReminders`: `reminders(for:now:calendar:)` gives the 3 reminders still ahead of `now`
  (09:00 local time on day -90, day -30, day 0); `plan(_:now:calendar:limit:)` keeps the soonest
  `limit` over every paper; ids are `documents.expiry.<itemID>.<d90|d30|d0>`.
- `DocumentReminderCenter` (protocol, `@MainActor`): `schedule`, `pendingIDs`, `remove(ids:)`.
- `DocumentReminderSync.apply(plan:center:)`: removes every pending `documents.expiry.` id not in
  the plan, schedules the rest. Idempotent.
- `TripDocumentCheck.warnings(deadlines:trips:now:)`: for each passport or ID card and each trip
  not over yet, `.expiresBeforeTrip` (expires before the trip starts), `.expiresDuringTrip`
  (expires before it ends) or, for a passport only, `.underSixMonths` (valid less than 6 months
  after the return, the rule many countries apply). The soonest trip first. The check only takes
  `[TravelTrip]`: whatever adds trips (manual, calendar, airport) feeds it.

### 3.2 App

- `DocumentReminderScheduler` (`apple/App/Item/Documents/`): after an unlock and whenever the
  summaries change, loads the paper items (types of `DocumentDeadlines`, not trashed, not archived,
  not hidden by Travel Mode, not in a vault hidden on this device), computes the plan, applies it
  through `SystemDocumentReminderCenter`. Debounced (2 s) so a sync burst runs once.
- `SystemDocumentReminderCenter`: `UNCalendarNotificationTrigger` per reminder, only when
  notifications are already authorized; title = localized type name, body = one of three fixed
  strings, `threadIdentifier` `documents.expiry`.
- Permission: asked once, the first time a paper with a date is saved (as trips do), never on
  launch.
- Item detail: a "Présenter" button on paper types, a trip warning banner on passports and ID
  cards when `TripDocumentCheck` finds one, and the expiry line already there.
- `DocumentPresentView`: full screen cover on iPhone and iPad (sheet on Mac and Vision), white
  page, `screen.brightness = 1` restored on close, idle timer off while shown, the images of the
  item's file fields (scan, recto, verso, photo, attestation, files) read from the local store,
  then the key fields of the type in large type. Number shown in clear (the user chose to show the
  paper); hidden while the screen is captured, like the rest of the app.
- `AppRoute.present(ItemRef)` and `PresentDocumentIntent` ("Présenter un document", App Intent):
  opens the app on the item and the present view; locked, it waits for the unlock like the other
  routes.

## 4. Rulings

- Ruling: no new template field; the reminders read the existing `expiry` (Passport, IdCard,
  DriverLicense, Membership, Document) and `renewal_date` (Insurance), then `FfiItem.expires` -
  changing templates touches the core, CoreLabels and four languages for no gain, the fields are
  there - cost if wrong: one field added later, the table in `DocumentDeadlines` grows by a line.
- Ruling: Vehicle, Subscription, SocialSecurityNumber and MedicalRecord get no expiry reminder -
  a vehicle's `next_inspection` and a subscription's `next_renewal` are deadlines, not the validity
  of a paper, and a social security number or medical record has no expiry; their wording would be
  wrong ("expire") - cost if wrong: add the type to the table plus its own body string.
- Ruling: the paper/field table lives in Swift (VaultKit), next to Watchtower's `EXPIRY_FIELDS`
  in the core, not in the core behind a new FFI call - no Rust or binding change, testable in
  VaultKit; the two tables cover the same field ids - cost if wrong: move it to the core later,
  one function behind the FFI.
- Ruling: reminders at 09:00 local time on day -90, -30 and 0; a date already past is skipped, a
  date under 30 days gets only the reminders still ahead - a morning reminder is actionable, the
  owner's wall clock follows travel like the trip eve reminder - cost if wrong: one constant.
- Ruling: at most 30 document reminders pending, the soonest first - iOS keeps 64 pending local
  notifications per app, trip reminders and others need room; the plan is recomputed at every
  unlock, so later ones are scheduled as earlier ones fire - cost if wrong: a reminder later than
  the 30th soonest waits until the next unlock after the earlier ones have fired.
- Ruling: notification text = type name + fixed sentence, no item data at all - the lock screen
  is public; even a title can hold a name or a number - cost if wrong: less helpful text with
  several passports (the user opens Cléon to see which).
- Ruling: reminders on by default but scheduled only when notifications are already allowed; the
  permission is asked once, when a paper with an expiry date is saved - the same as trips, never
  a prompt out of nowhere - cost if wrong: a user who refused never gets reminders (Réglages of
  iOS), and Watchtower still shows Expiring.
- Ruling: items hidden by Travel Mode or in a vault hidden on this device lose their pending
  reminders until they show again - a pending "Passeport" reminder while Travel Mode hides the
  passport would contradict the hiding - cost if wrong: a reminder missed during a trip; the next
  unlock after the trip reschedules it.
- Ruling: reminders stay pending while the vault is locked, and are all removed when the account
  is deleted ("Supprimer mon compte") - they hold no secret, and a locked phone is when a reminder
  matters - cost if wrong: none for privacy (type name only).
- Ruling: reminders cover the primary account only, not the added accounts (multi-account) - the
  same scope as Wi-Fi automatique; one plan per device keeps the 30 reminder cap simple and a
  switch of account never wipes another's reminders - cost if wrong: an added account's papers get
  no reminder (Watchtower still shows Expiring there).
- Ruling: trip check on passport and ID card only, three levels (before the trip, during it, less
  than 6 months after return for a passport) - those are the papers a border asks for; the
  6-month rule is common but not universal, so it is worded as advice - cost if wrong: a driving
  licence warning is one more case.
- Ruling: the trip warning shows in the item detail only (no extra notification) - the expiry
  reminders already notify; a second notification would repeat the same paper - cost if wrong:
  add a reminder kind later.
- Ruling: the present view shows the number in clear and stays open until closed, but closes at
  lock (navigation reset) - showing the paper is the point; the auto-lock of the app still applies
  - cost if wrong: a lock in front of a border agent means one unlock.
- Ruling: brightness raised to 1.0 and restored to the value read at open - the scan must read
  under a counter's light; restoring avoids leaving the screen at full - cost if wrong: none.
- Ruling: the Shortcut opens the app (foreground) and never returns item data to Shortcuts -
  like "Ouvrir un élément", nothing crosses into another process - cost if wrong: none.
- Ruling: "Présenter un document" is an App Intent (Shortcuts app, Action button, Back Tap) but
  not an App Shortcut with Siri phrases - an App Shortcut needs phrases in seven languages and
  takes one of the ten slots; the intent alone gives the quick access - cost if wrong: add one
  `AppShortcut` entry and its phrases later.
- Ruling: the Shortcut accepts any item; a paper opens its present view, the route checks the item
  exists and is not in a hidden vault, like "Ouvrir un élément" - Shortcuts' item picker has no
  type filter today - cost if wrong: a non-paper shows its title and no key fields.
- Ruling: tapping a reminder only opens the app, no deep link to the item - the notification
  carries no item id in its payload either - cost if wrong: one tap more.

## 5. Tests

VaultKit (`DocumentReadinessTests`): deadline per type and field, `monthYear` as last day,
`expires` fallback, excluded types; reminders 90/30/0 at 09:00, past ones skipped; plan limit and
order; sync removes stale ids and keeps others' ids; trip check levels, past trips ignored, other
types ignored.

App: build on iOS simulator; visual check of the present view when the shared `iPhone`
simulator is free.
