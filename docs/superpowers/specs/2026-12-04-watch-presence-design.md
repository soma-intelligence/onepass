# Apple Watch unlock on the Mac (OP-41) and the Watch as a presence key (OP-42)

Date: 2026-12-04. Status: OP-41 built; OP-42 spike done, policy built behind a setting that is off by default, key share not built.

## 1. The idea

Quentin, 2026-12-04: when the iPhone and the Apple Watch are together, the Watch unlocked and on the wrist and the heart rate normal, no password is needed on the Mac or the iPhone and passwords fill by themselves.

Agreed design going in:

- The Watch app holds a vault-unlock key share in its keychain, readable only while the Watch is unlocked (with wrist detection, that means worn since the passcode).
- Proximity from NearbyInteraction (UWB distance under about 1.5 m) and/or Bluetooth.
- Heart rate (HealthKit, read on the Watch, never sent) as a liveness signal only: a recent sample means a living wrist. Not a stress gate. An optional duress signal later: an abnormal rate during a silent unlock falls back to Face ID, never locks anyone out.
- Tiers: silent fill only for ordinary logins; Face ID or Touch ID always for cards, bank, identity documents, seed phrases; immediate lock when the Watch goes away.

## 2. OP-41: Mac unlock with the Apple Watch

### 2.1 What was already on main

Most of OP-41 already shipped before this card:

- `VaultSettings.allowWatchUnlock` and the "Apple Watch" toggle in Réglages > Sécurité (macOS only, master password asked when an enrollment exists, rolled back on failure).
- `SecureEnclaveKeyring.createKey(tag:allowWatch:)` creates the Secure Enclave key with `[.privateKeyUsage, .or, .biometryCurrentSet, .companion]` when the Watch is allowed, so the system sheet accepts Touch ID or a double click on the Watch for the same key.
- The enrollment check uses `LAPolicy.deviceOwnerAuthenticationWithBiometricsOrCompanion`.

SDK check (MacOSX27.2.sdk, `LAContext.h`): the card's name `deviceOwnerAuthenticationWithBiometricsOrWatch` is deprecated since macOS 15 in favour of `deviceOwnerAuthenticationWithBiometricsOrCompanion` (same raw value, 4). The access control flag `.watch` is likewise replaced by `.companion`. The code uses the current names.

### 2.2 Gaps found and fixed in this branch

1. **The Watch away was an unknown error.** `kLAErrorCompanionNotAvailable` (-11, the old `kLAErrorWatchNotAvailable`: no paired Watch nearby, Watch locked, off the wrist, Bluetooth off) fell through to `.failed`, which flagged the enrollment for a refresh and showed the generic "enter your master password". It is now `EnclaveError.companionUnavailable` → `PasswordReason.companionUnavailable`: the enrollment is kept, no refresh (the key is fine), and the lock screen says "Apple Watch not found. Keep it on your wrist, unlocked and near the Mac, or enter your master password." (`biometrics.watchNotFound`, seven languages). The code is matched by value because the Swift case `LAError.Code.companionNotAvailable` is macOS only and VaultKit builds for every platform.
2. **A Mac without Touch ID could never use the Watch.** The Watch row only showed when Touch ID was available, and availability only counted the Watch when it was nearby at the moment of the check. A Mac mini, a Mac Studio or a closed MacBook on an external keyboard therefore had no way in. Now:
   - `SecureEnclaveKeyring.watchPaired` reads `LAContext.domainState.companion.availableCompanionTypes` (macOS 15+, no prompt). It lists a paired Watch even when that Watch is away.
   - Availability is `secureEnclave && (biometry || (allowWatch && watchPaired))`. A paired Watch that is away no longer hides the unlock button: the attempt says the Watch was not found (point 1).
   - `BiometricUnlock.canOfferWatch` (paired Watch and a keychain that keeps keys) shows the Watch row in Réglages even without Touch ID. Turning it on makes the biometric toggle usable; enabling it then asks the master password and one Watch approval (`AppModel.confirmBiometry` already uses the companion policy).
3. **The setting was read once per launch.** `VaultEnvironment.live` passed `settings.allowWatchUnlock` by value, so turning the Watch on did not change availability until the app restarted. The keyring now takes a closure and reads the setting at every check.

Error cases, as the system reports them:

| Situation | LocalAuthentication | Cléon |
|---|---|---|
| No Watch paired | `canEvaluatePolicy` false; `availableCompanionTypes` empty | No Watch row (or Touch ID only) |
| Watch paired, away, locked or off the wrist, Touch ID present | Sheet offers Touch ID; the Watch is skipped | Touch ID works as before |
| Same, no Touch ID | `-11` companion not available | "Apple Watch not found..." then the password; enrollment kept |
| Watch approval cancelled on the wrist or on the Mac | `userCancel` | Cancelled, enrollment kept (unchanged) |
| Watch unpaired since the enrollment | Key flagged `.companion` for a companion that is gone; Touch ID still opens it when present | Unchanged: `.biometryCurrentSet` and the 14 day rule still apply |

### 2.3 Tests

`WatchUnlockTests` (VaultKit): -11 classified at top level and nested in an OSStatus error; the Watch away keeps the key and asks no refresh, the next approval works; the message differs from the generic one; the availability table; the setting read live; the Watch row offered when paired, not without a keychain; the session turns the reason into the lock screen message and keeps the enrollment.

Ruling: a paired Watch counts as available even when it is away - hiding the button whenever the Watch is in the next room would make a Watch-only Mac look broken, and the attempt now explains itself - cost if wrong: one extra system sheet on a Mac whose Watch is away, ending on the password as before.

Ruling: `-11` keeps the enrollment without a refresh flag - the key did not change, only the Watch is missing - cost if wrong: a stale key on a Watch-only Mac shows "Watch not found" until the next password unlock, which enrolls again on its own anyway when the key is invalid.

## 3. OP-42 spike: what the platforms allow

Method: the SDK headers of Xcode's watchOS 27.2, iOS 27.2 and macOS 27.2 SDKs, and spike code type-checked against each SDK (`xcrun --sdk <sdk> swiftc -typecheck`, sources in section 7). The simulator was not used for runtime checks: it has no UWB, no heart rate sensor and no wrist detection, so it cannot answer any of these questions.

### 3.1 Can the iPhone app ask the Watch on demand?

No.

- `WCSession.sendMessage` needs `isReachable`. On the iPhone, the Watch app is reachable only while it runs (foreground, or a background session such as a workout). The header: "The counterpart app must be reachable for a send message to succeed."
- The other way works: a message from the Watch launches the iPhone app in the background ("If the counterpart app is not running the counterpart app will be launched upon receiving the message (iOS counterpart app only)").
- Background transfers (`updateApplicationContext`, `transferUserInfo`) arrive "at an opportune time": minutes, not the second a fill needs.
- The AutoFill extension is where fills happen. WatchConnectivity is designed for the containing app; the extension would only see a signal the app stored in the App Group.

So the iPhone can only use a presence signal the Watch pushed recently, not one it asked for at fill time.

### 3.2 Can the Watch app range or report presence in the background, and at what battery cost?

Not continuously, within App Review rules.

| Runtime | Lasts | Allowed for | Battery | Verdict |
|---|---|---|---|---|
| Foreground app | While the screen shows it (wrist down: seconds to 2 min) | Anything | Low | Works, but needs a gesture: the opposite of the idea |
| `HKWorkoutSession` | Unlimited | Workouts only | High (heart rate sensor at workout rate, GPS off still several % per hour) | Rejected: App Review refuses workout sessions outside workouts |
| `WKExtendedRuntimeSession` | Self care 10 min; mindfulness 1 h; physical therapy 1 h; smart alarm 30 min | The declared purpose (`WKBackgroundModes`) | Medium | Rejected: a password manager is none of these purposes |
| Background app refresh | About 4 wakes per hour with a complication | Snapshots, data refresh | Low | Too rare and too late for a fill |
| HealthKit background delivery | `HKUpdateFrequency`, budgeted, heart rate hourly at best when not in a workout | Health apps | Low | Too rare; liveness needs minutes |

NearbyInteraction: `NISession` runs only while the app runs; it is suspended in the background (`sessionWasSuspended`) and times out after a while (`NIErrorCodeResourceUsageTimeout`). A peer session with the iPhone also needs the iPhone app running with its own session, after the two exchange discovery tokens (through WatchConnectivity). Background UWB ranging exists only for third-party accessories, on the iPhone.

Wrist state: there is no public "on wrist" API (`WKInterfaceDevice.wristLocation` is the left or right setting). The usable signal is `LAPolicy.deviceOwnerAuthenticationWithWristDetection` (watchOS 9+), which succeeds without a prompt when the Watch was unlocked with its passcode and stayed on the wrist since. Keychain items `WhenPasscodeSetThisDeviceOnly` (what `SystemWatchKeyStore` already uses) are unreadable while the Watch is locked, which is the same guarantee.

Heart rate: `HKSampleQuery` of the newest `heartRate` sample works on the Watch while the app runs. It needs the HealthKit entitlement, a permission prompt and a health privacy declaration for the store. With wrist detection already proving a worn, unlocked Watch, a heart rate sample adds little.

### 3.3 What does the Mac get?

Only what the system gives (OP-41).

- No WatchConnectivity on macOS (the framework is absent from the macOS SDK).
- `NISession` is unavailable on macOS (`API_UNAVAILABLE(macos)`; the spike fails to type-check on macOS).
- Bluetooth: watchOS has no `CBPeripheralManager` (`API_UNAVAILABLE(watchos)`), so the Watch can only be a central, and only while its app runs. A direct Watch to Mac link would need the Watch app open.
- Via the iPhone: the Mac would need the iPhone to relay a fresh Watch signal over the network, adding the iPhone's own limits (3.1) to a relay that does not exist today.
- The system path: `deviceOwnerAuthenticationWithBiometricsOrCompanion` and the `.companion` key flag. The Watch must be unlocked, on the wrist and near; the user double clicks the side button. This is Apple's own presence key, with its own proximity and wrist checks, and it is what OP-41 uses.

On the iPhone, `LACompanionType` lists only `mac` and `vision` (iPhone Mirroring): there is no system Watch approval for apps on iOS.

### 3.4 Verdict

**The zero-gesture idea is not feasible on watchOS 27, iOS 27 and macOS 27 within App Review rules.** Nothing lets the iPhone or the Mac learn, at fill time and without a gesture, that the Watch is worn and near: the Watch app cannot stay running for it, the iPhone cannot wake it, and the Mac cannot talk to it at all.

What is feasible:

1. **Mac: the Watch approval of the system** (OP-41, built). One double click instead of a password, with Apple's proximity and wrist checks.
2. **A presence policy that fails closed** (built, section 4), ready for a signal source if one becomes possible: a future watchOS background API, or a deliberate "Watch tap" flow where the user opens Cléon on the Watch and the Watch pushes a fresh signal to the iPhone.
3. **Not built: the key share and the signal transport.** See section 5 for the design they must follow and why they wait.

Ruling: no HealthKit entitlement in the Watch app - wrist detection already proves a worn, unlocked Watch, and a health permission plus a store health declaration for a liveness bit is a poor trade - cost if wrong: one entitlement and one prompt to add when a signal source exists.

Ruling: no workout or extended runtime session to keep the Watch app alive - App Review rejects those uses and the battery cost would fall on the user's Watch all day - cost if wrong: none, the feature stays off.

## 4. What was built for OP-42

`VaultKit/Biometrics/WatchPresencePolicy.swift`:

- `WatchPresenceSignal`: worn and unlocked (wrist detection policy), distance in metres (nil when unknown), newest heart rate sample time (liveness), duress hint, observation time. No key, no heart rate value.
- `PresenceTier(itemType:reprompt:)`: only `login`, `password` and `email` items without "always ask" are `ordinary`; everything else (cards, bank accounts, crypto wallets, identity papers, keys, notes, documents) is `sensitive`. A new item type is sensitive until listed.
- `WatchPresencePolicy.decide(...)`: `.silent` only when the setting is on, the item is ordinary, the signal is at most 30 s old (and not from the future beyond 5 s), the Watch is worn and unlocked, the distance is known and at most 1.5 m, a heart rate sample is at most 10 min old, the duress hint is off, and this device holds its half of the key share. Anything else is `.askBiometrics(reason)`: Face ID or Touch ID as today. No decision is ever worse than today.
- `WatchPresencePolicy.shouldLock(...)`: a session opened by presence locks as soon as the Watch is not proven worn and near (no signal, stale, off the wrist, too far). A session opened with the password or Face ID never locks because of the Watch. The duress hint never locks.
- `VaultSettings.watchPresence`: off by default, not shown in Réglages.

`WatchPresencePolicyTests` covers every branch, the boundaries (30 s, 1.5 m), the tiers and the lock rule.

Ruling: the setting exists but has no switch in Réglages - a switch that can never fill silently (no key share, no signal source) would be a "coming soon" control (App Review 2.1, same rule as the Guarded Kit section) - cost if wrong: one Toggle to add with the key share.

Ruling: unknown distance counts as far - without UWB (older Watch or iPhone, or a Mac) presence cannot be proven - cost if wrong: Face ID where a Bluetooth-only proximity might have allowed a silent fill.

Ruling: thresholds 30 s, 1.5 m, 10 min - the brief's 1.5 m; 30 s is shorter than any walk away from a desk; 10 min covers the Watch's resting heart rate cadence - cost if wrong: one constant each in `WatchPresencePolicy`.

## 5. The key share, when a signal source exists

Never a new protocol. The split is the one of the remote unlock (agent-ready spec, section 6, OP-29), with the Watch in the phone's role:

1. Enrollment, vault open on the host (iPhone or Mac), Face ID or Touch ID first: `remote_unlock::enroll(auk, host_device_id, watch_id)` draws `K_w` and returns `C_w = seal(K_w, BlobKind::RemoteUnlock, aad, AUK)`. `C_w` stays in the host's keychain (this device only). `K_w` goes to the Watch sealed to the Watch's hybrid public key (ML-KEM-1024 + X25519, the key `WatchVault` already publishes for the companion payload) and lands in `SystemWatchKeyStore` (`WhenPasscodeSetThisDeviceOnly`: unreadable while the Watch is locked, which with wrist detection means not worn).
2. Opening: the host draws a fresh ephemeral key (`RemoteUnlocker.begin`); the Watch, worn and unlocked, answers with `K_w` sealed to it; the host opens `C_w` (`RemoteUnlocker.finish`) and wipes `K_w` and the AUK. Neither half alone opens anything.
3. Revocation: forgetting on either side erases its half; the existing `ForgetUnlock` notice tells the other.

What blocks it today: `RemoteUnlocker` and `remote_unlock_enroll` identify both ends as registered devices with approval keys (signing and KEM) in the account's device chain. The Watch is not a registered device; it only has the companion key. Registering the Watch as an approver device is a core change (device chain, approvals list, formal model update in `formal/`), worth doing only once a signal source makes silent fill possible (3.4).

Ruling: no key share in this branch - the protocol is ready to reuse, but without a way to reach the Watch at fill time it would sit unused on users' Watches - cost if wrong: the enrollment work above, unchanged by waiting.

## 6. Left for later

- A signal source: a "Watch tap" flow (open Cléon on the Watch, the Watch pushes a signal, the iPhone app stores it in the App Group for the AutoFill extension), or a future background API.
- The Watch as a registered approver device (section 5), then the Réglages switch.
- Bank-site logins: a login item for a bank website is `ordinary` by type. The user can mark it "always ask"; a site-based tier would need a bank domain list.

## 7. Spike sources

Type-checked on 2026-12-04 with Xcode's 27.2 SDKs (`swiftc -typecheck`): the watchOS file and the iOS file pass, the macOS LocalAuthentication file passes, the macOS NearbyInteraction file fails with "'NISession' has been explicitly marked unavailable here".

```swift
// watchOS (-target arm64-apple-watchos27.0)
let ctx = LAContext()
ctx.interactionNotAllowed = true
_ = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithWristDetection, error: &err)
if WCSession.default.isReachable { WCSession.default.sendMessage(["kind": "presence"], replyHandler: nil, errorHandler: nil) }
_ = NISession.deviceCapabilities.supportsPreciseDistanceMeasurement
let ni = NISession(); if let t = ni.discoveryToken { ni.run(NINearbyPeerConfiguration(peerToken: t)) }
HKHealthStore().execute(HKSampleQuery(sampleType: HKQuantityType(.heartRate), predicate: nil, limit: 1,
    sortDescriptors: [NSSortDescriptor(key: HKSampleSortIdentifierEndDate, ascending: false)]) { _, _, _ in })
WKExtendedRuntimeSession().start()

// macOS (-target arm64-apple-macos26.0)
_ = LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometricsOrCompanion, error: &err)
_ = LAContext().domainState.companion.availableCompanionTypes.contains(.watch)
_ = NISession()   // error: 'NISession' is unavailable in macOS
```
