import Foundation
import Synchronization

public enum AutoLockDelay: String, Codable, Sendable, CaseIterable {
    /// Locks as soon as the app leaves the screen (background, screen off); 5 minutes of inactivity
    /// while it is open.
    case immediately
    case oneMinute, fiveMinutes, fifteenMinutes, oneHour, never

    /// The default: never, on every platform (owner decision 2026-12-15: keep Cléon unlocked as much
    /// as possible). Locking at each app switch sent the user back to the lock screen and wiped the
    /// copied code. The vault still locks on "Verrouiller", when the process ends, and at most after
    /// 5 minutes in shared device mode (`DeviceMode.forcedAutoLock`).
    public static var platformDefault: AutoLockDelay { .never }

    /// Locks when the app goes to the background, whatever the time spent there.
    public var locksInBackground: Bool { self == .immediately }

    /// Inactivity before locking while the app is open (and time in the background, for the others).
    public var seconds: TimeInterval? {
        switch self {
        case .immediately: 300
        case .oneMinute: 60
        case .fiveMinutes: 300
        case .fifteenMinutes: 900
        case .oneHour: 3600
        case .never: nil
        }
    }

    public var label: String {
        switch self {
        case .immediately: String(localized: "vaultSettings.immediately", bundle: VaultKitStrings.bundle)
        case .oneMinute: String(localized: "vaultSettings.n1Minute", bundle: VaultKitStrings.bundle)
        case .fiveMinutes: String(localized: "vaultSettings.n5Minutes", bundle: VaultKitStrings.bundle)
        case .fifteenMinutes: String(localized: "vaultSettings.n15Minutes", bundle: VaultKitStrings.bundle)
        case .oneHour: String(localized: "vaultSettings.n1Hour", bundle: VaultKitStrings.bundle)
        case .never: String(localized: "vaultSettings.never", bundle: VaultKitStrings.bundle)
        }
    }
}

/// Local, non secret settings on an injected `UserDefaults`, one scope per account (multi-account
/// spec 6): the primary account keeps its keys, an added account prefixes them (`ScopedDefaults`).
public final class VaultSettings: @unchecked Sendable {
    private let defaults: ScopedDefaults
    private let counterLock = Mutex(())

    /// `scope` nil: the primary account's keys. Otherwise the slot of an added account.
    public init(defaults: UserDefaults = .standard, scope: String? = nil) {
        self.defaults = ScopedDefaults(defaults, prefix: scope.map(ScopedDefaults.prefix(forSlot:)) ?? "")
    }

    /// The suite the settings live in (an added account's scope is made in the same one).
    public var baseDefaults: UserDefaults { defaults.base }

    /// The slot this instance reads, nil for the primary account.
    public var scope: String? {
        defaults.prefix.isEmpty ? nil : String(defaults.prefix.dropFirst("onepass.acct.".count).dropLast())
    }

    /// Erases every setting of an added account (it left the device). No effect on the primary one.
    public func removeAll() {
        defaults.removeAll()
    }

    private enum Key {
        static let deviceMode = "onepass.deviceMode"
        static let autoLock = "onepass.autoLockDelay"
        static let screenLock = "onepass.screenLockDelay"
        static let hidden = "onepass.hiddenVaultIDs"
        static let siteIcons = "onepass.siteIconsEnabled"
        static let wanted = "onepass.biometricsWanted"
        static let allowWatch = "onepass.allowWatchUnlock"
        static let watchPresence = "onepass.watchPresence"
        static let watchApproval = "onepass.watchApproval"
        static let secretKeyInICloud = "onepass.secretKeyInICloud"
        static let failed = "onepass.failedUnlocks"
        static let lockout = "onepass.lockoutUntil"
        static let accountID = "onepass.accountID"
        static let displayName = "onepass.displayName"
        static let profilePhoto = "onepass.profilePhoto"
        static let profilePending = "onepass.profilePending"
        static let quickType = "onepass.quickTypeSuggestions"
        static let copyCodeAfterFill = "onepass.copyCodeAfterFill"
        static let autofillTip = "onepass.autofillTipDismissed"
        static let revokedErase = "onepass.revokedErasePending"
        static let revokedLocked = "onepass.revokedLocked"
        static let orgMailboxID = "onepass.org.mailboxID"
        static let orgJoinNonce = "onepass.org.joinNonce"
        static let orgJoinPosted = "onepass.org.joinPosted"
        static let orgCreator = "onepass.org.creator"
        static let orgJoinWaiting = "onepass.org.joinWaiting"
        static let orgMemberTokenRefused = "onepass.org.memberTokenRefused"
        static let orgJoinCode = "onepass.org.joinCode"
        static let orgDomain = "onepass.org.domain"
        static let orgInviteDomain = "onepass.org.inviteDomain"
        static let orgSecretKeyCopy = "onepass.org.secretKeyCopy"
    }

    // MARK: - Managed account (Cleon Business)

    /// The org mailbox (32 hex) of this managed account's organisation, known once the org is created
    /// or the join link is read.
    public var orgMailboxID: String? {
        get { defaults.string(forKey: Key.orgMailboxID) }
        set {
            if let newValue { defaults.set(newValue, forKey: Key.orgMailboxID) } else { defaults.removeObject(forKey: Key.orgMailboxID) }
        }
    }

    /// The invitation nonce (64 hex) of the join link, kept while the join is pending: a join request
    /// cut off before it was posted is rebuilt from it at the next unlock.
    public var orgJoinNonce: String? {
        get { defaults.string(forKey: Key.orgJoinNonce) }
        set {
            if let newValue { defaults.set(newValue, forKey: Key.orgJoinNonce) } else { defaults.removeObject(forKey: Key.orgJoinNonce) }
        }
    }

    /// The join request reached the org server (it is posted once).
    public var orgJoinPosted: Bool {
        get { defaults.bool(forKey: Key.orgJoinPosted) }
        set { defaults.set(newValue, forKey: Key.orgJoinPosted) }
    }

    /// This account created its organisation (an interrupted creation is not resumed: it shows as
    /// unfinished).
    public var orgCreator: Bool {
        get { defaults.bool(forKey: Key.orgCreator) }
        set { defaults.set(newValue, forKey: Key.orgCreator) }
    }

    /// The join request waits for a presence check: biometrics could not answer at unlock (R34). The
    /// app asks for the password and posts with `ManagedAccountResume.sendJoinRequest`.
    public var orgJoinWaiting: Bool {
        get { defaults.bool(forKey: Key.orgJoinWaiting) }
        set { defaults.set(newValue, forKey: Key.orgJoinWaiting) }
    }

    /// The org server refused the member token of the account mailbox (spent, expired or off the
    /// managed plan, R36). A joiner needs a new link; the setup is not retried until it is cleared.
    public var orgMemberTokenRefused: Bool {
        get { defaults.bool(forKey: Key.orgMemberTokenRefused) }
        set { defaults.set(newValue, forKey: Key.orgMemberTokenRefused) }
    }

    /// The join code (5 words) of the posted join request, which the member reads to an administrator.
    /// Not secret: the administrator computes the same words from the request. Cleared once accepted.
    public var orgJoinCode: [String]? {
        get { defaults.stringArray(forKey: Key.orgJoinCode) }
        set {
            if let newValue { defaults.set(newValue, forKey: Key.orgJoinCode) } else { defaults.removeObject(forKey: Key.orgJoinCode) }
        }
    }

    /// The organisation's Secret Key copy policy, as its signed lineage last said
    /// (`FfiOrgState.secretKeyIcloudCopy`): off, this managed account keeps no copy of its Secret
    /// Key in iCloud Keychain. On until the organisation says otherwise.
    public var orgSecretKeyCopyAllowed: Bool {
        get { defaults.object(forKey: Key.orgSecretKeyCopy) as? Bool ?? true }
        set { defaults.set(newValue, forKey: Key.orgSecretKeyCopy) }
    }

    /// The domain of the invitation this account joined with: the one its DNS pin checked, shown on
    /// the fingerprint's source line. Never an administrator's typing (`orgInviteDomain`).
    public var orgDomain: String? {
        get { defaults.string(forKey: Key.orgDomain) }
        set {
            if let newValue { defaults.set(newValue, forKey: Key.orgDomain) } else { defaults.removeObject(forKey: Key.orgDomain) }
        }
    }

    /// The domain an administrator last typed for an invitation: only a prefill (the next invitation,
    /// the DNS record name to publish), never shown as checked.
    public var orgInviteDomain: String? {
        get { defaults.string(forKey: Key.orgInviteDomain) }
        set {
            if let newValue {
                defaults.set(newValue, forKey: Key.orgInviteDomain)
            } else {
                defaults.removeObject(forKey: Key.orgInviteDomain)
            }
        }
    }

    /// This device was found revoked and its erase has not completed yet (L6): the app shows the
    /// revoked screen, never the lock screen, and tries the erase again.
    public var revokedErasePending: Bool {
        get { defaults.bool(forKey: Key.revokedErase) }
        set { defaults.set(newValue, forKey: Key.revokedErase) }
    }

    /// The signed device list marked this device revoked: the app shows the revoked screen, never the
    /// lock screen, until the user erases the device. The list alone never erases anything (a revoked
    /// device can sign one too).
    public var revokedLocked: Bool {
        get { defaults.bool(forKey: Key.revokedLocked) }
        set { defaults.set(newValue, forKey: Key.revokedLocked) }
    }

    public var deviceMode: DeviceMode {
        get { defaults.string(forKey: Key.deviceMode).flatMap(DeviceMode.init(rawValue:)) ?? .personal }
        set { defaults.set(newValue.rawValue, forKey: Key.deviceMode) }
    }

    /// The delay chosen. On a shared device a longer one, or none, reads as the 5 minutes it is capped
    /// to, so Réglages never shows "Jamais" on a device that locks.
    public var autoLockDelay: AutoLockDelay {
        get {
            let chosen = defaults.string(forKey: Key.autoLock).flatMap(AutoLockDelay.init(rawValue:)) ?? .platformDefault
            guard let forced = deviceMode.forcedAutoLock, (chosen.seconds ?? .infinity) > forced else { return chosen }
            return .fiveMinutes
        }
        set { defaults.set(newValue.rawValue, forKey: Key.autoLock) }
    }

    /// The person picked a delay on this device. False: the platform default applies.
    public var autoLockDelayChosen: Bool {
        defaults.string(forKey: Key.autoLock).flatMap(AutoLockDelay.init(rawValue:)) != nil
    }

    /// Delay actually applied: the chosen one, capped by the device mode.
    public var effectiveAutoLockSeconds: TimeInterval? {
        let chosen = autoLockDelay.seconds
        guard let forced = deviceMode.forcedAutoLock else { return chosen }
        return min(chosen ?? forced, forced)
    }

    /// Mac: when the vault closes after the screen locks.
    public var screenLockDelay: ScreenLockDelay {
        get { defaults.string(forKey: Key.screenLock).flatMap(ScreenLockDelay.init(rawValue:)) ?? .standard }
        set { defaults.set(newValue.rawValue, forKey: Key.screenLock) }
    }

    /// How long this account stays open behind a locked screen, nil when it closes with it. An account
    /// that locks as soon as the app leaves the screen never waits.
    public var screenLockGrace: Duration? {
        autoLockDelay.locksInBackground ? nil : screenLockDelay.grace
    }

    public var hiddenVaultIDs: Set<String> {
        get { Set(defaults.stringArray(forKey: Key.hidden) ?? []) }
        set { defaults.set(newValue.sorted(), forKey: Key.hidden) }
    }

    public var siteIconsEnabled: Bool {
        get { defaults.object(forKey: Key.siteIcons) as? Bool ?? true }
        set { defaults.set(newValue, forKey: Key.siteIcons) }
    }

    /// A copy of the Secret Key goes to iCloud Keychain on a personal device, so another device of
    /// this Apple ID joins with the master password only. On unless turned off in Sécurité.
    public var secretKeyInICloud: Bool {
        get { defaults.object(forKey: Key.secretKeyInICloud) as? Bool ?? true }
        set { defaults.set(newValue, forKey: Key.secretKeyInICloud) }
    }

    public var allowWatchUnlock: Bool {
        get { defaults.bool(forKey: Key.allowWatch) }
        set { defaults.set(newValue, forKey: Key.allowWatch) }
    }

    /// OP-42, the Apple Watch as a presence key (silent fill of ordinary logins while the Watch is
    /// worn, unlocked and near). Off by default and not shown in Réglages until the Watch key share
    /// exists: with it off, or without the share, every fill asks Face ID or Touch ID as before.
    public var watchPresence: Bool {
        get { defaults.bool(forKey: Key.watchPresence) }
        set { defaults.set(newValue, forKey: Key.watchPresence) }
    }

    /// OP-42, "Watch tap to approve": an unlock of this iPhone asks the paired Apple Watch first, one
    /// tap there approves, and a refusal or no answer falls back to Face ID, Touch ID or the password.
    /// Off by default; set on by the enrollment in Réglages, off by its removal.
    public var watchApproval: Bool {
        get { defaults.bool(forKey: Key.watchApproval) }
        set { defaults.set(newValue, forKey: Key.watchApproval) }
    }

    /// The user asked for biometric unlock (set by the app when enrolling). Independent of `BiometricUnlock`.
    public var biometricsWanted: Bool {
        get { defaults.bool(forKey: Key.wanted) }
        set { defaults.set(newValue, forKey: Key.wanted) }
    }

    /// Failed master password attempts. The throttle built on it (`lockoutUntil`) is local to
    /// this device and only slows down casual guessing; the real protection is the KDF.
    public var failedUnlocks: Int {
        get { counterLock.withLock { _ in defaults.integer(forKey: Key.failed) } }
        set { counterLock.withLock { _ in defaults.set(newValue, forKey: Key.failed) } }
    }

    /// Atomic read-modify-write; returns the new count.
    @discardableResult
    public func recordFailedUnlock() -> Int {
        counterLock.withLock { _ in
            let next = defaults.integer(forKey: Key.failed) + 1
            defaults.set(next, forKey: Key.failed)
            return next
        }
    }

    public func resetFailedUnlocks() {
        counterLock.withLock { _ in defaults.set(0, forKey: Key.failed) }
    }

    public var lockoutUntil: Date? {
        get { defaults.object(forKey: Key.lockout) as? Date }
        set {
            if let newValue { defaults.set(newValue, forKey: Key.lockout) } else { defaults.removeObject(forKey: Key.lockout) }
        }
    }

    public var accountID: String? {
        get { defaults.string(forKey: Key.accountID) }
        set {
            if let newValue { defaults.set(newValue, forKey: Key.accountID) } else { defaults.removeObject(forKey: Key.accountID) }
        }
    }

    public var displayName: String {
        get { defaults.string(forKey: Key.displayName) ?? "" }
        set { defaults.set(newValue, forKey: Key.displayName) }
    }

    /// The account's photo: a small square JPEG (no metadata). With `displayName`, this device's copy
    /// of the account profile the vault syncs (`VaultSession.setProfile`), read while locked too.
    public var profilePhoto: Data? {
        get { defaults.data(forKey: Key.profilePhoto) }
        set {
            if let newValue { defaults.set(newValue, forKey: Key.profilePhoto) } else { defaults.removeObject(forKey: Key.profilePhoto) }
        }
    }

    /// The name or photo changed here and has not reached the vault yet: written at the next unlock,
    /// before the vault's profile may replace this device's copy.
    public var profilePending: Bool {
        get { defaults.bool(forKey: Key.profilePending) }
        set { defaults.set(newValue, forKey: Key.profilePending) }
    }

    /// Offer logins as QuickType suggestions in the keyboard bar (default on).
    public var quickTypeSuggestions: Bool {
        get { defaults.object(forKey: Key.quickType) as? Bool ?? true }
        set { defaults.set(newValue, forKey: Key.quickType) }
    }

    /// After AutoFill fills a password, the item's verification code is copied (local only, gone
    /// after 90 s), for the next page of a sign-in (default on).
    public var copyCodeAfterFill: Bool {
        get { defaults.object(forKey: Key.copyCodeAfterFill) as? Bool ?? true }
        set { defaults.set(newValue, forKey: Key.copyCodeAfterFill) }
    }

    /// The user closed the "turn on AutoFill" tip (default false).
    public var autofillTipDismissed: Bool {
        get { defaults.bool(forKey: Key.autofillTip) }
        set { defaults.set(newValue, forKey: Key.autofillTip) }
    }
}
