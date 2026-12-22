import Foundation

/// Why the vault locks: whether the place on screen comes back at the next unlock depends on it.
public enum LockReason: Sendable {
    /// The screen lock, sleep, another user taking the screen, the auto-lock delay: nobody asked, so
    /// the next unlock brings the place back.
    case system
    /// "Verrouiller", signing out, removing an account, quitting: the next unlock starts afresh.
    case user
}

/// "When the screen locks" on the Mac: how long an open vault waits before it closes too. Nothing is
/// served to anyone meanwhile (the core's `setScreenLocked`, `DeveloperHosts.suspend`,
/// `BrowserBridge.screenLocked`).
public enum ScreenLockDelay: String, Codable, Sendable, CaseIterable {
    case immediately, fiveMinutes

    public static let standard: ScreenLockDelay = .fiveMinutes

    /// How long the vault stays open behind the locked screen, nil when it closes at once.
    public var grace: Duration? {
        switch self {
        case .immediately: nil
        case .fiveMinutes: .seconds(300)
        }
    }

    public var label: String {
        switch self {
        case .immediately: String(localized: "vaultSettings.immediately", bundle: VaultKitStrings.bundle)
        case .fiveMinutes: String(localized: "vaultSettings.after5Minutes", bundle: VaultKitStrings.bundle)
        }
    }
}

/// The wait between the screen lock and the vault's own lock. Its deadline is an instant of a clock
/// that keeps running in sleep: a timer that fires late (App Nap, a sleeping Mac) changes nothing,
/// since `check` compares the clock and the app calls it before it serves anything again.
@MainActor
public final class ScreenLockGrace {
    private let now: @Sendable () -> ContinuousClock.Instant
    private let timer: @Sendable (Duration) async throws -> Void
    private var deadline: ContinuousClock.Instant?
    private var onExpiry: (@MainActor () -> Void)?
    private var wait: Task<Void, Never>?
    private var activity: (any NSObjectProtocol)?

    /// `now` and `timer`: moved by hand in tests.
    public init(
        now: @escaping @Sendable () -> ContinuousClock.Instant = { ContinuousClock.now },
        timer: @escaping @Sendable (Duration) async throws -> Void = {
            try await Task.sleep(for: $0, tolerance: .zero, clock: .continuous)
        }
    ) {
        self.now = now
        self.timer = timer
    }

    isolated deinit { cancel() }

    public var isRunning: Bool { deadline != nil }

    /// Starts the wait. A second screen lock before the end keeps the first deadline.
    public func begin(_ delay: Duration, onExpiry: @escaping @MainActor () -> Void) {
        guard deadline == nil else { return }
        deadline = now().advanced(by: delay)
        self.onExpiry = onExpiry
        // App Nap would stretch the timer of an app nobody looks at. The Mac may still go to sleep
        // (that locks at once).
        activity = ProcessInfo.processInfo.beginActivity(
            options: .userInitiatedAllowingIdleSystemSleep, reason: "Lock after the screen lock")
        arm()
    }

    /// Runs the expiry when the deadline has passed. True when it just did.
    @discardableResult
    public func check() -> Bool {
        guard let deadline, now() >= deadline else { return false }
        let expired = onExpiry
        cancel()
        expired?()
        return true
    }

    /// The screen is open again, or everything is locked already.
    public func cancel() {
        deadline = nil
        onExpiry = nil
        wait?.cancel()
        wait = nil
        if let activity { ProcessInfo.processInfo.endActivity(activity) }
        activity = nil
    }

    private func arm() {
        guard let deadline else { return }
        let left = max(.zero, now().duration(to: deadline))
        let timer = timer
        wait = Task { [weak self] in
            do { try await timer(left) } catch { return }
            guard !Task.isCancelled, let self else { return }
            // Fired early: the rest of the wait.
            if !self.check() { self.arm() }
        }
    }
}
