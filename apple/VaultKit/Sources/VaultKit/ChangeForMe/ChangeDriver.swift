import Foundation

// "Changer pour moi" (spec 2026-12-04, 4.2 and 4.3): the driver loop, ported from
// `extension/src/change/driver.ts` (the lab copy Playwright tests against five sites). It reads each
// frame through the page agent (`cleon-change-agent.js`) and decides the next step; the host (the
// WKWebView of `ChangeWebHost`) moves the bytes, keeps the vault and talks to the user.
//
// Order that matters: the new password is saved in the vault (`host.save`) before the change form is
// ever submitted. A stop at any point leaves both passwords in the vault.

/// What a frame shows, most urgent first.
public enum ChangePageState: String, Sendable, Codable, CaseIterable {
    case captcha
    case emailWait = "email_wait"
    case success, error, otp, change, login, unknown
}

/// The agent's `detect()` answer.
public struct ChangeDetected: Sendable, Equatable, Codable {
    public var state: ChangePageState
    /// The error text near the fields (state `error`), lowercased, at most 200 characters.
    public var error: String?

    public init(state: ChangePageState, error: String? = nil) {
        self.state = state
        self.error = error
    }
}

/// One frame of the page, with the agent loaded.
@MainActor
public protocol ChangeAgentFrame: AnyObject {
    func detect() async -> ChangeDetected?
    func fillLogin(username: String, password: String) async -> Bool
    func fillChange(current: String, next: String) async -> Bool
    func fillOtp(_ code: String) async -> Bool
    func submit() async -> Bool
}

/// Why the user takes over.
public enum ChangeHandOver: String, Sendable, Equatable {
    case captcha, otp, email
    case noForm = "no_form"
    case rejected
    case leftSite = "left_site"
    case stuck, expired
}

/// The page and the vault, as the driver sees them.
@MainActor
public protocol ChangeHost: AnyObject {
    var username: String { get }
    /// The password the site knows now (the item's current one when the run started).
    var current: String { get }
    /// `https://<site>/.well-known/change-password`.
    var startURL: URL { get }
    func goto(_ url: URL) async
    func url() -> URL?
    func frames() -> [any ChangeAgentFrame]
    func sleep(milliseconds: Int) async
    /// The page is still on the mission's site (`site` or a subdomain).
    func inMission(_ url: URL?) -> Bool
    /// The mission's 10 minutes are over (or the user cancelled).
    var missionEnded: Bool { get }
    /// A new password; `attempt` is 1, then 2 after a rejection (shorter, plainer).
    func newPassword(attempt: Int) -> String
    /// The current TOTP code when the item holds a secret, else nil.
    func otp() -> String?
    /// Saves `next` as the item's password, the old one to history, tag `onepass:pending-change`.
    /// Throws when the vault refused: the driver then stops before the site sees anything.
    func save(_ next: String) async throws
    /// Puts the old password back as current (the site refused the new one).
    func rollback() async
    /// The site took the new password: removes the tag.
    func confirm() async
    /// Shows "À toi" for `reason` and waits. True when the page moved on (the CAPTCHA is gone, the
    /// user typed the code), false when the user stops.
    func handOver(_ reason: ChangeHandOver) async -> Bool
}

public enum ChangeOutcome: Sendable, Equatable {
    case changed
    /// The new password is saved and was submitted, but the page did not say it worked.
    case unclear
    /// Waiting on the user (email link). The tag stays; the new password is current.
    case pending(ChangeHandOver)
    case handedOver(ChangeHandOver)
    case failed(String)
}

@MainActor
public enum ChangeDriver {
    /// Most steps of one change (a step is one look at the page).
    public static let maxSteps = 120
    /// Pause between two looks.
    public static let stepMilliseconds = 250
    /// Looks with nothing recognised before giving up (about 4 s).
    public static let maxUnknown = 16

    private static let priority: [ChangePageState] = [
        .captcha, .emailWait, .success, .error, .otp, .change, .login,
    ]

    private static func look(_ host: any ChangeHost) async -> (frame: any ChangeAgentFrame, seen: ChangeDetected)? {
        var best: (frame: any ChangeAgentFrame, seen: ChangeDetected, rank: Int)?
        for frame in host.frames() {
            guard let seen = await frame.detect(), seen.state != .unknown,
                let rank = priority.firstIndex(of: seen.state)
            else { continue }
            if best == nil || rank < best!.rank { best = (frame, seen, rank) }
        }
        return best.map { ($0.frame, $0.seen) }
    }

    public static func run(_ host: any ChangeHost) async -> ChangeOutcome {
        var run = Run(host: host)
        return await run.go()
    }

    @MainActor private struct Run {
        let host: any ChangeHost
        var attempt = 1
        var saved = false
        var submitted = false
        var logins = 0
        var unknown = 0
        var lastAction = ""
        /// Page URL when the last action was taken: the same state on another page is a new step.
        var actedAt: URL?
        var here: URL?

        init(host: any ChangeHost) { self.host = host }

        func waiting(_ action: String) -> Bool { lastAction == action && actedAt == here }

        mutating func act(_ action: String) {
            lastAction = action
            actedAt = here
        }

        /// Ends the run: rolls back a saved password the site never got.
        mutating func stop(_ outcome: ChangeOutcome) async -> ChangeOutcome {
            if saved && !submitted { await host.rollback() }
            return outcome
        }

        mutating func go() async -> ChangeOutcome {
            await host.goto(host.startURL)
            for _ in 0..<ChangeDriver.maxSteps {
                if host.missionEnded {
                    return submitted ? .unclear : await stop(.handedOver(.expired))
                }
                if !host.inMission(host.url()) {
                    return await stop(.handedOver(.leftSite))
                }
                guard let found = await ChangeDriver.look(host) else {
                    unknown += 1
                    if unknown >= ChangeDriver.maxUnknown {
                        if submitted { return .unclear }
                        return await stop(.handedOver(lastAction.isEmpty ? .noForm : .stuck))
                    }
                    await host.sleep(milliseconds: ChangeDriver.stepMilliseconds)
                    continue
                }
                unknown = 0
                let (frame, seen) = found
                here = host.url()
                switch seen.state {
                case .captcha:
                    guard await host.handOver(.captcha) else { return await stop(.handedOver(.captcha)) }
                    act("captcha")
                case .emailWait:
                    // The new password is current in the vault; the tag reminds the user.
                    return submitted ? .pending(.email) : await stop(.handedOver(.email))
                case .success:
                    if submitted {
                        await host.confirm()
                        return .changed
                    }
                    return await stop(.handedOver(.stuck))
                case .error:
                    if !submitted { return await stop(.failed("login_rejected")) }
                    // The site refused the new password: back to the old one, one more try, then the user.
                    await host.rollback()
                    saved = false
                    submitted = false
                    if attempt >= 2 { return .handedOver(.rejected) }
                    attempt += 1
                    switch await fillAndSubmitChange(frame) {
                    case .some(true): act("change")
                    case .some(false): break
                    case .none: return .failed("vault_refused")
                    }
                case .otp:
                    if let code = host.otp() {
                        if !waiting("otp") {
                            _ = await frame.fillOtp(code)
                            _ = await frame.submit()
                            act("otp")
                        }
                    } else if !(await host.handOver(.otp)) {
                        return await stop(.handedOver(.otp))
                    }
                case .change:
                    if waiting("change") && submitted { break }  // waiting for the answer
                    switch await fillAndSubmitChange(frame) {
                    case .some(true): act("change")
                    case .some(false): break
                    case .none: return .failed("vault_refused")
                    }
                case .login:
                    if waiting("login") { break }  // waiting for the answer
                    logins += 1
                    if logins > 3 { return await stop(.failed("login_loop")) }
                    _ = await frame.fillLogin(username: host.username, password: host.current)
                    _ = await frame.submit()
                    act("login")
                case .unknown:
                    break
                }
                await host.sleep(milliseconds: ChangeDriver.stepMilliseconds)
            }
            if submitted { return .unclear }
            return await stop(.handedOver(.stuck))
        }

        /// Saves, fills, submits. True when submitted, false when the form could not be filled
        /// (rolled back), nil when the vault refused the save (nothing reached the site).
        mutating func fillAndSubmitChange(_ frame: any ChangeAgentFrame) async -> Bool? {
            let next = host.newPassword(attempt: attempt)
            // Save first: from here on the vault holds both passwords.
            do { try await host.save(next) } catch { return nil }
            saved = true
            guard await frame.fillChange(current: host.current, next: next) else {
                await host.rollback()
                saved = false
                return false
            }
            submitted = await frame.submit()
            return submitted
        }
    }
}
