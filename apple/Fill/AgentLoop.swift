import AppKit
import ApplicationServices
import FillKit
import OnePassCore
import os

/// The helper's agent loop (spec 2026-12-01-agent-fill-missions-design, 5.1): it serves the
/// `{"app": "frontmost"}` target of `fill_in_browser` on the frontmost app's web page, through
/// Accessibility only. `agent_wait` long-polls on the bridge's agent lane; a probe finds the web
/// area holding the focus and answers its origin and title; a fill writes the approved item's
/// values by the `kAXValueAttribute` setter, the page checked again before every field, then
/// presses the sign-in button when asked. Never a typed key, never the clipboard.
///
/// Started by the app once the bridge answers and Accessibility is granted; `stop` ends it. A
/// lost bridge ends the loop (`onDisconnect`, the app starts it again when the bridge answers);
/// any other error waits 1, 2, 4... up to 30 s (5 s for a locked vault) before the next
/// `agent_wait`.
@MainActor
final class AgentLoop {
    /// Called when the loop ended on its own because the bridge is gone.
    var onDisconnect: (() -> Void)?
    /// The apps allowed to drive an agent fill; the app updates it when the setting changes.
    var allow: AgentAllowList

    private let link: BridgeLink
    private let page: AXPage
    private var task: Task<Void, Never>?
    /// What each answered probe found, by request id, for the fill job that may follow.
    private var probed: [UInt64: Probed] = [:]
    /// Answered probes kept at most (one at a time in practice), the oldest dropped first.
    private static let probesKept = 8
    private static let backoffCap: Duration = .seconds(30)
    /// A locked vault unlocks at the user's hand: the loop asks again soon.
    private static let lockedBackoffCap: Duration = .seconds(5)
    /// How long a fill waits for the probed app to come back to the front (the approval panel
    /// of the Mac app may still hold it for a moment).
    private static let frontWait: Duration = .seconds(2)
    private static let log = Logger(
        subsystem: Bundle.main.bundleIdentifier ?? "me.somalabs.onepass.fill", category: "agent")

    /// The page a probe answered for: never a value.
    private struct Probed: Sendable {
        let origin: String
        let handle: String
        /// Process, window and web area at the probe (`FocusGuard` over the area and its window).
        let focusGuard: FocusGuard
        let pid: pid_t
        let order: UInt64
    }

    private var probeCount: UInt64 = 0

    init(link: BridgeLink, page: AXPage, allow: AgentAllowList) {
        self.link = link
        self.page = page
        self.allow = allow
    }

    var isRunning: Bool { task != nil }

    func start() {
        guard task == nil else { return }
        task = Task { [weak self] in await self?.run() }
    }

    func stop() {
        task?.cancel()
        task = nil
        probed.removeAll()
    }

    // MARK: Loop

    private func run() async {
        var failures = 0
        while !Task.isCancelled {
            do {
                let job = try await link.agentWait()
                failures = 0
                guard let job else { continue }
                guard !Task.isCancelled else {
                    // Stopped while the job was on its way: the app hears it, nothing is served.
                    await fail(Self.requestID(of: job), "timeout")
                    break
                }
                await serve(job)
            } catch {
                if Task.isCancelled { break }
                if Self.isDisconnect(error) {
                    Self.log.notice("agent loop ended: bridge gone")
                    task = nil
                    probed.removeAll()
                    onDisconnect?()
                    return
                }
                var delay = Self.backoff(failures)
                if case .Locked = error as? OnePassError { delay = min(delay, Self.lockedBackoffCap) }
                failures += 1
                Self.log.error("agent_wait failed: \(String(describing: error), privacy: .public)")
                try? await Task.sleep(for: delay)
            }
        }
    }

    /// 1, 2, 4, 8, 16 then 30 s.
    static func backoff(_ failures: Int) -> Duration {
        min(.seconds(1 << min(failures, 5)), backoffCap)
    }

    /// The app is closed, refuses the socket, or is not the OnePass app of this team.
    static func isDisconnect(_ error: any Error) -> Bool {
        switch error as? OnePassError {
        case .AppClosed: true
        case .Validation(field: "bridge", reason: "untrusted_app"): true
        default: false
        }
    }

    static func requestID(of job: FfiAgentJob) -> UInt64 {
        switch job {
        case .probe(let requestID, _): requestID
        case .fill(let requestID, _, _, _, _): requestID
        }
    }

    private func serve(_ job: FfiAgentJob) async {
        switch job {
        case .probe(let requestID, let url):
            await probe(requestID, url: url)
        case .fill(let requestID, let itemID, let isCard, let submit, let pageHandle):
            await fill(requestID, itemID: itemID, isCard: isCard, submit: submit, pageHandle: pageHandle)
        }
    }

    // MARK: Probe

    private func probe(_ requestID: UInt64, url: String) async {
        let page = self.page
        let allow = self.allow
        // Every Accessibility read off main: the snapshot, then the area's pid, handle and guard.
        let (input, found) = await AX.offMain { () -> (AgentProbeInput, (pid_t, String, FocusGuard)?) in
            let (input, area) = page.snapshot(requestedURL: url, allow: allow)
            guard let area, let pid = AXPage.pid(of: area), let handle = AXPage.handle(of: area) else {
                return (input, nil)
            }
            return (input, (pid, handle, FocusGuard(pid: pid, elementID: Self.pageID(area))))
        }.value
        let verdict = agentProbe(input, allow: allow, isExtensionBrowser: KnownBrowsers.contains)
        guard case .ok(let origin, let title) = verdict else {
            if case .fail(let code) = verdict { await fail(requestID, code) }
            return
        }
        guard let (pid, handle, focusGuard) = found else {
            await fail(requestID, "no_page_url")
            return
        }
        probeCount &+= 1
        probed[requestID] = Probed(origin: origin, handle: handle, focusGuard: focusGuard, pid: pid, order: probeCount)
        if probed.count > Self.probesKept, let oldest = probed.min(by: { $0.value.order < $1.value.order }) {
            probed.removeValue(forKey: oldest.key)
        }
        let appName = NSRunningApplication(processIdentifier: pid)?.localizedName ?? input.frontBundleID
        do {
            try await link.agentProbeOK(
                requestID: requestID, pageTitle: title, origin: origin, pageHandle: handle, appName: appName)
        } catch {
            probed.removeValue(forKey: requestID)
            Self.log.error("probe answer not sent: \(String(describing: error), privacy: .public)")
            // The answer did not go: the request ends as a failed probe, not as silence.
            await fail(requestID, "tab_mismatch")
        }
    }

    /// What `FocusGuard` compares for a page: its web area and that area's window.
    nonisolated private static func pageID(_ area: AXUIElement) -> ElementID {
        ElementID.of(element: area, window: AXPage.window(of: area))
    }

    // MARK: Fill

    /// The page right now, when it is still the probed one: the probed app frontmost, its focus
    /// inside the same web area of the same window (`FocusGuard`), the same handle, and the same
    /// HTTPS origin (`pageStillSame`). Nil on any change. Blocking reads: call off main, and in
    /// the same closure as the write it guards.
    nonisolated private static func samePage(_ p: Probed, page: AXPage) -> AXUIElement? {
        guard let (area, url) = page.focusedArea(pid: p.pid), AXPage.pid(of: area) == p.pid,
            p.focusGuard.holds(pid: p.pid, elementID: pageID(area)),
            AXPage.handle(of: area) == p.handle,
            pageStillSame(original: p.origin, now: url)
        else { return nil }
        return area
    }

    /// `samePage`, off main.
    private func samePage(_ p: Probed) async -> AXUIElement? {
        let page = self.page
        return await AX.offMain { Self.samePage(p, page: page) }.value
    }

    /// One field write: nothing written unless the page is still the probed one, checked in the
    /// same pass as the setter.
    private enum WriteResult { case written, refused, pageChanged }

    private func fill(_ requestID: UInt64, itemID: String, isCard: Bool, submit: Bool, pageHandle: String) async {
        guard let p = probed.removeValue(forKey: requestID), p.handle == pageHandle else {
            await fail(requestID, "tab_mismatch")
            return
        }
        // The approval panel may still be in front for a moment: the probed app gets it back.
        var area = await samePage(p)
        let deadline = ContinuousClock.now + Self.frontWait
        while area == nil, ContinuousClock.now < deadline, FocusWatcher.frontmostPID() != p.pid {
            try? await Task.sleep(for: .milliseconds(150))
            area = await samePage(p)
        }
        guard let area else {
            await fail(requestID, "tab_mismatch")
            return
        }
        let page = self.page
        let input = Unchecked(value: area)
        let refs = await AX.offMain { page.fields(in: input.value) }.value
        let wanted: Set<String> =
            isCard ? ["cardholder", "number", "exp_month", "exp_year", "cvv"] : ["username", "password", "totp"]
        let targets = refs.filter { $0.field.map(wanted.contains) ?? false }
        guard !targets.isEmpty else {
            await fail(requestID, "no_fields")
            return
        }
        var values: [String: SecretBuffer]
        do {
            let got = try await link.agentValues(requestID: requestID, itemID: itemID, isCard: isCard)
            values = Dictionary(got.map { ($0.field, $0.value) }, uniquingKeysWith: { first, _ in first })
        } catch {
            Self.log.error("agent values refused: \(String(describing: error), privacy: .public)")
            await fail(requestID, Self.failCode(for: error))
            return
        }
        var filled: [String] = []
        var lastFilled: AXFieldRef?
        for ref in targets {
            guard let name = ref.field, let secret = values.removeValue(forKey: name) else { continue }
            let element = Unchecked(value: ref)
            let result = await AX.offMain { () -> WriteResult in
                guard Self.samePage(p, page: page) != nil else { return .pageChanged }
                return page.set(element.value, secret) ? .written : .refused
            }.value
            // `secret` is not used again: its buffer is wiped once this iteration releases it.
            switch result {
            case .written:
                filled.append(name)
                lastFilled = ref
            case .refused:
                break
            case .pageChanged:
                // Nothing more is written; the values left are released (and wiped) on return.
                values.removeAll()
                await fail(requestID, "tab_mismatch")
                return
            }
        }
        // Values with no field on the page (a code the page does not ask for) go now.
        values.removeAll()
        guard !filled.isEmpty, let lastFilled else {
            await fail(requestID, "no_fields")
            return
        }
        var submitted = false
        // A card is never submitted (spec 5.1, step 11). A login only once its password is in, or
        // on a page that asks for none yet (identifier-first).
        let pageHasPassword = targets.contains { $0.field == "password" }
        if submit, !isCard, filled.contains("password") || !pageHasPassword {
            let field = Unchecked(value: lastFilled)
            submitted = await AX.offMain { () -> Bool in
                guard let area = Self.samePage(p, page: page),
                    let button = page.submitButton(in: area, below: field.value)
                else { return false }
                return page.press(button)
            }.value
        }
        do {
            try await link.agentFillDone(requestID: requestID, filled: filled, submitted: submitted)
        } catch {
            Self.log.error("fill answer not sent: \(String(describing: error), privacy: .public)")
        }
    }

    /// The agent code for a refused value request: a ticket expired or spent (`not_allowed`)
    /// reads as a timeout, as in the extension; anything else as no field filled.
    static func failCode(for error: any Error) -> String {
        if case .Validation(field: "bridge", reason: let reason) = error as? OnePassError,
            reason == "not_allowed" || reason == "timeout"
        {
            return "timeout"
        }
        return "no_fields"
    }

    private func fail(_ requestID: UInt64, _ code: String) async {
        do {
            try await link.agentFail(requestID: requestID, code: code)
        } catch {
            Self.log.error("agent_fail \(code, privacy: .public) not sent: \(String(describing: error), privacy: .public)")
        }
    }
}
