#if canImport(WebKit)
import Foundation
import Observation
import WebKit

/// The WKWebView side of "Changer pour moi" (spec 2026-12-04, 4.2): a non-persistent page the user
/// sees the whole time, with the page agent (`cleon-change-agent.js`) in every frame, in a content
/// world of its own so the page's scripts cannot see or replace it. It is the `ChangeHost` the
/// driver runs on; the vault steps are the closures the app gives it (`Vault`).
///
/// The page cannot leave the mission's site: a main-frame navigation elsewhere is cancelled and
/// ends the run (`left_site`). Frames of other sites (a CAPTCHA widget) load, but the agent is
/// only asked in frames of the mission's site.
@MainActor
@Observable
public final class ChangeWebHost: NSObject, ChangeHost {
    /// The vault side: each closure runs one core call (`change_begin`, `change_rollback`,
    /// `change_confirm`) for the item.
    public struct Vault {
        public var save: @MainActor (String) async throws -> Void
        public var rollback: @MainActor () async -> Void
        public var confirm: @MainActor () async -> Void
        /// The current TOTP code when the item holds a secret.
        public var otp: @MainActor () -> String?
        /// A new password; `attempt` 2 is shorter and plainer.
        public var newPassword: @MainActor (Int) -> String

        public init(
            save: @escaping @MainActor (String) async throws -> Void,
            rollback: @escaping @MainActor () async -> Void,
            confirm: @escaping @MainActor () async -> Void,
            otp: @escaping @MainActor () -> String?,
            newPassword: @escaping @MainActor (Int) -> String
        ) {
            self.save = save
            self.rollback = rollback
            self.confirm = confirm
            self.otp = otp
            self.newPassword = newPassword
        }
    }

    /// The agent's world: the page's own scripts never reach it.
    static let world = WKContentWorld.world(name: "cleon-change")
    static let messageName = "cleonChange"

    public let mission: ChangeMission
    public let username: String
    public let current: String
    @ObservationIgnored private let vault: Vault
    @ObservationIgnored private let now: () -> Date

    /// The page. Shown by the sheet; the driver acts on it.
    @ObservationIgnored public let webView: WKWebView
    /// "À toi": why the user has the page now, nil while the agent works.
    public private(set) var handingOver: ChangeHandOver?
    /// The user stopped the run.
    public private(set) var cancelled = false
    /// A main-frame navigation off the mission's site was blocked.
    public private(set) var leftSite = false

    @ObservationIgnored private var frameInfos: [String: WKFrameInfo] = [:]
    @ObservationIgnored private var handOverAnswer: CheckedContinuation<Bool, Never>?
    @ObservationIgnored private var navigation: CheckedContinuation<Void, Never>?

    public var startURL: URL { mission.startURL }

    /// `agentSource` is the bundled page agent (`ChangeWebHost.agentSource()` in the app).
    /// `schemeHandlers` serve the tests' local sites (`cleon-lab://`).
    public init(
        mission: ChangeMission, username: String, current: String, vault: Vault,
        agentSource: String, schemeHandlers: [String: any WKURLSchemeHandler] = [:],
        now: @escaping () -> Date = { Date() }
    ) {
        self.mission = mission
        self.username = username
        self.current = current
        self.vault = vault
        self.now = now
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        for (scheme, handler) in schemeHandlers { config.setURLSchemeHandler(handler, forURLScheme: scheme) }
        let controller = config.userContentController
        // Each document of the mission's site says it is ready, with an id of its own: the frame
        // list follows the page without enumerating frames.
        let ready = """
            ;(() => {
              const id = Math.random().toString(36).slice(2) + Date.now().toString(36);
              window.webkit.messageHandlers.\(Self.messageName).postMessage(id);
            })();
            """
        controller.addUserScript(
            WKUserScript(
                source: agentSource + "\n" + ready, injectionTime: .atDocumentEnd, forMainFrameOnly: false,
                in: Self.world))
        webView = WKWebView(frame: .zero, configuration: config)
        super.init()
        controller.add(MessageRelay(owner: self), contentWorld: Self.world, name: Self.messageName)
        webView.navigationDelegate = self
    }

    /// The page agent shipped in VaultKit (built by `extension/scripts/build-change-agent.mjs`).
    public static func agentSource() -> String? {
        guard let url = Bundle.module.url(forResource: "cleon-change-agent", withExtension: "js") else { return nil }
        return try? String(contentsOf: url, encoding: .utf8)
    }

    /// The user stops: the run ends at its next step.
    public func cancel() {
        cancelled = true
        answerHandOver(false)
    }

    /// The user says the page is ready again ("Continuer").
    public func resume() { answerHandOver(true) }

    // MARK: ChangeHost

    public var missionEnded: Bool { cancelled || mission.expired(at: now()) }

    public func goto(_ url: URL) async {
        frameInfos = [:]
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            navigation?.resume()
            navigation = c
            webView.load(URLRequest(url: url))
        }
    }

    public func url() -> URL? { webView.url }

    public func inMission(_ url: URL?) -> Bool { !leftSite && mission.allows(url) }

    public func frames() -> [any ChangeAgentFrame] {
        frameInfos.compactMap { id, info in
            guard mission.allows(info.request.url) || info.isMainFrame else { return nil }
            return Frame(id: id, info: info, host: self)
        }
    }

    public func sleep(milliseconds: Int) async {
        try? await Task.sleep(for: .milliseconds(milliseconds))
    }

    public func newPassword(attempt: Int) -> String { vault.newPassword(attempt) }
    public func otp() -> String? { vault.otp() }
    public func save(_ next: String) async throws { try await vault.save(next) }
    public func rollback() async { await vault.rollback() }
    public func confirm() async { await vault.confirm() }

    /// Waits until the page no longer shows `reason`'s state (the user solved the CAPTCHA, typed
    /// the code), the user taps "Continuer" (true) or "Arrêter" (false), or the mission ends.
    public func handOver(_ reason: ChangeHandOver) async -> Bool {
        handingOver = reason
        defer { handingOver = nil }
        let watcher = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(500))
                guard let self, !Task.isCancelled else { return }
                if self.missionEnded {
                    self.answerHandOver(false)
                    return
                }
                if await !self.stillShows(reason) {
                    self.answerHandOver(true)
                    return
                }
            }
        }
        let answer = await withCheckedContinuation { (c: CheckedContinuation<Bool, Never>) in
            handOverAnswer = c
        }
        watcher.cancel()
        return answer && !missionEnded
    }

    private func stillShows(_ reason: ChangeHandOver) async -> Bool {
        let state: ChangePageState
        switch reason {
        case .captcha: state = .captcha
        case .otp: state = .otp
        default: return true
        }
        for frame in frames() where await frame.detect()?.state == state { return true }
        return false
    }

    private func answerHandOver(_ value: Bool) {
        let c = handOverAnswer
        handOverAnswer = nil
        c?.resume(returning: value)
    }

    // MARK: frames

    fileprivate func ready(id: String, info: WKFrameInfo) {
        // A new main document replaces the old one. Frames of the old document fail their next
        // call and are dropped then (`drop`).
        if info.isMainFrame { frameInfos = frameInfos.filter { !$0.value.isMainFrame } }
        frameInfos[id] = info
    }

    fileprivate func drop(id: String) { frameInfos[id] = nil }

    /// Runs `body` (a function body using `api`, the agent) in one frame; nil when the frame is gone.
    fileprivate func call(_ body: String, arguments: [String: Any] = [:], in info: WKFrameInfo) async -> String? {
        await withCheckedContinuation { (c: CheckedContinuation<String?, Never>) in
            let wrapped = """
                const api = window.__cleonChange;
                if (!api) return null;
                return JSON.stringify((() => { \(body) })());
                """
            webView.callAsyncJavaScript(wrapped, arguments: arguments, in: info, in: Self.world) { result in
                switch result {
                case .success(let value): c.resume(returning: value as? String)
                case .failure: c.resume(returning: nil)
                }
            }
        }
    }

    /// One frame as the driver sees it.
    @MainActor
    final class Frame: ChangeAgentFrame {
        let id: String
        let info: WKFrameInfo
        weak var host: ChangeWebHost?

        init(id: String, info: WKFrameInfo, host: ChangeWebHost) {
            self.id = id
            self.info = info
            self.host = host
        }

        private func run(_ body: String, _ arguments: [String: Any] = [:]) async -> String? {
            guard let host else { return nil }
            let out = await host.call(body, arguments: arguments, in: info)
            if out == nil { host.drop(id: id) }
            return out
        }

        private func flag(_ body: String, _ arguments: [String: Any] = [:]) async -> Bool {
            await run(body, arguments) == "true"
        }

        func detect() async -> ChangeDetected? {
            guard let json = await run("return api.detect();"), let data = json.data(using: .utf8) else { return nil }
            return try? JSONDecoder().decode(ChangeDetected.self, from: data)
        }

        func fillLogin(username: String, password: String) async -> Bool {
            await flag("return api.fillLogin(u, p);", ["u": username, "p": password])
        }

        func fillChange(current: String, next: String) async -> Bool {
            await flag("return api.fillChange(c, n);", ["c": current, "n": next])
        }

        func fillOtp(_ code: String) async -> Bool {
            await flag("return api.fillOtp(code);", ["code": code])
        }

        func submit() async -> Bool { await flag("return api.submit();") }
    }

    /// The script message handler, held weakly by WebKit's controller through this relay.
    private final class MessageRelay: NSObject, WKScriptMessageHandler {
        weak var owner: ChangeWebHost?
        init(owner: ChangeWebHost) { self.owner = owner }

        func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
            guard let id = message.body as? String, id.count <= 64 else { return }
            let info = message.frameInfo
            MainActor.assumeIsolated { owner?.ready(id: id, info: info) }
        }
    }
}

extension ChangeWebHost: WKNavigationDelegate {
    public func webView(
        _ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
        decisionHandler: @escaping @MainActor (WKNavigationActionPolicy) -> Void
    ) {
        // Frames of other sites load (a CAPTCHA widget); the page itself stays on the site.
        let mainFrame = action.targetFrame?.isMainFrame ?? true
        if mainFrame, !mission.allows(action.request.url) {
            leftSite = true
            decisionHandler(.cancel)
            finishNavigation()
            return
        }
        decisionHandler(.allow)
    }

    public func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) { finishNavigation() }

    public func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: any Error) {
        finishNavigation()
    }

    public func webView(
        _ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: any Error
    ) {
        finishNavigation()
    }

    private func finishNavigation() {
        let c = navigation
        navigation = nil
        c?.resume()
    }
}
#endif
