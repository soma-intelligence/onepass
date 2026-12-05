import CompanionLink
import SwiftUI
import WatchConnectivity

@main
struct OnePassWatchApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var host = WatchModelHost()

    var body: some Scene {
        WindowGroup {
            WatchRootView(model: host.model)
                .sheet(item: host.pendingApproval) { prompt in
                    WatchApprovalView(prompt: prompt) { approve in
                        host.answer(prompt, approve: approve)
                    }
                }
                .onChange(of: scenePhase, initial: true) { _, phase in
                    host.scenePhaseChanged(phase)
                }
        }
        // `transferUserInfo` from the iPhone wakes the app in the background (an approval request):
        // the session delivers it while this task runs.
        .backgroundTask(.watchConnectivity) {
            await WatchModelHost.drainWatchConnectivity()
        }
    }
}

/// Picks the model once per process: the real `WatchVault`, or in Debug the in-memory demo
/// (`-OnePassWatchDemo YES`, fictional data, no key).
@MainActor
final class WatchModelHost {
    let model: any WatchEntriesModel
    private let vault: WatchVault?
    /// "Watch tap to approve" (OP-42): nil in the demo.
    let approval: WatchApprovalModel?
    private let notifier: WatchApprovalNotifier?
    private var started = false
    private var isActive = false

    init() {
        #if DEBUG
            if UserDefaults.standard.bool(forKey: "OnePassWatchDemo") {
                model = DemoWatchModel()
                vault = nil
                approval = nil
                notifier = nil
                return
            }
        #endif
        let transport = WatchConnectivityTransport()
        let vault = WatchVault(
            transport: transport,
            keys: SystemWatchKeyStore(),
            payloadURL: Self.payloadURL
        )
        self.vault = vault
        model = vault
        let approval = WatchApprovalModel(transport: transport)
        let notifier = WatchApprovalNotifier(model: approval)
        self.approval = approval
        self.notifier = notifier
        vault.onApprovalMessage = { [weak approval] message in approval?.receive(message) }
        approval.onPrompt = { [weak self, weak notifier] prompt in
            if self?.isActive != true { notifier?.post(prompt) }
        }
        // At launch, before any foreground: a background wake must receive the request.
        vault.startLink()
        approval.announce()
    }

    /// The prompt the sheet shows.
    var pendingApproval: Binding<WatchApprovalPrompt?> {
        Binding(
            get: { [weak self] in self?.approval?.pending },
            set: { [weak self] value in
                // Swiped away: a decline.
                if value == nil, let prompt = self?.approval?.pending { self?.approval?.answer(prompt.id, approve: false) }
            })
    }

    func answer(_ prompt: WatchApprovalPrompt, approve: Bool) {
        approval?.answer(prompt.id, approve: approve)
        if approve, prompt.kind == .pair { notifier?.requestAuthorization() }
    }

    /// Waits while the session still has content to deliver (at most 20 s of the wake).
    static func drainWatchConnectivity() async {
        for _ in 0..<40 {
            if !WCSession.isSupported() || !WCSession.default.hasContentPending { return }
            try? await Task.sleep(for: .milliseconds(500))
        }
    }

    /// Foreground opens the vault, anything else releases it (spec 5.2).
    func scenePhaseChanged(_ phase: ScenePhase) {
        guard let vault else { return }
        isActive = phase == .active
        if phase == .active { approval?.retry() }
        if phase == .active {
            // `start()` also retries after a passcode was set on the watch.
            if !started || vault.state == .needsPasscode {
                started = true
                vault.start()
            } else {
                vault.activate()
            }
        } else {
            vault.deactivate()
        }
    }

    private static var payloadURL: URL {
        URL.applicationSupportDirectory
            .appending(path: "OnePass", directoryHint: .isDirectory)
            .appending(path: "companion.sealed", directoryHint: .notDirectory)
    }
}
