#if os(iOS) || os(macOS)
import OnePassCore
import SwiftUI
import VaultKit
import WebKit

/// Where "Changer pour moi" is offered (spec 2026-12-04, 4.1). Fail closed: the feature is Pro
/// (`ProFeature.changeForMe`, `AppModel.unlock(.changeForMe)`), and this branch has no Pro gate yet
/// (it lives on main): only Debug builds show the button until the branch is rebased on main.
enum ChangeForMeGate {
    static var available: Bool {
        #if DEBUG
        true
        #else
        false
        #endif
    }

    /// One change at a time on this device.
    @MainActor static var running = false
}

/// "Changer pour moi": Cléon changes the site's password in a page the user sees the whole time
/// (spec 2026-12-04, 4.2 and 4.3). The new password is saved in the item before the site's form is
/// sent; a CAPTCHA, a code Cléon does not hold, or an email to confirm hands the page to the user.
struct ChangeForMeSheet: View {
    let item: ChangeForMeItem
    let title: String
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    private enum Phase: Equatable {
        case approving
        case refused
        case running
        case done(ChangeOutcome)
        case unavailable
    }

    @State private var phase = Phase.approving
    @State private var host: ChangeWebHost?

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                statusBar
                if let host {
                    ChangeWebViewRepresentable(webView: host.webView)
                        .accessibilityIdentifier("changeForMe.page")
                } else {
                    Spacer()
                }
            }
            .navigationTitle(Text("changeForMe.title"))
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    if phase == .running {
                        Button("changeForMe.stop", role: .destructive) { host?.cancel() }
                            .accessibilityIdentifier("changeForMe.stop")
                    } else {
                        Button("common.close") { dismiss() }
                    }
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 720, minHeight: 640)
        #endif
        .interactiveDismissDisabled(phase == .running)
        .task { await start() }
        .onDisappear {
            host?.cancel()
        }
    }

    // MARK: status

    @ViewBuilder private var statusBar: some View {
        VStack(alignment: .leading, spacing: 6) {
            switch phase {
            case .approving:
                Label("changeForMe.approving", systemImage: "faceid")
            case .refused:
                Label("changeForMe.refused", systemImage: "xmark.circle")
            case .unavailable:
                Label("changeForMe.unavailable", systemImage: "exclamationmark.triangle")
            case .running:
                if let reason = host?.handingOver {
                    handOverBanner(reason)
                } else {
                    Label("changeForMe.working \(title)", systemImage: "wand.and.stars")
                }
            case .done(let outcome):
                outcomeLine(outcome)
            }
        }
        .font(.callout)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(.bar)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("changeForMe.status")
    }

    @ViewBuilder private func handOverBanner(_ reason: ChangeHandOver) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Label("changeForMe.yourTurn", systemImage: "hand.raised.fill").font(.headline)
            Text(Self.handOverText(reason)).fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("changeForMe.continue") { host?.resume() }
                    .buttonStyle(.borderedProminent)
                    .accessibilityIdentifier("changeForMe.continue")
                Button("changeForMe.stop", role: .destructive) { host?.cancel() }
            }
        }
    }

    @ViewBuilder private func outcomeLine(_ outcome: ChangeOutcome) -> some View {
        switch outcome {
        case .changed:
            Label("changeForMe.changed", systemImage: "checkmark.seal.fill").foregroundStyle(.green)
        case .unclear:
            Label("changeForMe.unclear", systemImage: "questionmark.circle")
        case .pending:
            Label("changeForMe.pendingEmail", systemImage: "envelope.badge")
        case .handedOver(let reason):
            Label(Self.handOverText(reason), systemImage: "hand.raised")
        case .failed(let reason):
            Label(reason == "login_rejected" ? "changeForMe.loginRejected" : "changeForMe.failed",
                systemImage: "xmark.octagon")
        }
    }

    static func handOverText(_ reason: ChangeHandOver) -> LocalizedStringKey {
        switch reason {
        case .captcha: "changeForMe.handOver.captcha"
        case .otp: "changeForMe.handOver.otp"
        case .email: "changeForMe.handOver.email"
        case .noForm: "changeForMe.handOver.noForm"
        case .rejected: "changeForMe.handOver.rejected"
        case .leftSite: "changeForMe.handOver.leftSite"
        case .stuck: "changeForMe.handOver.stuck"
        case .expired: "changeForMe.handOver.expired"
        }
    }

    // MARK: run

    private func start() async {
        guard phase == .approving, !ChangeForMeGate.running,
            let mission = ChangeMission(itemURL: item.url, itemID: item.itemID),
            let source = ChangeWebHost.agentSource()
        else {
            phase = .unavailable
            return
        }
        ChangeForMeGate.running = true
        defer { ChangeForMeGate.running = false }
        guard await approve(mission) else {
            phase = .refused
            return
        }
        let session = model.session
        let item = self.item
        let vault = ChangeWebHost.Vault(
            save: { next in try await session.changeBegin(vaultID: item.vaultID, itemID: item.itemID, next: next) },
            rollback: { try? await session.changeRollback(vaultID: item.vaultID, itemID: item.itemID) },
            confirm: { try? await session.changeConfirm(vaultID: item.vaultID, itemID: item.itemID) },
            otp: { item.totpCode() },
            newPassword: { ChangeForMeItem.newPassword(attempt: $0) ?? "" })
        let host = ChangeWebHost(
            mission: mission, username: item.username, current: item.password, vault: vault, agentSource: source)
        self.host = host
        phase = .running
        let outcome = await ChangeDriver.run(host)
        phase = .done(outcome)
    }

    /// The approval of the spec (4.1): a strong gesture, never remembered. On the Mac the request
    /// races the panel (Touch ID) and the iPhone (Face ID); on the iPhone, Face ID.
    private func approve(_ mission: ChangeMission) async -> Bool {
        #if os(macOS)
        let request = FfiApprovalRequest(
            surface: "mcp", client: "Cléon", clientVerified: true, action: "change_password",
            details: [
                FfiDetail(label: "site", value: mission.site),
                FfiDetail(label: "request", value: String(mission.requestHash.prefix(16))),
            ],
            targets: [FfiTarget(vault: "", item: title, field: "password")],
            rememberAllowed: false, strongRequired: true,
            confirmCode: String(format: "%06d", Int.random(in: 0..<1_000_000)))
        let answer = await model.developer.ask(request)
        return answer.decision != .deny
        #else
        return await SystemPresenceChecker().confirmWithBiometrics(
            prompt: String(localized: "changeForMe.faceIDReason \(mission.site)"))
        #endif
    }
}

#if os(macOS)
private struct ChangeWebViewRepresentable: NSViewRepresentable {
    let webView: WKWebView
    func makeNSView(context: Context) -> WKWebView { webView }
    func updateNSView(_ view: WKWebView, context: Context) {}
}
#else
private struct ChangeWebViewRepresentable: UIViewRepresentable {
    let webView: WKWebView
    func makeUIView(context: Context) -> WKWebView { webView }
    func updateUIView(_ view: WKWebView, context: Context) {}
}
#endif
#endif
