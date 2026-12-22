#if os(macOS)
import DesignKit
import SwiftUI
import VaultKit

/// "Configurer un appareil…" (Mac): this Mac shows the pairing code, the new iPhone or iPad scans it or
/// types it. A big QR code and, under it, the 8-character code, both renewed every 30 s. Then the
/// 6-digit code both screens show, "Les codes sont identiques", Touch ID (else the master password)
/// and the grant. A public request is not served here: lending items starts from an iPhone or iPad.
struct HostDeviceSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var flow: PairingApproverFlow?
    @State private var password = ""
    @State private var approving = false

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            Group {
                if let flow {
                    content(flow)
                } else {
                    ProgressView()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(width: 480, height: 640)
        .onAppear {
            guard flow == nil else { return }
            let created = PairingApproverFlow(vault: model.session, listener: LocalNetworkPairingListener())
            flow = created
            created.startHosting()
        }
        .onDisappear {
            flow?.cancel()
            password = ""
        }
    }

    private var header: some View {
        HStack {
            Text("Configurer un appareil").font(.headline)
            Spacer()
            // Not while the grant is sent: it may already be out.
            Button(finished ? "OK" : "Annuler") { close() }
                .keyboardShortcut(.cancelAction)
                .disabled(granting)
                .accessibilityIdentifier("host.close")
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
    }

    private var granting: Bool {
        if case .granting = flow?.state { true } else { false }
    }

    private var finished: Bool {
        switch flow?.state {
        case .done, .failed: true
        default: false
        }
    }

    private func close() {
        flow?.cancel()
        dismiss()
    }

    @ViewBuilder private func content(_ flow: PairingApproverFlow) -> some View {
        switch flow.state {
        case .idle, .connecting:
            ProgressView().controlSize(.large)
        case .inviting:
            // The invite direction has its own sheet (ApproveDeviceSheet); never started here.
            ProgressView().controlSize(.large)
        case .hosting(let code):
            hosting(code)
        case .comparing(let sas, let peer, let requestedMode):
            if requestedMode == .public {
                PairingOutcome(
                    title: "Utilise ton iPhone ou ton iPad",
                    message: String(localized: "pairing.guestSessionLentFrom"),
                    symbol: "iphone", identifier: "host.public")
                .onAppear { flow.cancel() }
            } else {
                PairingCompareForm(
                    prefix: "host", sas: sas, peer: peer, mode: requestedMode, error: flow.approvalError,
                    password: $password, approving: approving,
                    approve: { Task { await approve(flow, mode: requestedMode) } },
                    reject: { flow.cancel() })
            }
        case .waitingForPeer:
            PairingStatus(
                label: "En attente du nouvel appareil...",
                action: "Confirme que les codes sont identiques sur le nouvel appareil.")
        case .granting:
            PairingStatus(label: "Envoi...")
        case .publicRunning:
            // Never reached: a public request is refused above.
            EmptyView()
        case .done:
            PairingOutcome(
                title: "Appareil ajouté", message: String(localized: "pairing.itNowAsksFor"),
                symbol: "checkmark.circle.fill", tint: Theme.RX.Palette.positive.color, identifier: "host.outcome")
        case .failed(let failure):
            PairingOutcome(
                title: "L'appairage n'a pas abouti", message: failure.message,
                symbol: "exclamationmark.triangle.fill", tint: Theme.RX.Palette.negative.color,
                identifier: "host.outcome")
        }
    }

    // MARK: - The code on screen

    private func hosting(_ code: FfiHostCode) -> some View {
        VStack(spacing: Theme.Space.xl) {
            Text("pairing.chooseIAlreadyHave")
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
            PairingQRView(text: code.qrText, expiresAt: Date(timeIntervalSince1970: TimeInterval(code.expiresAt)))
            Text(verbatim: code.shortText)
                .font(.system(size: 38, weight: .semibold, design: .monospaced))
                .textSelection(.disabled)
                .privacySensitive()
                .accessibilityLabel(Text("Code d'appairage"))
                .accessibilityValue(Text(verbatim: code.shortText.filter { $0 != "-" }.map(String.init).joined(separator: " ")))
                .accessibilityIdentifier("host.code")
        }
        .padding(Theme.Space.xl)
    }

    // MARK: - Approval

    /// Presence (Touch ID, else the master password) then the grant.
    private func approve(_ flow: PairingApproverFlow, mode: FfiDeviceMode) async {
        // Set before the first await: a second click or Return does nothing.
        guard !approving else { return }
        approving = true
        defer { approving = false }
        if flow.approvalError != nil, !password.isEmpty {
            let typed = SecretBytes(utf8: password)
            password = ""
            defer { typed.wipe() }
            await flow.approve(mode: mode, password: typed)
        } else {
            await flow.approve(mode: mode)
        }
    }
}
#endif
