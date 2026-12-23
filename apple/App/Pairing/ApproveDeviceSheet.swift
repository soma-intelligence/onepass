import DesignKit
import SwiftUI
import VaultKit

/// "Ajouter un appareil" (spec 2b 5.1, approver side). On iPhone and iPad: the warning, Cleon's own
/// scanner (only an `OPPAIR1:` QR is accepted). On the Mac, which never scans (ruling A2): the invite
/// code the new device scans, renewed before it expires. Then the new device's kind, name and
/// requested mode, the 6-digit code, "Les codes sont identiques", a fresh presence check (Face ID or
/// Touch ID, else the master password) and the grant. A public request first picks the lent items and
/// the duration, then shows the monitor (iPhone and iPad only).
struct ApproveDeviceSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var flow: PairingApproverFlow?
    /// Public request: the codes matched here, the picker is on screen.
    @State private var picking = false
    @State private var password = ""
    @State private var approving = false

    var body: some View {
        NavigationStack {
            Group {
                if let flow {
                    content(flow)
                } else {
                    ProgressView()
                }
            }
            .navigationTitle(Platform.isMac ? "Configurer un appareil" : "Ajouter un appareil")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    // Not while the grant is sent: it may already be out (M1).
                    Button(finished ? "OK" : "Annuler") { close() }
                        .disabled(granting)
                        .accessibilityIdentifier("approve.close")
                        .tint(.primary)
                }
            }
        }
        .interactiveDismissDisabled(!finished)
        #if os(macOS)
        .frame(width: 460, height: 620)
        #endif
        .onAppear {
            if flow == nil {
                let flow = PairingApproverFlow(vault: model.session, connector: LocalNetworkPairingConnector())
                self.flow = flow
                #if os(macOS)
                Task { await flow.invite(listener: LocalNetworkPairingListener()) }
                #endif
            }
        }
        .onDisappear {
            flow?.cancel()
            password = ""
        }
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
        case .idle:
            #if os(iOS)
            ScanStep { text in Task { await flow.begin(qrText: text) } }
            #else
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            #endif
        case .inviting(let text, let expiresAt):
            InviteStep(text: text, expiresAt: expiresAt)
        case .connecting, .hosting:
            // `hosting` is the Mac's way in (the code is shown there); this sheet scans.
            PairingStatus(
                label: "Connexion au nouvel appareil...",
                action: "Les deux appareils doivent être proches, sur le même Wi-Fi.")
        case .comparing(let sas, let peer, let requestedMode):
            #if os(iOS)
            if requestedMode == .public, picking {
                PublicSessionPicker(flow: flow)
            } else {
                compare(flow, sas: sas, peer: peer, mode: requestedMode)
            }
            #else
            compare(flow, sas: sas, peer: peer, mode: requestedMode)
            #endif
        case .waitingForPeer:
            PairingStatus(
                label: "En attente du nouvel appareil...",
                action: "Confirme que les codes sont identiques sur le nouvel appareil.")
        case .granting:
            PairingStatus(label: "Envoi...")
        case .publicRunning:
            #if os(iOS)
            PublicSessionMonitor(flow: flow)
            #else
            EmptyView()
            #endif
        case .done:
            PairingOutcome(
                title: picking ? "Session terminée" : "Appareil ajouté",
                message: picking
                    ? String(localized: "pairing.newDeviceNoLonger")
                    : String(localized: "pairing.itNowAsksFor"),
                symbol: "checkmark.circle.fill", tint: Theme.RX.Palette.positive.color, identifier: "approve.outcome")
        case .failed(let failure):
            PairingOutcome(
                title: "L'appairage n'a pas abouti", message: failure.message,
                symbol: "exclamationmark.triangle.fill", tint: Theme.RX.Palette.negative.color,
                identifier: "approve.outcome")
        }
    }

    // MARK: - Code comparison

    private func compare(_ flow: PairingApproverFlow, sas: String, peer: FfiPeerDevice, mode: FfiDeviceMode) -> some View {
        PairingCompareForm(
            prefix: "approve", sas: sas, peer: peer, mode: mode, error: flow.approvalError, password: $password,
            approving: approving,
            approve: { Task { await approve(flow, mode: mode) } },
            reject: { flow.cancel() })
    }

    /// Personal or shared: presence then grant. Public: the picker comes first, presence follows it.
    private func approve(_ flow: PairingApproverFlow, mode: FfiDeviceMode) async {
        if mode == .public {
            picking = true
            return
        }
        // Set before the first await: a second tap or Return does nothing (L1).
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

/// The invite code on the Mac: the new device scans it from "J'ai déjà Cleon sur un autre
/// appareil". It carries a one-time secret: kept out of screen recordings and the logs.
private struct InviteStep: View {
    let text: String
    let expiresAt: Date

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Space.l) {
                Text("pairing.onIphoneOrIpad")
                    .fixedSize(horizontal: false, vertical: true)
                PairingQRView(text: text, expiresAt: expiresAt, renewal: .beforeExpiry)
                    .accessibilityIdentifier("approve.invite")
                StateNote(Text("pairing.showCodeOnlyTo"), tone: .warning)
            }
            .padding(20)
        }
    }
}

#if os(iOS)
/// The warning, then the camera; only an `OPPAIR1:` text goes through. Debug builds take the text of
/// `-OnePassPairingQRText` instead of the camera (ruling A3: the Simulator has none).
private struct ScanStep: View {
    let onText: (String) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.l) {
            StateNote(Text("pairing.neverScanQrCode"), tone: .warning)
                .font(.headline)
                .accessibilityIdentifier("approve.warning")
            Text("pairing.onlyScanQrCode")
                .fixedSize(horizontal: false, vertical: true)
            scanner
                .frame(maxWidth: .infinity)
                .frame(height: 340)
                .clipShape(RoundedRectangle(cornerRadius: Theme.RX.Radius.card, style: .continuous))
        }
        .padding(20)
        .frame(maxHeight: .infinity, alignment: .top)
    }

    @ViewBuilder private var scanner: some View {
        #if DEBUG
        if let injected = UserDefaults.standard.string(forKey: "OnePassPairingQRText"), !injected.isEmpty {
            // Debug only, never in Release (ruling A3).
            Label("pairing.injectedQrCodeDebug", systemImage: "ladybug")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(.fill.tertiary)
                .task { onText(injected) }
                .accessibilityIdentifier("approve.injected")
        } else {
            camera
        }
        #else
        camera
        #endif
    }

    @ViewBuilder private var camera: some View {
        if SecretKeyScanner.isSupported {
            SecretKeyScanner(onKey: onText, accept: PairingQR.accept)
        } else {
            ContentUnavailableView(
                "Caméra indisponible", systemImage: "camera",
                description: Text("pairing.deviceCantReadQr"))
                .background(.fill.tertiary)
        }
    }
}

/// The pairing QR text: `OPPAIR1:` and nothing else (no URL, the system camera never opens it).
enum PairingQR {
    static let prefix = "OPPAIR1:"

    static func accept(_ payload: String) -> String? {
        let trimmed = payload.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.hasPrefix(prefix) ? trimmed : nil
    }
}
#endif
