import DesignKit
import SwiftUI
import VaultKit

/// Appareils (spec 2b 4.3): the signed device list, "Ajouter un appareil" on iPhone and iPad (scan the
/// new device's QR), "Configurer un appareil…" on the Mac (it shows the code, the new device joins it),
/// "Retirer cet appareil" for any other device (ruling A6) after a confirmation and a fresh presence
/// check (ruling A8), then the advice to change the master password. On an account whose removals go
/// through the key lineage, a removed device can be marked stolen ("Marquer comme volé", founder
/// decision 2026-11-03): after a confirmation and the same presence check, it erases its local copy at
/// its next sync instead of 7 days later.
struct DevicesSettings: View {
    @Environment(AppModel.self) private var model
    @State private var approving = false
    #if os(macOS)
    @State private var hosting = false
    #endif
    @State private var confirmRevoke: FfiDevice?
    @State private var passwordForRevoke: DeviceTarget?
    @State private var revokedName: String?
    @State private var confirmStolen: FfiDevice?
    @State private var passwordForStolen: DeviceTarget?
    @State private var changingPassword = false
    @State private var renaming: FfiDevice?
    @State private var newName = ""
    @State private var errorMessage: String?

    private var session: VaultSession { model.session }

    private var active: [FfiDevice] {
        session.devices
            .filter { $0.revokedAt == nil }
            .sorted { a, b in
                if isThisDevice(a) != isThisDevice(b) { return isThisDevice(a) }
                return a.addedAt < b.addedAt
            }
    }

    private var revoked: [FfiDevice] {
        session.devices.filter { $0.revokedAt != nil }.sorted { ($0.revokedAt ?? 0) > ($1.revokedAt ?? 0) }
    }

    /// A device that has not confirmed the keys of the last change yet.
    private var waitsForKeys: Bool {
        active.contains { session.rotationAcks[$0.id]?.acknowledged == false }
    }

    private func isThisDevice(_ device: FfiDevice) -> Bool {
        device.isThisDevice || device.id == session.thisDeviceID
    }

    var body: some View {
        Form {
            Group {
            Section {
                ForEach(active, id: \.id) { device in
                    DeviceRow(device: device, isThisDevice: isThisDevice(device), ack: session.rotationAcks[device.id]) {
                        deviceMenu(device)
                    }
                }
            } footer: {
                if waitsForKeys { SettingsFootnote("settings.devices.ack.pending.footer") }
            }
            #if os(macOS)
            if let bridge = model.browserBridge {
                BrowserExtensionsSection(bridge: bridge)
            }
            #endif
            Section {
                #if os(iOS)
                Button {
                    errorMessage = nil
                    approving = true
                } label: {
                    Label("Ajouter un appareil", systemImage: "plus.viewfinder").rxSettingsActionLabel()
                }
                .accessibilityIdentifier("settings.devices.add")
                #elseif os(macOS)
                // The Mac never scans (ruling A2): it shows an invite the new device scans.
                Button {
                    errorMessage = nil
                    approving = true
                } label: {
                    Label("Configurer un appareil", systemImage: "qrcode").rxSettingsActionLabel()
                }
                .accessibilityIdentifier("settings.devices.invite")
                #else
                // Vision Pro neither scans nor hosts (ruling A2): an iPhone or an iPad approves it.
                Label("Utilise ton iPhone ou ton iPad pour approuver un nouvel appareil.", systemImage: "iphone")
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier("settings.devices.useIPhone")
                #endif
            }
            if !revoked.isEmpty {
                Section {
                    ForEach(revoked, id: \.id) { device in
                        DeviceRow(device: device, isThisDevice: false, ack: nil) { stolenAction(device) }
                    }
                } header: {
                    SettingsHeader("settings.removed")
                }
            }
            if let errorMessage {
                Section {
                    StateNote(Text(errorMessage))
                        .accessibilityIdentifier("settings.devices.error")
                }
            }
            }
            .rxSettingsRows()
        }
        .rxSettingsSkin()
        .settingsPage("Appareils")
        .task { await reload() }
        #if os(iOS)
        .vaultRefresh { await reload() }
        #endif
        #if os(iOS) || os(macOS)
        .sheet(isPresented: $approving, onDismiss: { Task { await reload() } }) {
            ApproveDeviceSheet()
        }
        #elseif os(macOS)
        .sheet(isPresented: $hosting, onDismiss: { Task { await reload() } }) {
            HostDeviceSheet()
        }
        #endif
        .confirmationDialog(
            Text("settings.remove \(confirmRevoke?.name ?? "")"),
            isPresented: Binding(get: { confirmRevoke != nil }, set: { if !$0 { confirmRevoke = nil } }),
            titleVisibility: .visible,
            presenting: confirmRevoke
        ) { device in
            Button("settings.removeDevice", role: .destructive) {
                Task { await revoke(device) }
            }
            .accessibilityIdentifier("settings.devices.revoke.confirm")
            Button("Annuler", role: .cancel) {}
        } message: { _ in
            Text("settings.itErasesOnepassData")
        }
        .confirmationDialog(
            Text("settings.markStolen \(confirmStolen?.name ?? "")"),
            isPresented: Binding(get: { confirmStolen != nil }, set: { if !$0 { confirmStolen = nil } }),
            titleVisibility: .visible,
            presenting: confirmStolen
        ) { device in
            Button("settings.devices.markStolen", role: .destructive) {
                Task { await markStolen(device) }
            }
            .accessibilityIdentifier("settings.devices.stolen.confirm")
            Button("Annuler", role: .cancel) {}
        } message: { _ in
            Text("settings.markStolen.message")
        }
        .sheet(item: $passwordForStolen) { target in
            let device = target.device
            PasswordPromptSheet(
                title: "settings.markStolen \(device.name)",
                footer: "settings.confirmWithMasterPassword"
            ) { password in
                try await session.markStolen(device.id, password: password)
            }
        }
        .sheet(item: $passwordForRevoke) { target in
            let device = target.device
            PasswordPromptSheet(
                title: "Retirer \(device.name)",
                footer: "settings.confirmWithMasterPassword"
            ) { password in
                try await session.revokeDevice(device.id, password: password)
                revokedName = device.name
            }
        }
        .alert(
            Text("settings.removed \(revokedName ?? "")"),
            isPresented: Binding(get: { revokedName != nil }, set: { if !$0 { revokedName = nil } })
        ) {
            Button("settings.changeMasterPassword") { changingPassword = true }
            Button("app.later", role: .cancel) {}
        } message: {
            Text("settings.changeMasterPasswordIf")
        }
        .alert(
            "Renommer l'appareil",
            isPresented: Binding(get: { renaming != nil }, set: { if !$0 { renaming = nil } }),
            presenting: renaming
        ) { device in
            TextField("settings.name", text: $newName)
            Button("common.rename") { Task { await rename(device) } }
            Button("Annuler", role: .cancel) {}
        }
        .sheet(isPresented: $changingPassword) {
            ChangePasswordSheet()
        }
    }

    @ViewBuilder private func deviceMenu(_ device: FfiDevice) -> some View {
        Menu {
            Button("common.rename", systemImage: "pencil") {
                newName = device.name
                renaming = device
            }
            if !isThisDevice(device) {
                Button("settings.removeDevice", systemImage: "minus.circle", role: .destructive) {
                    errorMessage = nil
                    confirmRevoke = device
                }
                .accessibilityIdentifier("settings.devices.revoke.\(device.id)")
            }
        } label: {
            Image(systemName: "ellipsis.circle")
                .foregroundStyle(.secondary)
                .frame(width: Theme.RX.Metrics.minTapTarget, height: Theme.RX.Metrics.minTapTarget)
                .contentShape(.rect)
        }
        .menuStyle(.button)
        .buttonStyle(.borderless)
        .menuIndicator(.hidden)
        .fixedSize()
        .accessibilityLabel(Text("app.actionsFor \(device.name)"))
        .accessibilityIdentifier("settings.devices.menu.\(device.id)")
    }

    /// A removed device: "Marquer comme volé" while the account can, "Marqué comme volé" once done.
    @ViewBuilder private func stolenAction(_ device: FfiDevice) -> some View {
        if session.stolenDeviceIDs.contains(device.id) {
            Text("settings.stolen")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .accessibilityIdentifier("settings.devices.stolen.\(device.id)")
        } else if session.canMarkStolen {
            Button("settings.devices.markStolen", role: .destructive) {
                errorMessage = nil
                confirmStolen = device
            }
            .destructiveInk()
            .buttonStyle(.borderless)
            .font(.footnote)
            .accessibilityIdentifier("settings.devices.markStolen.\(device.id)")
        }
    }

    /// Face ID or Touch ID first; without them (or refused), the master password sheet.
    private func markStolen(_ device: FfiDevice) async {
        do {
            try await session.markStolen(device.id)
        } catch {
            let failure = VaultError(error)
            if failure == .passwordRequired {
                passwordForStolen = DeviceTarget(device: device)
            } else {
                errorMessage = failure.localizedMessage
            }
        }
    }

    private func reload() async {
        do {
            try await session.refreshDevices()
        } catch {
            errorMessage = VaultError(error).localizedMessage
        }
    }

    /// Face ID or Touch ID first; without them (or refused), the master password sheet.
    private func revoke(_ device: FfiDevice) async {
        do {
            try await session.revokeDevice(device.id)
            revokedName = device.name
        } catch {
            let failure = VaultError(error)
            if failure == .passwordRequired {
                passwordForRevoke = DeviceTarget(device: device)
            } else {
                errorMessage = failure.localizedMessage
            }
        }
    }

    private func rename(_ device: FfiDevice) async {
        let name = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        renaming = nil
        guard !name.isEmpty, name != device.name else { return }
        do {
            try await session.renameDevice(device.id, name: String(name.prefix(64)))
        } catch {
            errorMessage = VaultError(error).localizedMessage
        }
    }
}

/// A device of the list: its symbol, its name and one line (when it was added, "Cet appareil" for this
/// one, its mode when it is not personal); a removed one in grey with the date it left. After a key change,
/// "En attente" until the device's signed acknowledgment comes (spec 6.8, O6; display only).
private struct DeviceRow<Actions: View>: View {
    let device: FfiDevice
    let isThisDevice: Bool
    let ack: FfiDeviceAck?
    @ViewBuilder let actions: () -> Actions

    private var revokedAt: Date? { device.revokedAt.map { Date(timeIntervalSince1970: TimeInterval($0)) } }
    private var addedAt: Date { Date(timeIntervalSince1970: TimeInterval(device.addedAt)) }
    /// Always with the year (owner feedback 2026-11-16), in the device's language.
    private static var day: Date.FormatStyle { .dateTime.day().month(.abbreviated).year() }

    private var detail: LocalizedStringKey {
        if let revokedAt { return "settings.devices.removedOn \(revokedAt.formatted(Self.day))" }
        let added = addedAt.formatted(Self.day)
        if isThisDevice { return "settings.devices.thisAddedOn \(added)" }
        if device.mode == .personal { return "settings.devices.addedOn \(added)" }
        return "settings.devices.modeAddedOn \(DeviceKindText.mode(device.mode)) \(added)"
    }

    var body: some View {
        HStack(spacing: Theme.Space.m) {
            Image(systemName: DeviceKindText.symbol(device.kind))
                .font(.title3)
                .foregroundStyle(.secondary)
                .frame(width: 28)
                .accessibilityLabel(Text(verbatim: DeviceKindText.kind(device.kind)))
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                Text(device.name)
                    .foregroundStyle(revokedAt == nil ? .primary : .secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Text(detail)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if revokedAt == nil, let ack, !ack.acknowledged {
                    Text("settings.devices.ack.pending")
                        .font(.footnote)
                        .foregroundStyle(Theme.RX.Palette.warning.color)
                        .accessibilityIdentifier("settings.devices.ack.\(device.id)")
                }
            }
            Spacer(minLength: 0)
            actions()
        }
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("settings.devices.row.\(device.id)")
    }
}

/// A device as the item of a sheet.
private struct DeviceTarget: Identifiable {
    let device: FfiDevice
    var id: String { device.id }
}

#if os(macOS)
/// The browser extensions paired with this Mac, listed like devices: they fill from the vault open
/// here and lock with it. Each row says which browser, when it was last used, and can be forgotten.
private struct BrowserExtensionsSection: View {
    let bridge: BrowserBridge
    @State private var forgetting: BrowserBridge.Paired?

    var body: some View {
        Section {
            if !bridge.isRunning {
                Text("settings.notAvailableInBuild")
                    .foregroundStyle(.secondary)
            } else if bridge.paired.isEmpty {
                Text("settings.openOnepassExtensionIn")
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier("settings.devices.browsers.empty")
            } else {
                ForEach(bridge.paired) { paired in
                    row(paired)
                }
            }
            ForEach(bridge.blocked, id: \.self) { extensionId in
                LabeledContent {
                    Button("settings.devices.browsers.allowAgain") { bridge.allowAgain(extensionId) }
                        .accessibilityIdentifier("settings.devices.browsers.allowAgain")
                } label: {
                    // "fill" is the Mac login item (forgotten here, or turned on again in Remplir
                    // partout, which lets it pair again).
                    Text(verbatim: extensionId == "safari" ? "Safari" : extensionId == "fill" ? "Cléon Fill" : extensionId)
                        .lineLimit(1)
                    Text("settings.devices.browsers.forgotten")
                }
                .accessibilityIdentifier("settings.devices.browsers.blocked")
            }
        } header: {
            SettingsHeader("settings.browserExtensions")
        } footer: {
            SettingsFootnote("settings.devices.browsers.footer")
        }
        .confirmationDialog(
            Text("settings.forget2 \(forgetting?.browser ?? "")"),
            isPresented: Binding(get: { forgetting != nil }, set: { if !$0 { forgetting = nil } }),
            titleVisibility: .visible, presenting: forgetting
        ) { paired in
            Button("settings.forgetExtension", role: .destructive) { bridge.forget(paired.id) }
                .accessibilityIdentifier("settings.devices.browsers.confirmForget")
        } message: { _ in
            Text("settings.devices.browsers.forgetMessage")
        }
    }

    /// "Utilisée il y a 2 heures", with the name an extension gave itself when it was paired by hand.
    private func usedText(_ paired: BrowserBridge.Paired) -> Text {
        let used = paired.lastUsed.formatted(.relative(presentation: .named))
        return paired.automatic
            ? Text("settings.devices.browsers.used \(used)")
            : Text("settings.devices.browsers.namedUsed \(paired.extensionName) \(used)")
    }

    private func row(_ paired: BrowserBridge.Paired) -> some View {
        HStack(spacing: Theme.Space.m) {
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                Text(paired.browser).lineLimit(1)
                usedText(paired)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
            Menu {
                Button("settings.forgetExtension", systemImage: "minus.circle", role: .destructive) { forgetting = paired }
            } label: {
                Image(systemName: "ellipsis.circle").font(.title3)
                    .frame(minWidth: Theme.RX.Metrics.minTapTarget, minHeight: Theme.RX.Metrics.minTapTarget)
            }
            .menuStyle(.button)
            .buttonStyle(.borderless)
            .menuIndicator(.hidden)
            .fixedSize()
            .accessibilityLabel(Text("app.actions"))
            .accessibilityIdentifier("settings.devices.browsers.menu")
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("settings.devices.browsers.row")
    }
}
#endif
