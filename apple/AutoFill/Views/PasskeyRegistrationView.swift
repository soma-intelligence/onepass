import DesignKit
import SwiftUI
import VaultKit

/// "Nouvelle passkey": the site and the username, then where it goes: a Login of the relying party
/// (same or empty username) or a new item in the chosen vault. Nothing is created before the
/// explicit "Enregistrer la passkey" (ruling A9).
struct PasskeyRegistrationView: View {
    let model: AutoFillModel
    let session: VaultSession
    let registration: PasskeyRegistrationRequest
    let suggestions: [FfiAutofillCandidate]

    private enum Target: Hashable {
        case item(vaultID: String, itemID: String)
        case newItem
    }

    @State private var target: Target
    @State private var vaultID: String
    @State private var busy = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(
        model: AutoFillModel, session: VaultSession, registration: PasskeyRegistrationRequest,
        suggestions: [FfiAutofillCandidate]
    ) {
        self.model = model
        self.session = session
        self.registration = registration
        self.suggestions = suggestions
        _target = State(initialValue: suggestions.first.map { .item(vaultID: $0.vaultId, itemID: $0.itemId) } ?? .newItem)
        _vaultID = State(initialValue: session.vaults.first?.id ?? "")
    }

    var body: some View {
        AutoFillScaffold(title: Text("views.newPasskey"), model: model) {
            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    AutoFillCardRows(inset: 16) {
                        AutoFillFieldRow(label: Text("views.site")) {
                            Text(verbatim: registration.rpID)
                        }
                        if !registration.userName.isEmpty {
                            AutoFillFieldRow(label: Text("views.username")) {
                                Text(verbatim: registration.userName)
                            }
                        }
                        // No Login to add it to: a new item, only its vault is asked.
                        if suggestions.isEmpty { vaultRow }
                    }
                    if !suggestions.isEmpty {
                        AutoFillLabel("views.addTo")
                            .padding(.top, 16)
                        AutoFillCardRows {
                            ForEach(suggestions, id: \.key) { candidate in
                                choice(.item(vaultID: candidate.vaultId, itemID: candidate.itemId)) {
                                    AutoFillRow(
                                        type: .login, title: candidate.title, detail: candidate.user, url: candidate.url,
                                        custom: session.customIconKey(itemID: candidate.itemId, vaultID: candidate.vaultId)
                                    ) {
                                        AutoFillChoiceMark(selected: target == .item(vaultID: candidate.vaultId, itemID: candidate.itemId))
                                    }
                                }
                                .accessibilityIdentifier(autofillIdentifier("candidate", candidate.title))
                            }
                            choice(.newItem) {
                                HStack(spacing: 12) {
                                    Text("views.newItem")
                                        .font(.body.weight(.semibold))
                                        .foregroundStyle(.primary)
                                        .padding(.leading, 48)
                                    Spacer(minLength: 4)
                                    AutoFillChoiceMark(selected: target == .newItem)
                                }
                                .padding(.horizontal, 16)
                                .frame(minHeight: 56)
                            }
                            .accessibilityIdentifier("autofill.passkey.new")
                            if target == .newItem { vaultRow }
                        }
                    }
                    SessionErrorText(session: session)
                        .padding(.horizontal, 16)
                    AutoFillPrimaryButton {
                        register()
                    } label: {
                        if busy { ProgressView() } else { Text("views.savePasskey") }
                    }
                    .disabled(busy || !canRegister)
                    .padding(.top, 16)
                    .accessibilityIdentifier("autofill.passkey.register")
                }
                .animation(AutoFillMotion.layout(reduceMotion: reduceMotion), value: target)
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
        }
    }

    private var vaultRow: some View { VaultPicker(vaults: session.vaults, selection: $vaultID) }

    private func choice<Label: View>(_ value: Target, @ViewBuilder label: () -> Label) -> some View {
        Button {
            target = value
        } label: {
            label()
        }
        .buttonStyle(AutoFillRowStyle())
        .accessibilityAddTraits(target == value ? .isSelected : [])
    }

    private var canRegister: Bool {
        switch target {
        case .item: true
        case .newItem: session.vaults.contains { $0.id == vaultID }
        }
    }

    private func register() {
        guard !busy, canRegister else { return }
        busy = true
        session.lastError = nil
        let target = target
        let vaultID = vaultID
        Task {
            switch target {
            case .item(let itemVault, let itemID):
                await model.registerPasskey(into: itemID, vaultID: itemVault)
            case .newItem:
                await model.registerPasskey(into: nil, vaultID: vaultID)
            }
            busy = false
        }
    }
}

/// The visible vaults, as a row of a card.
struct VaultPicker: View {
    let vaults: [FfiVault]
    @Binding var selection: String

    var body: some View {
        HStack(spacing: 12) {
            Text("term.vault")
                .font(.subheadline)
                .foregroundStyle(.secondaryInk)
            Spacer(minLength: 8)
            Picker("term.vault", selection: $selection) {
                ForEach(vaults, id: \.id) { vault in
                    Text(verbatim: vault.meta.name)
                        .tag(vault.id)
                }
            }
            .labelsHidden()
            .pickerStyle(.menu)
            .accessibilityIdentifier("autofill.vault")
        }
        .padding(.leading, 16)
        .padding(.trailing, 8)
        .padding(.vertical, 4)
        .frame(minHeight: AutoFillMetrics.row)
    }
}
