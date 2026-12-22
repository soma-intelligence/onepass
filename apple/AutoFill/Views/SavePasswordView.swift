import DesignKit
import SwiftUI
import VaultKit

/// "Nouveau login" (title, site, username, vault), or "Nouveau mot de passe" when a Login of the
/// same site and username holds another password: the Login, the site, and what happens to the old
/// password. The password itself is never displayed.
struct SavePasswordView: View {
    let model: AutoFillModel
    let session: VaultSession
    let request: SavePasswordRequest
    let existing: FfiAutofillCandidate?

    @State private var title: String
    @State private var vaultID: String
    /// "Enregistrer comme nouvel élément" chosen on the update sheet.
    @State private var asNewItem = false
    @State private var busy = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(model: AutoFillModel, session: VaultSession, request: SavePasswordRequest, existing: FfiAutofillCandidate?) {
        self.model = model
        self.session = session
        self.request = request
        self.existing = existing
        _title = State(initialValue: AutoFillModel.defaultTitle(for: request))
        _vaultID = State(initialValue: session.vaults.first?.id ?? "")
    }

    /// The Login updated, nil for a new one.
    private var updating: FfiAutofillCandidate? { asNewItem ? nil : existing }

    var body: some View {
        AutoFillScaffold(title: updating == nil ? Text("views.newLogin") : Text("views.newPassword"), model: model) {
            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    if let updating {
                        AutoFillCardRows(inset: 16) {
                            AutoFillRow(
                                type: .login, title: updating.title, detail: updating.user, url: updating.url,
                                custom: session.customIconKey(itemID: updating.itemId, vaultID: updating.vaultId)
                            ) {
                                EmptyView()
                            }
                            siteRow
                            passwordRow
                        }
                        Text("views.newPasswordReplacesOld")
                            .font(.footnote)
                            .foregroundStyle(.secondaryInk)
                            .padding(.horizontal, 16)
                    } else {
                        AutoFillCardRows(inset: 16) {
                            AutoFillFieldRow(label: Text("views.title2")) {
                                TextField("views.title", text: $title, prompt: Text(verbatim: AutoFillModel.defaultTitle(for: request)))
                                    .textFieldStyle(.plain)
                                    .accessibilityIdentifier("autofill.title")
                            }
                            siteRow
                            AutoFillFieldRow(label: Text("views.username")) {
                                Text(verbatim: request.user.isEmpty ? String(localized: "views.none") : request.user)
                                    .foregroundStyle(request.user.isEmpty ? Color.secondaryInk : Color.primary)
                            }
                            passwordRow
                            VaultPicker(vaults: session.vaults, selection: $vaultID)
                        }
                    }
                    SessionErrorText(session: session)
                        .padding(.horizontal, 16)
                    AutoFillPrimaryButton {
                        save()
                    } label: {
                        if busy {
                            ProgressView()
                        } else {
                            Text(updating == nil ? "views.saveInOnepass" : "views.update")
                        }
                    }
                    .disabled(busy || !canSave)
                    .padding(.top, 16)
                    .accessibilityIdentifier("autofill.save")
                    if existing != nil {
                        Button {
                            withAnimation(AutoFillMotion.layout(reduceMotion: reduceMotion)) { asNewItem.toggle() }
                        } label: {
                            Text(asNewItem ? "views.updateExistingItem" : "views.saveAsNewItem")
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(.actionInk)
                                .frame(maxWidth: .infinity, minHeight: 44)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .disabled(busy)
                        .accessibilityIdentifier("autofill.save.toggle")
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
            .scrollDismissesKeyboard(.interactively)
        }
    }

    /// The site or app that asks, as the system gave it.
    private var siteRow: some View {
        AutoFillFieldRow(label: request.serviceIsApp ? Text("views.app") : Text("views.site")) {
            Text(verbatim: request.serviceIsApp ? request.typedService.shownName : request.service)
                .lineLimit(2).truncationMode(.middle)
        }
    }

    private var passwordRow: some View {
        AutoFillFieldRow(label: Text("views.password")) {
            Text(verbatim: FieldRow.mask).accessibilityLabel(Text("views.hidden"))
        }
    }

    private var canSave: Bool {
        updating != nil || session.vaults.contains { $0.id == vaultID }
    }

    private func save() {
        guard !busy, canSave else { return }
        busy = true
        session.lastError = nil
        let title = title
        let target = updating.map { (vaultID: $0.vaultId, itemID: $0.itemId) }
        let vaultID = vaultID
        Task {
            if let target {
                await model.save(title: title, vaultID: target.vaultID, updating: target.itemID)
            } else {
                await model.save(title: title, vaultID: vaultID, updating: nil)
            }
            busy = false
        }
    }
}
