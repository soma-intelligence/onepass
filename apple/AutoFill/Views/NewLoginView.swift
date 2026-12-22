import DesignKit
import SwiftUI
import VaultKit

/// "Nouveau login" from the list (MACAPP-03): username (the first Identity's e-mail by default), a
/// generated password (the generator profile of the app), title and vault in one card, then one button
/// that saves the Login and fills both fields. Pushed on the list's navigation stack: same sheet, same
/// unlock. The password stays masked unless shown.
struct NewLoginView: View {
    let model: AutoFillModel
    let session: VaultSession
    var site: String?

    @State private var title = ""
    @State private var user = ""
    @State private var password = ""
    @State private var revealed = false
    @State private var vaultID = ""
    @State private var busy = false
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 8) {
                AutoFillCardRows(inset: 16) {
                    AutoFillFieldRow(label: Text("views.username")) {
                        TextField("views.username", text: $user)
                            .textFieldStyle(.plain)
                            .autocorrectionDisabled()
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            .keyboardType(.emailAddress)
                            #endif
                            .accessibilityIdentifier("autofill.newLogin.user")
                    }
                    passwordRow
                    AutoFillFieldRow(label: Text("views.title2")) {
                        TextField("views.title", text: $title, prompt: Text(verbatim: site ?? ""))
                            .textFieldStyle(.plain)
                            .accessibilityIdentifier("autofill.newLogin.title")
                    }
                    VaultPicker(vaults: session.vaults, selection: $vaultID)
                }
                SessionErrorText(session: session)
                    .padding(.horizontal, 16)
                AutoFillPrimaryButton {
                    create()
                } label: {
                    if busy {
                        ProgressView()
                    } else {
                        Text("views.saveAndFill")
                    }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(busy || !canCreate)
                .padding(.top, 16)
                .accessibilityIdentifier("autofill.newLogin.save")
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
        }
        .scrollDismissesKeyboard(.interactively)
        .background(AutoFillBackground())
        .navigationTitle(Text("views.newLogin"))
        .onAppear {
            if vaultID.isEmpty { vaultID = session.vaults.first?.id ?? "" }
            if user.isEmpty { user = model.suggestedUsername ?? "" }
            if password.isEmpty { regenerate() }
        }
    }

    /// The two actions go under the password at the accessibility sizes.
    private var passwordRow: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 0)) : AnyLayout(HStackLayout(spacing: 0))
        return layout {
            AutoFillFieldRow(label: Text("views.password")) {
                if revealed {
                    Text(verbatim: password)
                        .font(.body.monospaced())
                        .privacySensitive()
                } else {
                    Text(verbatim: FieldRow.mask).lineLimit(1).accessibilityLabel(Text("views.hidden"))
                }
            }
            HStack(spacing: 4) {
                Button {
                    regenerate()
                } label: {
                    Text("views.regenerate")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.actionInk)
                        .padding(.horizontal, 8)
                        .frame(minHeight: Self.target)
                        .contentShape(Rectangle())
                }
                .accessibilityLabel(Text("views.newPassword"))
                .accessibilityIdentifier("autofill.newLogin.regenerate")
                Button {
                    revealed.toggle()
                } label: {
                    Image(systemName: revealed ? "eye.slash" : "eye")
                        .foregroundStyle(.secondaryInk)
                        .frame(minWidth: Self.target, minHeight: Self.target)
                        .contentShape(Rectangle())
                }
                .accessibilityLabel(revealed ? Text("views.hidePassword") : Text("views.showPassword"))
            }
            .buttonStyle(.plain)
            .fixedSize()
            .padding(.horizontal, 8)
        }
    }

    #if os(iOS)
    private static let target: CGFloat = 44
    #else
    private static let target: CGFloat = 28
    #endif

    private var canCreate: Bool {
        !password.isEmpty && session.vaults.contains { $0.id == vaultID }
    }

    private func regenerate() {
        password = model.generatedPassword() ?? ""
    }

    private func create() {
        guard !busy, canCreate else { return }
        busy = true
        session.lastError = nil
        let (title, user, password, vaultID) = (title, user, password, vaultID)
        Task {
            await model.createLogin(title: title, user: user, password: password, vaultID: vaultID)
            busy = false
        }
    }
}
