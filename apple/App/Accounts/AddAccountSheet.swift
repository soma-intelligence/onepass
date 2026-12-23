import DesignKit
import SwiftUI
import VaultKit

/// Ajouter un compte (multi-account spec 7): the kind, a name and a color, then either a new account
/// (its own sign up, its own Secret Key) or one that exists (its Emergency Kit). An organisation account
/// is joined with an invitation, or created on a Mac or an iPad (`OrgConsole.isConsoleDevice`): its
/// slot is made later, with its server, by the organisation sheet the root shows.
struct AddAccountSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var kind: Kind = .business
    @State private var label = ""
    @State private var color: FfiAccountColor = AccountProfile.defaultColor(for: .business)

    enum Kind: Hashable, CaseIterable {
        case personal, business, managed

        var title: LocalizedStringKey {
            switch self {
            case .personal: "accounts.kind.personal"
            case .business: "accounts.kind.business"
            case .managed: "accounts.kind.managed"
            }
        }

        /// Who runs the account, when it is not the person: what tells an organization account from a
        /// business one.
        var gloss: LocalizedStringKey? {
            self == .managed ? "accounts.add.kind.managed.gloss" : nil
        }

        var core: FfiAccountKind {
            switch self {
            case .personal: .personal
            case .business: .business
            case .managed: .managed(serverUrl: "", orgId: "")
            }
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    ForEach(Kind.allCases, id: \.self) { option in
                        kindRow(option)
                    }
                } footer: {
                    SettingsFootnote("accounts.add.kind.footer")
                }
                Section {
                    TextField(ink: "accounts.detail.name", text: $label)
                        .accessibilityIdentifier("accounts.add.name")
                    AccountColorPicker(color: $color)
                }
                if kind == .managed {
                    Section {
                        Button {
                            openOrgSheet(.join(nil, look))
                        } label: {
                            Label("accounts.add.org.join", systemImage: "envelope.open")
                        }
                        .accessibilityIdentifier("accounts.add.org.join")
                        if OrgConsole.isConsoleDevice {
                            Button {
                                openOrgSheet(.create(look, prefill: nil))
                            } label: {
                                Label("accounts.add.org.create", systemImage: "building.2")
                            }
                            .accessibilityIdentifier("accounts.add.org.create")
                        }
                    }
                } else {
                    Section {
                        Button {
                            begin(signIn: false)
                        } label: {
                            Label("accounts.add.create", systemImage: "person.badge.plus")
                        }
                        .accessibilityIdentifier("accounts.add.create")
                        Button {
                            begin(signIn: true)
                        } label: {
                            Label("accounts.add.signIn", systemImage: "doc.text.viewfinder")
                        }
                        .accessibilityIdentifier("accounts.add.signIn")
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle("accounts.add")
            #if os(iOS) || os(visionOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("common.cancel") { dismiss() }
                        .accessibilityIdentifier("accounts.add.dismiss")
                        .tint(.primary)
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 420, minHeight: 520)
        #endif
    }

    private func kindRow(_ option: Kind) -> some View {
        Button {
            if color == AccountProfile.defaultColor(for: kind.core) {
                color = AccountProfile.defaultColor(for: option.core)
            }
            kind = option
        } label: {
            HStack(spacing: Theme.Space.m) {
                VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                    Text(option.title).foregroundStyle(.primary)
                    if let gloss = option.gloss {
                        Text(gloss)
                            .font(.footnote)
                            .foregroundStyle(.secondaryInk)
                    }
                }
                Spacer(minLength: 0)
                if kind == option {
                    Image(systemName: "checkmark")
                        .font(.body.weight(.semibold))
                        .foregroundStyle(Theme.controlTint)
                        .accessibilityHidden(true)
                }
            }
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(kind == option ? .isSelected : [])
        .accessibilityIdentifier("accounts.add.kind.\(option)")
    }

    /// The name and colour chosen here, for the organisation sheet.
    private var look: OrgAccountLook {
        OrgAccountLook(label: label.trimmingCharacters(in: .whitespacesAndNewlines), color: color)
    }

    /// The organisation sheet is the root's: this sheet (and Settings under it) closes first.
    private func openOrgSheet(_ sheet: OrgSheet) {
        dismiss()
        Task { await model.presentOrgSheet(sheet, afterSheet: true) }
    }

    private func begin(signIn: Bool) {
        let name = label.trimmingCharacters(in: .whitespacesAndNewlines)
        let chosen = kind.core
        let chosenColor = color
        dismiss()
        do {
            try model.beginAddingAccount(kind: chosen, label: name, color: chosenColor, signIn: signIn)
        } catch {
            model.showToast(error.message, kind: .error)
        }
    }
}
