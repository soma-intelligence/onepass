import SwiftUI
import VaultKit

/// One contact: name, level, the safety number and, at the Link level, "Comparer le numéro de
/// sécurité" (spec 5.3.2).
struct ContactDetailView: View {
    @Environment(AppModel.self) private var model
    let accountID: String

    private var contact: FfiContact? {
        model.session.sharing.contacts.first { $0.accountId == accountID }
    }

    var body: some View {
        Form {
            if let contact {
                Section {
                    HStack {
                        Text(contact.nameLocal).font(.headline)
                        Spacer(minLength: 0)
                        if contact.level == .link {
                            UnverifiedBadge()
                        } else {
                            Text("sharing.contact.verified").foregroundStyle(.secondaryInk)
                        }
                    }
                } footer: {
                    if contact.level == .link { SettingsFootnote("sharing.contact.linkFooter") }
                }
                if contact.level == .link {
                    Section {
                        NavigationLink {
                            SafetyNumberView(contact: contact)
                        } label: {
                            Text("sharing.contact.compareSafetyNumber")
                        }
                        .accessibilityIdentifier("sharing.contact.compare")
                    }
                }
            }
        }
        .settingsPage("settings.contacts.title")
    }
}
