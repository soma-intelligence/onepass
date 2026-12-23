#if os(iOS)
import DesignKit
import SwiftUI
import VaultKit

/// Public request (spec 2b 4.3): the items to lend (search, several at once) and the duration
/// (15 min by default, 60 at most), then a fresh presence check and the grant.
struct PublicSessionPicker: View {
    @Environment(AppModel.self) private var model
    let flow: PairingApproverFlow
    @State private var query = ""
    @State private var selected: Set<FfiItemRef> = []
    @State private var minutes = 15
    @State private var password = ""
    @State private var lending = false

    static let durations = [5, 10, 15, 30, 45, 60]

    private var items: [FfiItemSummary] {
        model.session.items(filter: .all, query: query, sort: .title)
    }

    var body: some View {
        Form {
            Section {
                Picker("pairing.duration", selection: $minutes) {
                    ForEach(Self.durations, id: \.self) { value in
                        Text("\(value) min").tag(value)
                    }
                }
                .accessibilityIdentifier("approve.public.duration")
            } footer: {
                SettingsFootnote("pairing.sessionAlsoEndsIf")
            }
            Section {
                ForEach(items, id: \.id) { item in
                    let ref = FfiItemRef(vaultId: item.vaultId, itemId: item.id)
                    let on = selected.contains(ref)
                    Button {
                        if on { selected.remove(ref) } else { selected.insert(ref) }
                    } label: {
                        HStack(spacing: 12) {
                            ItemIcon(type: item.itemType, title: item.title, siteIcon: nil, size: 30)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(item.title).foregroundStyle(.primary).lineLimit(1)
                                if !item.listSubtitle.isEmpty {
                                    Text(item.listSubtitle).font(.footnote).foregroundStyle(.secondaryInk).lineLimit(1)
                                }
                            }
                            Spacer(minLength: 0)
                            Image(systemName: on ? "checkmark.circle.fill" : "circle")
                                .font(.title3)
                                .foregroundStyle(on ? Theme.controlTint : .secondaryInk)
                        }
                        .contentShape(.rect)
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(on ? .isSelected : [])
                    .accessibilityIdentifier("approve.public.item.\(item.id)")
                }
            } header: {
                SettingsHeader("pairing.itemsToLend")
            } footer: {
                SettingsFootnote("pairing.readOnlyWithoutPassword")
            }
            if flow.approvalError != nil {
                Section {
                    SecureField(ink: "Mot de passe maître", text: $password)
                        .privacySensitive()
                        .accessibilityIdentifier("approve.password")
                } footer: {
                    if let error = flow.approvalError, error != .passwordRequired {
                        StateNote(Text(error.localizedMessage))
                    } else {
                        SettingsFootnote("pairing.confirmWithMasterPassword")
                    }
                }
            }
            Section {
                Button {
                    Task { await lend() }
                } label: {
                    HStack {
                        Text(selected.count < 2
                             ? String(localized: "pairing.lendItem \(selected.count)")
                             : String(localized: "pairing.lendItems \(selected.count)"))
                            .font(.headline)
                        Spacer()
                        if lending { ProgressView() }
                    }
                }
                .disabled(selected.isEmpty || lending || (flow.approvalError != nil && password.isEmpty))
                .accessibilityIdentifier("approve.public.lend")
            }
        }
        .formStyle(.grouped)
        .searchable(text: $query, prompt: Text("common.search"))
    }

    private func lend() async {
        lending = true
        defer { lending = false }
        let refs = Array(selected)
        let duration = UInt32(min(60, max(1, minutes)))
        if flow.approvalError != nil, !password.isEmpty {
            let typed = SecretBytes(utf8: password)
            password = ""
            defer { typed.wipe() }
            await flow.approvePublic(items: refs, minutes: duration, password: typed)
        } else {
            await flow.approvePublic(items: refs, minutes: duration)
        }
    }
}
#endif
