import OnePassCore
import SwiftUI
import VaultKit

/// "Fiche d'urgence" of one item (OP-40): on or off, and which fields the sheet shows. Only the
/// marked fields ever appear in Urgence and on the unlocked Apple Watch.
struct EmergencyMarksSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let item: FfiItem

    @State private var on: Bool
    @State private var marked: Set<String>
    @State private var busy = false
    @State private var errorMessage: String?

    init(item: FfiItem) {
        self.item = item
        _on = State(initialValue: item.emergency || item.emergencyFields.isEmpty)
        let candidates = Set(EmergencyFields.candidates(of: item).map(\.id))
        _marked = State(initialValue: Set(item.emergencyFields).intersection(candidates))
    }

    private var candidates: [FfiField] { EmergencyFields.candidates(of: item) }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Toggle("emergency.toggle", isOn: $on)
                        .accessibilityIdentifier("emergency.toggle")
                } footer: {
                    Text("emergency.toggle.footer")
                }
                if on {
                    Section {
                        if candidates.isEmpty {
                            Text("emergency.fields.none").foregroundStyle(.secondary)
                        }
                        ForEach(candidates, id: \.id) { field in
                            Toggle(isOn: Binding(
                                get: { marked.contains(field.id) },
                                set: { if $0 { marked.insert(field.id) } else { marked.remove(field.id) } }
                            )) {
                                Text(verbatim: field.label)
                            }
                            .accessibilityIdentifier("emergency.field.\(field.id)")
                        }
                    } header: {
                        Text("emergency.fields.header")
                    }
                }
                if let errorMessage {
                    Section { Text(verbatim: errorMessage).foregroundStyle(.red) }
                }
            }
            .formStyle(.grouped)
            .navigationTitle(Text("emergency.toggle"))
            #if os(iOS) || os(visionOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("common.cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("common.done") { save() }
                        .disabled(busy)
                        .accessibilityIdentifier("emergency.save")
                }
            }
        }
    }

    private func save() {
        busy = true
        // Section order, as the sheet shows them.
        let ids = candidates.map(\.id).filter(marked.contains)
        Task {
            defer { busy = false }
            do {
                try await model.session.setEmergency(on, fieldIDs: ids, itemID: item.id, vaultID: item.vaultId)
                dismiss()
            } catch {
                errorMessage = VaultError(error).localizedMessage
            }
        }
    }
}
