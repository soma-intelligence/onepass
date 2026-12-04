import OnePassCore
import SwiftUI
import VaultKit

/// "Urgence" (OP-40, spec 2026-12-04): the items marked for the emergency sheet with only the
/// fields their owner chose. Read from the local vault, so it works offline. A view of the
/// unlocked app only: no widget, notification or lock screen ever shows it.
struct EmergencySheetView: View {
    @Environment(AppModel.self) private var model
    @State private var entries: [FfiCompanionEntry]?
    @State private var failed = false

    var body: some View {
        Group {
            if let entries, !entries.isEmpty {
                List {
                    ForEach(entries, id: \.itemId) { entry in
                        Section {
                            if entry.fields.isEmpty {
                                Text("emergency.noField")
                                    .foregroundStyle(.secondary)
                            }
                            ForEach(Array(entry.fields.enumerated()), id: \.offset) { _, field in
                                EmergencyFieldRow(field: field)
                            }
                        } header: {
                            Text(verbatim: entry.title)
                        }
                    }
                }
                #if os(iOS)
                .listStyle(.insetGrouped)
                #endif
            } else if entries != nil || failed {
                ContentUnavailableView {
                    Label("emergency.empty.title", systemImage: "cross.case")
                } description: {
                    Text("emergency.empty.body")
                }
            } else {
                ProgressView()
            }
        }
        .navigationTitle(Text("emergency.title"))
        .accessibilityIdentifier("emergency.sheet")
        .task(id: model.session.summaries.count) { await load() }
    }

    private func load() async {
        do {
            entries = try await model.session.emergencySheet()
        } catch {
            failed = true
            entries = []
        }
    }
}

/// One field: its label and value; a secret stays masked until a tap. Copy goes through the
/// session clipboard (local only, cleared after 90 s).
private struct EmergencyFieldRow: View {
    @Environment(AppModel.self) private var model
    let field: FfiCompanionField
    @State private var revealed = false

    private var concealed: Bool {
        if case .concealed = field.kind { return true }
        return false
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: field.label)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                if concealed && !revealed {
                    Text(verbatim: String(repeating: "•", count: 8))
                        .accessibilityLabel(Text("emergency.hidden"))
                } else {
                    Text(verbatim: field.value)
                        .textSelection(.enabled)
                        .monospaced(concealed)
                }
            }
            Spacer(minLength: 8)
            if concealed {
                Button(revealed ? "emergency.hide" : "emergency.reveal",
                       systemImage: revealed ? "eye.slash" : "eye") { revealed.toggle() }
                    .labelStyle(.iconOnly)
                    .buttonStyle(.borderless)
            }
            Button("emergency.copy", systemImage: "doc.on.doc") {
                model.session.copy(field.value, concealed: concealed)
            }
            .labelStyle(.iconOnly)
            .buttonStyle(.borderless)
        }
    }
}
