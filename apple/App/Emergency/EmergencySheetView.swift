import DesignKit
import OnePassCore
import SwiftUI
import VaultKit

/// "Urgence" (OP-40, spec 2026-12-04): the items marked for the emergency sheet with only the
/// fields their owner chose. Read from the local vault, so it works offline. A view of the
/// unlocked app only: no widget, notification or lock screen ever shows it.
struct EmergencySheetView: View {
    @Environment(AppModel.self) private var model
    @State private var entries: [FfiCompanionEntry]?
    @State private var failure: String?

    var body: some View {
        Group {
            if let entries, !entries.isEmpty {
                List {
                    ForEach(entries, id: \.itemId) { entry in
                        Section {
                            if entry.fields.isEmpty {
                                Text("emergency.noField")
                                    .foregroundStyle(.secondaryInk)
                            }
                            ForEach(Array(entry.fields.enumerated()), id: \.offset) { _, field in
                                EmergencyFieldRow(field: field)
                            }
                        } header: {
                            SettingsHeader(Text(verbatim: entry.title))
                        }
                    }
                }
                #if os(iOS)
                .listStyle(.insetGrouped)
                #endif
            } else if let failure {
                ContentUnavailableView {
                    Label("emergency.failed.title", systemImage: "exclamationmark.triangle")
                } description: {
                    Text(verbatim: failure).foregroundStyle(.secondaryInk)
                }
            } else if entries != nil {
                ContentUnavailableView {
                    Label("emergency.empty.title", systemImage: "cross.case")
                } description: {
                    Text("emergency.empty.body").foregroundStyle(.secondaryInk)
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
            failure = nil
        } catch {
            guard !Task.isCancelled else { return }
            entries = nil
            failure = VaultError(error).localizedMessage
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
        HStack {
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                Text(verbatim: field.label)
                    .font(.footnote)
                    .foregroundStyle(.secondaryInk)
                if concealed && !revealed {
                    Text(verbatim: String(repeating: "•", count: 8))
                        .accessibilityLabel(Text("emergency.hidden"))
                } else {
                    Text(verbatim: field.value)
                        .textSelection(.enabled)
                        .monospaced(concealed)
                }
            }
            Spacer(minLength: Theme.Space.s)
            if concealed {
                RowIconButton(
                    title: revealed ? "emergency.hide" : "emergency.reveal",
                    symbol: revealed ? "eye.slash" : "eye") { revealed.toggle() }
            }
            RowIconButton(title: "emergency.copy", symbol: "doc.on.doc") {
                model.session.copy(field.value, concealed: concealed)
            }
        }
    }
}

/// An icon alone at the end of a row, with a full touch target.
private struct RowIconButton: View {
    let title: LocalizedStringKey
    let symbol: String
    let action: () -> Void

    private static let side: CGFloat = Platform.isMac ? 28 : 44

    var body: some View {
        Button(action: action) {
            Label(title, systemImage: symbol)
                .labelStyle(.iconOnly)
                .frame(minWidth: Self.side, minHeight: Self.side)
                .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
    }
}
