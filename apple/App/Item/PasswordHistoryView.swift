import DesignKit
import SwiftUI
import VaultKit

/// Previous passwords of an item, newest first, masked with Révéler and Copier, in one card like the
/// detail. Loaded when shown, dropped when it goes away.
struct PasswordHistoryView: View {
    @Environment(AppModel.self) private var model
    #if os(iOS) || os(visionOS)
    @Environment(\.isSceneCaptured) private var captured
    #else
    private let captured = false
    #endif
    let ref: ItemRef
    @State private var entries: [FfiHistoryEntry] = []
    @State private var error: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Space.m) {
                if let error {
                    Text(error).foregroundStyle(Theme.RX.Palette.negative.color).padding(.horizontal, Theme.Space.l)
                }
                if !entries.isEmpty {
                    EditorCard {
                        ForEach(Array(entries.enumerated()), id: \.offset) { index, entry in
                            if index > 0 { CardDivider() }
                            ValueRow(
                                label: String(localized: "item.replaced \(FieldDates.timestamp(entry.replacedAt))"),
                                value: entry.value, isSecret: true, monospaced: true,
                                copyIdentifier: "history.copy.\(index)", allowsLarge: false,
                                concealToken: model.session.concealGeneration, captured: captured,
                                onCopy: { copy(entry.value) },
                                onReveal: { _ in model.session.noteActivity() }
                            ) {
                                EmptyView()
                            }
                            .privacySensitive()
                        }
                    }
                }
                Text("item.oldPasswordsStayEncrypted")
                    .font(.footnote)
                    .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                    .padding(.horizontal, Theme.Space.l)
            }
            .padding(.horizontal, Theme.Space.xl)
            .padding(.vertical, Theme.Space.xl)
            .frame(maxWidth: 760)
            .frame(maxWidth: .infinity)
        }
        .defaultScrollAnchor(.top)
        .navigationTitle("item.previousVersions")
        .task {
            do {
                entries = try await model.session.passwordHistory(vaultID: ref.vaultID, itemID: ref.itemID)
                    .sorted { $0.replacedAt > $1.replacedAt }
            } catch {
                self.error = VaultError(error).localizedMessage
            }
        }
        .onDisappear { entries = [] }
    }

    private func copy(_ value: String) {
        model.session.copy(value, concealed: true)
        // A former password handed out: a key use (never a use of the item for its counter).
        model.noteItemKeyUse(ref, action: .copied, field: "password history")
        model.showToast(String(localized: "app.copiedClearedIn90"))
    }
}
