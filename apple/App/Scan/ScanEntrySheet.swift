#if os(iOS)
import DesignKit
import SwiftUI
import VaultKit

/// The scan flow, full screen (`AppModel.scanRequest`): the documents it can read for a new
/// document, or straight to the passport's camera for "Scanner la puce".
struct ScanCover: View {
    @Environment(AppModel.self) private var app
    let request: ScanRequest

    var body: some View {
        NavigationStack {
            switch request.target {
            case .new(let vaultID):
                ScanEntrySheet(vaultID: vaultID)
            case .merge:
                PassportScanFlow(target: request.target, session: app.session)
            }
        }
    }
}

/// "Scanner" (spec 6.1): the documents Cleon can scan. A passport through its
/// chip, a credit card from a screenshot of the bank app or the clipboard.
struct ScanEntrySheet: View {
    @Environment(AppModel.self) private var app
    let vaultID: String
    @State private var scanning = false

    var body: some View {
        List {
            Section {
                Button {
                    scanning = true
                } label: {
                    HStack(spacing: Theme.Space.m) {
                        PassportCoverThumbnail(family: .passportGeneric, size: 44)
                        Text(ItemCategory.of(.passport).singular)
                            .foregroundStyle(.primary)
                        Spacer(minLength: 0)
                        RXChevron()
                    }
                    .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("scan.entry.passport")
                VStack(alignment: .leading, spacing: Theme.Space.m) {
                    HStack(spacing: Theme.Space.m) {
                        ItemIcon(type: .creditCard, title: "", siteIcon: nil, size: 44, useCategory: true)
                        Text(ItemCategory.of(.creditCard).singular)
                    }
                    CardCaptureButtons { card, virtual in openCard(card, virtual: virtual) }
                }
                .padding(.vertical, Theme.Space.xs)
                .accessibilityElement(children: .contain)
                .accessibilityIdentifier("scan.entry.card")
            }
        }
        .navigationTitle(Text("scan.title.entry"))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("common.close", systemImage: "xmark") { app.finishScan(nil) }
                    .accessibilityIdentifier("scan.close")
                    .tint(.primary)
            }
        }
        .navigationDestination(isPresented: $scanning) {
            PassportScanFlow(target: .new(vaultID: vaultID), session: app.session)
        }
    }

    /// The card read from a screenshot opens in the new item editor, to check and save.
    private func openCard(_ card: ScannedCard, virtual: Bool) {
        guard var draft = (try? app.session.newItem(type: .creditCard, vaultID: vaultID)).map(ItemDraft.init) else {
            return
        }
        draft.apply(card, virtual: virtual)
        draft.item.title = card.suggestedTitle
        app.editScannedDraft(draft.item)
    }
}
#endif
