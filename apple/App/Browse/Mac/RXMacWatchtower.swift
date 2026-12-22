import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

/// Watchtower beside a sidebar (Mac, iPad), the same page as the iPhone tab: one verdict, the score,
/// the counts and the checks that flagged something, then what was not checked and the settings. A
/// check with nothing to report stays silent. Every count opens the list it counts.
/// Wide windows pair the score with the verdict; in narrow ones the verdict comes first.
struct RXMacWatchtowerContent: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @State private var narrow = false
    @State private var duplicates = DuplicatesLoader()

    private typealias RX = Theme.RX
    private var watchtower: WatchtowerModel { model.watchtower }
    private var stacked: Bool { narrow || dynamicTypeSize.isAccessibilitySize }

    var body: some View {
        VStack(alignment: .leading, spacing: RX.Space.l) {
            // swiftlint:disable:next db_unlocalized_string - product name, the same in every language
            Text(verbatim: "Watchtower")
                .font(.largeTitle.bold())
                .foregroundStyle(RX.Palette.textPrimary.color)
                .accessibilityAddTraits(.isHeader)
            progress
            // The report is the data of this page, as on iPhone: loading (gauge and tiles redacted),
            // empty vault, failure (retry; over an older report, an error toast with Retry), content.
            DBLoadableView(
                WatchtowerModel.loadable(
                    report: watchtower.report, phase: watchtower.phase, items: model.session.summaries.count),
                empty: emptyState, retry: retry
            ) { report in
                VStack(alignment: .leading, spacing: RX.Space.l) {
                    if stacked {
                        verdict(report)
                        gauge(report)
                        statTiles(report)
                    } else {
                        HStack(alignment: .top, spacing: RX.Space.l) {
                            gauge(report)
                            VStack(spacing: RX.Space.m) {
                                verdict(report)
                                statTiles(report)
                            }
                            .frame(maxWidth: .infinity)
                        }
                        .fixedSize(horizontal: false, vertical: true)
                    }
                    others(report)
                    StrengthCard(levels: report.strength.map(Int.init))
                    NotCheckedCard(report: report, saysBreaches: alertCards(report).isEmpty)
                }
            } placeholder: {
                let layout = stacked
                    ? AnyLayout(VStackLayout(spacing: RX.Space.l))
                    : AnyLayout(HStackLayout(alignment: .top, spacing: RX.Space.l))
                layout {
                    gauge(nil)
                    tiles { stat in
                        RXStatTile(value: 0, label: Text(stat.label))
                    }
                    .frame(maxWidth: .infinity)
                }
            }
            PrivacyEntryCard().rxFont(.body)
            BreachSettingCard()
        }
        .onGeometryChange(for: Bool.self) { $0.size.width < 680 } action: { narrow = $0 }
        .environment(\.rxCards, true)
        .task(id: model.session.summariesRevision) { await duplicates.load(model.session) }
        // Without it, the identifier replaces the one of every control inside.
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("rx.mac.watchtower")
    }

    /// The run on its way. A finished run says nothing: the page is its result.
    @ViewBuilder private var progress: some View {
        switch watchtower.phase {
        case .idle, .ready, .failed:
            EmptyView()
        case .analyzing:
            ScanProgressBar(title: Text("browse.analyzingItems"))
                .frame(maxWidth: 420)
        case .checkingBreaches(let done, let total):
            ScanProgressBar(
                title: Text("browse.checkingForBreaches"), detail: Text("app.of \(done) \(total)"), done: done, total: total)
                .frame(maxWidth: 420)
        }
    }

    private func gauge(_ report: FfiWatchtowerReport?) -> some View {
        RXCard {
            ScoreGauge(report: report)
                .padding(RX.Space.xl)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var retry: @MainActor @Sendable () -> Void {
        let model = model
        return { model.watchtower.refresh(model.session) }
    }

    private var emptyState: DBEmptyState {
        let model = model
        return DBEmptyState(
            String(localized: "rx.watchtower.empty"), systemImage: "checkmark.shield",
            actionTitle: String(localized: "Nouvel élément")) { model.showNewItemPicker = true }
    }

    // MARK: Verdict

    private func alertCards(_ report: FfiWatchtowerReport) -> [WatchtowerCard] {
        WatchtowerCard.all.filter { $0.isAlert && $0.isFlagged(in: report) }
    }

    /// The most serious alert, in one sentence that names the account when it is about one. Without
    /// an alert: what kept the breach check from saying so, else "Aucun problème" when nothing below
    /// says otherwise.
    @ViewBuilder private func verdict(_ report: FfiWatchtowerReport) -> some View {
        let gap = WatchtowerCard.alertGap(
            report: report, checkBreaches: watchtower.checkBreaches, breachCatalog: watchtower.breachCatalogUsed,
            isRunning: watchtower.isRunning)
        if let card = alertCards(report).first {
            alert(card, report)
        } else if watchtower.isRunning || watchtower.hasFailed {
            EmptyView()
        } else if let gap {
            RXAlertCard(
                title: Text("rx.watchtower.notChecked"), message: Text(gap),
                systemImage: "exclamationmark.shield", tone: .neutral, chevron: false)
                .accessibilityIdentifier("rx.watchtower.notChecked")
        } else if WatchtowerCard.all.allSatisfy({ Self.suggestions.contains($0.id) || !$0.isFlagged(in: report) }),
            model.seenByFormerMemberIDs.isEmpty, model.cryptoWatch.unprotectedFundedWallets.isEmpty {
            RXAlertCard(
                title: Text("rx.watchtower.allClear"), message: nil, systemImage: nil, tone: .positive, chevron: false)
                .accessibilityIdentifier("rx.watchtower.allClear")
        }
    }

    /// What a site offers or what can be tidied up: not a problem (no weight in the score).
    private static let suggestions: Set<String> = ["passkey", "duplicate"]

    private func alert(_ card: WatchtowerCard, _ report: FfiWatchtowerReport) -> some View {
        let ids = card.itemIDs(in: report)
        let item = ids.count == 1 ? model.session.summaries.first { ids.contains($0.id) } : nil
        let named = item.flatMap { card.sentence(naming: $0, in: report) }
        return Button {
            if let item {
                model.perform(.open(ItemRef(vaultID: item.vaultId, itemID: item.id)))
            } else {
                show(card, ids)
            }
        } label: {
            RXAlertCard(
                title: named ?? RXWatchtowerText.alertTitle(card, count: ids.count),
                message: named == nil ? RXWatchtowerText.advice(card) : nil,
                systemImage: "exclamationmark.shield.fill", tone: .alert, chevron: item == nil,
                action: item.map { Text("rx.watchtower.viewItem \($0.title)") })
        }
        .rxPress()
        .accessibilityIdentifier("watchtower.show.\(card.id)")
    }

    // MARK: Counts

    /// The three stat tiles in a row (a column at accessibility text sizes).
    private func tiles<Tile: View>(@ViewBuilder _ tile: @escaping (RXWatchtowerStat) -> Tile) -> some View {
        RXWatchtowerStat.layout(dynamicTypeSize).callAsFunction {
            ForEach(RXWatchtowerStat.all, id: \.id) { stat in
                tile(stat)
            }
        }
    }

    private func statTiles(_ report: FfiWatchtowerReport) -> some View {
        tiles { stat in
            if let card = WatchtowerCard.all.first(where: { $0.id == stat.id }) {
                let ids = card.itemIDs(in: report)
                // A zero is still information. Keep it legible and out of the keyboard loop.
                if ids.isEmpty {
                    tile(0, stat)
                        .accessibilityIdentifier("rx.watchtower.stat.\(stat.id)")
                } else {
                    Button { show(card, ids) } label: { tile(ids.count, stat) }
                        .rxPress()
                        .accessibilityIdentifier("rx.watchtower.stat.\(stat.id)")
                }
            }
        }
    }

    /// Beside the gauge the tiles go down to its lower edge.
    private func tile(_ value: Int, _ stat: RXWatchtowerStat) -> some View {
        RXStatTile(value: value, label: Text(stat.label))
            .frame(maxHeight: .infinity, alignment: .topLeading)
            .background(RX.Palette.cardBackground.color, in: .rect(cornerRadius: RX.Radius.card, style: .continuous))
    }

    /// The other flagged checks, the alerts after the first one on top, the items a former member saw
    /// and the duplicates (the same groups as their page and the sidebar).
    @ViewBuilder private func others(_ report: FfiWatchtowerReport) -> some View {
        let shown = Set(RXWatchtowerStat.all.map(\.id) + alertCards(report).prefix(1).map(\.id) + ["duplicate"])
        let cards = WatchtowerCard.all.filter { !shown.contains($0.id) && $0.isFlagged(in: report) }
        let seen = model.seenByFormerMemberIDs
        let wallets = Set(model.cryptoWatch.unprotectedFundedWallets.map(\.itemId))
        if !cards.isEmpty || !seen.isEmpty || !wallets.isEmpty || !duplicates.groups.isEmpty {
            RXCard {
                ForEach(cards.filter(\.isAlert) + cards.filter { !$0.isAlert }) { card in
                    let ids = card.itemIDs(in: report)
                    row(card, count: ids.count) { show(card, ids) }
                }
                if !wallets.isEmpty {
                    let title = String(localized: "crypto.watchtower.title")
                    row(title, symbol: "bitcoinsign.circle", count: wallets.count, id: "cryptoPhrase") {
                        model.showWatchtowerItems(title: title, itemIDs: wallets)
                    }
                }
                if !seen.isEmpty {
                    row(.seenByFormerMember, count: seen.count) { show(.seenByFormerMember, seen) }
                }
                if !duplicates.groups.isEmpty, let card = WatchtowerCard.of(check: "duplicate") {
                    row(card, count: duplicates.groups.count) { model.perform(.page(.duplicates)) }
                }
            }
        }
    }

    private func row(_ card: WatchtowerCard, count: Int, open: @escaping () -> Void) -> some View {
        row(card.title, symbol: card.symbol, count: count, id: card.id, open: open)
    }

    private func row(
        _ title: String, symbol: String, count: Int, id: String, open: @escaping () -> Void
    ) -> some View {
        Button(action: open) {
            HStack(spacing: RX.Space.m) {
                Image(systemName: symbol)
                    .foregroundStyle(RX.Palette.textSecondary.color)
                    .frame(width: 24)
                    .accessibilityHidden(true)
                Text(title)
                    .foregroundStyle(RX.Palette.textPrimary.color)
                    .multilineTextAlignment(.leading)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Text(count, format: .number)
                    .monospacedDigit()
                    .foregroundStyle(RX.Palette.textSecondary.color)
                RXChevron()
            }
            .rxFont(.body)
            .padding(.horizontal, RX.Space.l)
            .padding(.vertical, RX.Space.s)
            .frame(minHeight: Platform.isMac ? 40 : 44)
            .contentShape(.rect)
            .accessibilityElement(children: .combine)
        }
        .rxPress()
        .accessibilityIdentifier("watchtower.show.\(id)")
    }

    private func show(_ card: WatchtowerCard, _ ids: Set<String>) {
        model.showWatchtowerItems(title: card.title, itemIDs: ids, check: card.siteCheck)
    }
}

/// The checks that did not run, each with its reason: silence would read as a clean result. The site
/// encryption check is left out while its switch, on the same page, is off.
private struct NotCheckedCard: View {
    @Environment(AppModel.self) private var model
    let report: FfiWatchtowerReport
    /// The verdict above already says why the breach checks did not run.
    let saysBreaches: Bool

    var body: some View {
        let skipped = WatchtowerCard.all.compactMap { card in
            note(card).map { (card: card, reason: $0) }
        }
        if !skipped.isEmpty {
            RXCard {
                RXCardHeader(Text("watchtower.skipped.title"))
                ForEach(skipped, id: \.card.id) { check in
                    VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                        Text(check.card.title).rxFont(.body)
                        Text(check.reason).rxFont(.footnote).foregroundStyle(.secondaryInk)
                    }
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, Theme.RX.Space.l)
                    .padding(.vertical, Theme.RX.Space.s)
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("watchtower.card.\(check.card.id)")
                }
            }
        }
    }

    private func note(_ card: WatchtowerCard) -> String? {
        if saysBreaches, card.isAlert { return nil }
        if card.id == "transport", !model.watchtower.checkTransport { return nil }
        if card.id == "compromised", case .partial = report.pwned {
            return String(localized: "rx.watchtower.notChecked.partial")
        }
        return card.unavailableNote(
            report: report, checkBreaches: model.watchtower.checkBreaches,
            breachCatalog: model.watchtower.breachCatalogUsed)
    }
}
