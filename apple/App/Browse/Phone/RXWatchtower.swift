import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

#if os(iOS)

/// Watchtower in the RX look: one verdict, the score (a tap says how it is counted), the counts and
/// the checks that flagged something, then what was not checked and the settings. A check with nothing
/// to report stays silent. Every count opens the list it counts.
struct RXWatchtowerContent<Scan: View>: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    /// Pushed from Accueil: the bar's back button takes the avatar's place, so the header drops it.
    @Environment(\.watchtowerPushed) private var pushed
    @State private var duplicates = DuplicatesLoader()
    let score: Int?
    let scanCard: Scan

    private typealias RX = Theme.RX
    private var watchtower: WatchtowerModel { model.watchtower }

    var body: some View {
        VStack(alignment: .leading, spacing: RX.Space.l) {
            header
            if !model.session.summaries.isEmpty, let report = watchtower.report { verdict(report) }
            // The gauge and the scan card: the only part that animates with the run.
            VStack(spacing: RX.Space.l) {
                if !model.session.summaries.isEmpty {
                    WatchtowerScore(score: score).frame(maxWidth: .infinity)
                }
                scanCard
            }
            .animation(Motion.fade, value: watchtower.isRunning)
            // The report is the data of this page: loading (skeleton), empty vault, failure
            // (retry; over an older report, an error toast with Retry) and content (UX-STATE-01).
            DBLoadableView(Self.state(report: watchtower.report, phase: watchtower.phase, items: model.session.summaries.count),
                           empty: emptyState, retry: retry) { report in
                VStack(alignment: .leading, spacing: RX.Space.l) {
                    CryptoPhraseAlertCard()
                    statTiles(report)
                    others(report)
                    // Passkeys a 1PUX import left behind, until each one is recreated (hidden at zero).
                    PasskeyMigrationEntry(boxed: true)
                    SkippedChecksCard(report: report, saysBreaches: alertCards(report).isEmpty)
                }
            } placeholder: {
                placeholder
            }
            PrivacyEntryCard()
            BreachSettingCard()
        }
        .environment(\.rxCards, true)
        .task(id: model.session.summariesRevision) { await duplicates.load(model.session) }
    }

    /// The data state of the page (`WatchtowerModel.loadable`, shared with the Mac page).
    static func state(report: FfiWatchtowerReport?, phase: WatchtowerModel.Phase, items: Int)
        -> DBLoadable<FfiWatchtowerReport>
    {
        WatchtowerModel.loadable(report: report, phase: phase, items: items)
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

    /// While the first report runs: the stat tiles at zero, redacted with the shimmer.
    private var placeholder: some View {
        RXWatchtowerStat.layout(dynamicTypeSize).callAsFunction {
            ForEach(RXWatchtowerStat.all, id: \.id) { stat in
                RXStatTile(value: 0, label: Text(stat.label))
            }
        }
    }

    /// One header row: the account menu, "Watchtower" and the share button (owner feedback 2026-11-16:
    /// the title sits beside the avatar, the share button lives in the header). At accessibility text
    /// sizes the title moves under the avatar row so it keeps its full width.
    @ViewBuilder private var header: some View {
        if dynamicTypeSize.isAccessibilitySize {
            VStack(alignment: .leading, spacing: RX.Space.s) {
                HStack {
                    if !pushed { AccountMenu() }
                    Spacer(minLength: RX.Space.s)
                    shareButton
                }
                title
            }
        } else {
            HStack(spacing: RX.Space.m) {
                if !pushed { AccountMenu() }
                title
                Spacer(minLength: RX.Space.s)
                shareButton
            }
        }
    }

    private var title: some View {
        // swiftlint:disable:next db_unlocalized_string - product name, the same in every language
        Text(verbatim: "Watchtower")
            .rxFont(.largeTitle)
            .foregroundStyle(RX.Palette.textPrimary.color)
            .dbText(maxLines: 1, minimumScale: 0.7)
            .accessibilityAddTraits(.isHeader)
    }

    /// Share the score, once there is one (same glass glyph as the other header controls).
    @ViewBuilder private var shareButton: some View {
        if let score {
            ShareLink(item: String(localized: "browse.myOnepassSecurityScore \(score)")) {
                RXGlassGlyph(systemImage: "square.and.arrow.up")
            }
            .rxPress()
            .accessibilityLabel(Text("browse.shareMyScore"))
            .accessibilityIdentifier("watchtower.share")
        }
    }

    private func alertCards(_ report: FfiWatchtowerReport) -> [WatchtowerCard] {
        WatchtowerCard.all.filter { $0.isAlert && $0.isFlagged(in: report) }
    }

    /// The most serious alert, named when it is about one item, from the last report even after a
    /// failed run. Without an alert: what kept the breach check from saying so, else "Aucun problème"
    /// when nothing below says otherwise.
    @ViewBuilder private func verdict(_ report: FfiWatchtowerReport) -> some View {
        let gap = WatchtowerCard.alertGap(
            report: report, checkBreaches: watchtower.checkBreaches, breachCatalog: watchtower.breachCatalogUsed,
            isRunning: watchtower.isRunning)
        if let card = alertCards(report).first {
            alert(card, report)
        } else if watchtower.isRunning || watchtower.phase.hasFailed {
            // The run, or its failure, has its own card.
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
    private static var suggestions: Set<String> { ["passkey", "duplicate"] }

    @ViewBuilder private func alert(_ card: WatchtowerCard, _ report: FfiWatchtowerReport) -> some View {
        let ids = card.itemIDs(in: report)
        if ids.count == 1, let id = ids.first,
            let item = model.session.summaries.first(where: { $0.id == id && ItemFilter.all.matches($0) }) {
            // One sentence that names the account and the reason, as on the Mac.
            let named = card.sentence(naming: item, in: report)
            PhoneItemLink(ref: ItemRef(vaultID: item.vaultId, itemID: item.id)) {
                RXAlertCard(
                    title: named ?? RXWatchtowerText.alertTitle(card, count: 1),
                    message: named == nil ? RXWatchtowerText.advice(card) : nil,
                    systemImage: "exclamationmark.shield.fill", tone: .alert, chevron: false,
                    action: Text("rx.watchtower.viewItem \(item.title)"))
            }
            .rxPress()
            .accessibilityIdentifier("watchtower.show.\(card.id)")
        } else {
            let route = PhoneRoute.watchtower(title: card.title, itemIDs: ids, check: card.siteCheck)
            NavigationLink(value: route) {
                RXAlertCard(
                    title: RXWatchtowerText.alertTitle(card, count: ids.count), message: RXWatchtowerText.advice(card),
                    systemImage: "exclamationmark.shield.fill", tone: .alert, chevron: true)
            }
            .rxPress()
            .routeZoomSource(route)
            .accessibilityIdentifier("watchtower.show.\(card.id)")
        }
    }

    private func statTiles(_ report: FfiWatchtowerReport) -> some View {
        RXWatchtowerStat.layout(dynamicTypeSize).callAsFunction {
            ForEach(RXWatchtowerStat.all, id: \.id) { stat in
                if let card = WatchtowerCard.all.first(where: { $0.id == stat.id }) {
                    let ids = card.itemIDs(in: report)
                    let tile = RXStatTile(value: ids.count, label: Text(stat.label))
                    Group {
                        // Nothing to open at zero: a plain tile, not a faded button, so it still reads.
                        if ids.isEmpty {
                            tile
                        } else {
                            NavigationLink(
                                value: PhoneRoute.watchtower(title: card.title, itemIDs: ids, check: card.siteCheck)
                            ) { tile }
                                .rxPress()
                                .routeZoomSource(.watchtower(title: card.title, itemIDs: ids, check: card.siteCheck))
                        }
                    }
                    .accessibilityIdentifier("rx.watchtower.stat.\(stat.id)")
                }
            }
        }
    }

    /// The other flagged checks, the alerts after the first one on top, the duplicates (the same
    /// groups as their review) and the items a former member saw.
    @ViewBuilder private func others(_ report: FfiWatchtowerReport) -> some View {
        let shown = Set(RXWatchtowerStat.all.map(\.id) + alertCards(report).prefix(1).map(\.id) + ["duplicate"])
        let cards = WatchtowerCard.all.filter { !shown.contains($0.id) && $0.isFlagged(in: report) }
        let seen = model.seenByFormerMemberIDs
        if !cards.isEmpty || !seen.isEmpty || !duplicates.groups.isEmpty {
            RXCard {
                ForEach(cards.filter(\.isAlert) + cards.filter { !$0.isAlert }) { card in
                    row(card, ids: card.itemIDs(in: report))
                }
                if !seen.isEmpty {
                    row(.seenByFormerMember, ids: seen)
                }
                if !duplicates.groups.isEmpty {
                    row(String(localized: "browse.duplicates"), count: duplicates.groups.count, route: .duplicates, id: "duplicate")
                }
            }
        }
    }

    private func row(_ card: WatchtowerCard, ids: Set<String>) -> some View {
        row(card.title, count: ids.count,
            route: .watchtower(title: card.title, itemIDs: ids, check: card.siteCheck), id: card.id)
    }

    private func row(_ title: String, count: Int, route: PhoneRoute, id: String) -> some View {
        NavigationLink(value: route) {
            HStack(spacing: RX.Space.m) {
                Text(title)
                    .rxFont(.bodyMedium)
                    .foregroundStyle(RX.Palette.textPrimary.color)
                    .multilineTextAlignment(.leading)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Text(count, format: .number)
                    .rxFont(.body)
                    .monospacedDigit()
                    .foregroundStyle(RX.Palette.textSecondary.color)
                RXChevron()
            }
            .padding(.horizontal, RX.Space.l)
            .padding(.vertical, RX.Space.m)
            .frame(minHeight: RX.Metrics.menuPitch)
            .contentShape(.rect)
            .accessibilityElement(children: .combine)
        }
        .rxPress()
        .routeZoomSource(route)
        .accessibilityIdentifier("watchtower.show.\(id)")
    }
}

private extension WatchtowerModel.Phase {
    var hasFailed: Bool { if case .failed = self { true } else { false } }
}

/// The checks that did not run, each with its reason: silence would read as a clean result. The site
/// encryption check is left out while its switch, on the same page, is off.
struct SkippedChecksCard: View {
    @Environment(AppModel.self) private var model
    let report: FfiWatchtowerReport
    /// The verdict above already says why the breach checks did not run.
    let saysBreaches: Bool

    var body: some View {
        let skipped = WatchtowerCard.all.compactMap { card in
            note(card).map { (card: card, reason: $0) }
        }
        if !skipped.isEmpty {
            EditorCard {
                VStack(alignment: .leading, spacing: 0) {
                    Text("watchtower.skipped.title")
                        .font(.headline)
                        .accessibilityAddTraits(.isHeader)
                        .padding(.bottom, Theme.Space.s)
                    ForEach(skipped, id: \.card.id) { check in
                        VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                            Text(check.card.title).font(.body)
                            Text(check.reason).font(.footnote).foregroundStyle(.secondaryInk)
                        }
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.vertical, Theme.Space.s)
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("watchtower.card.\(check.card.id)")
                    }
                }
                .padding(Theme.Space.l)
            }
        }
    }

    private func note(_ card: WatchtowerCard) -> String? {
        if saysBreaches, card.isAlert { return nil }
        if card.id == "transport", !model.watchtower.checkTransport { return nil }
        return card.unavailableNote(
            report: report, checkBreaches: model.watchtower.checkBreaches, breachCatalog: model.watchtower.breachCatalogUsed)
    }
}

#endif

/// The RX Watchtower texts shared by the iPhone tab and the Mac page.
enum RXWatchtowerText {
    /// "1 exposed account": a plural entry per red check (never a figure glued to a title).
    static func alertTitle(_ card: WatchtowerCard, count: Int) -> Text {
        Text(alertKey(card.id, count: count))
    }

    static func alertKey(_ id: String, count: Int) -> LocalizedStringKey {
        switch id {
        case "compromised": "rx.watchtower.alert.compromised \(count)"
        case "breached_site": "rx.watchtower.alert.breachedSite \(count)"
        case "provider_exposed": "rx.watchtower.alert.providerExposed \(count)"
        case "expiring": "rx.watchtower.alert.expiring \(count)"
        default: "rx.home.status.attention"
        }
    }

    /// The one short line under an alert's title: what to do about it.
    static func advice(_ card: WatchtowerCard) -> Text {
        switch card.id {
        case "compromised": Text("rx.watchtower.advice.compromised")
        case "breached_site": Text("rx.watchtower.advice.breachedSite")
        case "provider_exposed": Text("rx.watchtower.advice.providerExposed")
        case "expiring": Text("rx.watchtower.advice.expiring")
        default: Text(card.message)
        }
    }
}

/// How the score is counted: the points each kind of finding of the report takes from its item. The
/// weights are those of the core (`Check::severity` and `Severity::weight`, core/onepass-core/src/watchtower/checks.rs).
struct ScoreFormulaSheet: View {
    @Environment(\.dismiss) private var dismiss
    let report: FfiWatchtowerReport

    /// Points per finding; a check that is not listed takes none.
    static func points(_ check: String) -> Int {
        switch check {
        case "compromised", "provider_exposed": 100
        case "reused", "weak", "breached_site", "expired", "rotation_failed": 50
        case "insecure_url", "wifi_insecure", "ssh_weak", "expiring", "rotation_due", "transport": 25
        case "missing_2fa", "old_password", "wallet_no_backup", "pending_unused", "dormant": 10
        default: 0
        }
    }

    /// The cards that cost points now, the heaviest first.
    private var losses: [(title: String, points: [Int])] {
        WatchtowerCard.all.compactMap { card in
            let found = report.checks.filter { card.checks.contains($0.check) && $0.findings > 0 }
            let points = Set(found.map { Self.points($0.check) }).subtracting([0]).sorted(by: >)
            return points.isEmpty ? nil : (card.title, points)
        }
        .sorted { $0.points[0] > $1.points[0] }
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    ForEach(losses, id: \.title) { loss in
                        LabeledContent(loss.title) {
                            Text(verbatim: loss.points.map { (-$0).formatted() }.joined(separator: ", "))
                                .monospacedDigit()
                        }
                    }
                } header: {
                    LabeledContent("browse.securityScore") {
                        Text(verbatim: "\(report.score)/100").monospacedDigit()
                    }
                    .font(.headline)
                    .foregroundStyle(.primary)
                    .textCase(nil)
                } footer: {
                    SettingsFootnote("watchtower.formula.footer")
                }
            }
            .navigationTitle(Text("watchtower.formula.title"))
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #else
            .frame(minWidth: 380, minHeight: 320)
            #endif
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("common.done") { dismiss() }
                }
            }
        }
        #if os(iOS)
        .presentationDetents([.medium, .large])
        #endif
        .accessibilityIdentifier("watchtower.formula.sheet")
    }
}

/// The checks the stat tiles show.
struct RXWatchtowerStat {
    let id: String
    let label: LocalizedStringKey

    /// The three tiles side by side, stacked at accessibility text sizes so they never truncate.
    static func layout(_ size: DynamicTypeSize) -> AnyLayout {
        size.isAccessibilitySize
            ? AnyLayout(VStackLayout(spacing: Theme.RX.Space.m))
            : AnyLayout(HStackLayout(alignment: .top, spacing: Theme.RX.Space.m))
    }

    @MainActor static let all: [RXWatchtowerStat] = [
        .init(id: "weak", label: "rx.watchtower.stat.weak"),
        .init(id: "reused", label: "rx.watchtower.stat.reused"),
        .init(id: "2fa", label: "rx.watchtower.stat.twoFactor"),
    ]
}

/// The verdict of Watchtower: the title (Headline), the fact or the advice under it (Callout), one
/// action. The symbol marks what needs a look; all clear is words alone.
struct RXAlertCard: View {
    /// Something to act on, all clear, or neutral (a check that did not run: no verdict either way).
    enum Tone { case alert, positive, neutral }

    let title: Text
    let message: Text?
    /// Not drawn when all is clear.
    let systemImage: String?
    let tone: Tone
    let chevron: Bool
    let action: Text?

    private typealias RX = Theme.RX

    init(title: Text, message: Text?, systemImage: String?, tone: Tone, chevron: Bool, action: Text? = nil) {
        self.action = action
        self.title = title
        self.message = message
        self.systemImage = systemImage
        self.tone = tone
        self.chevron = chevron
    }

    init(title: Text, message: Text, systemImage: String, positive: Bool, chevron: Bool) {
        self.init(title: title, message: message, systemImage: systemImage, tone: positive ? .positive : .alert, chevron: chevron)
    }

    var body: some View {
        HStack(spacing: RX.Space.m) {
            if let systemImage, tone != .positive {
                Image(systemName: systemImage)
                    .font(.title2)
                    .foregroundStyle(tone == .alert ? RX.Palette.textPrimary.color : RX.Palette.textSecondary.color)
                    .accessibilityHidden(true)
            }
            VStack(alignment: .leading, spacing: RX.Space.xxs) {
                title
                    .rxFont(.headline)
                    .foregroundStyle(RX.Palette.textPrimary.color)
                    .dbText()
                if let message {
                    message
                        .rxFont(.callout)
                        .foregroundStyle(RX.Palette.textSecondary.color)
                        .dbText()
                }
                if let action {
                    action
                        .rxFont(.calloutMedium)
                        .foregroundStyle(RX.Palette.accentText.color)
                        .dbText()
                        .padding(.top, RX.Space.s)
                }
            }
            .multilineTextAlignment(.leading)
            // The words take the whole width left (a Spacer beside them shared it, and the title
            // broke after two words with room to spare).
            .frame(maxWidth: .infinity, alignment: .leading)
            if chevron { RXChevron() }
        }
        .padding(RX.Space.l)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RX.Palette.cardBackground.color, in: RoundedRectangle(cornerRadius: RX.Radius.card, style: .continuous))
        .accessibilityElement(children: .combine)
    }
}
