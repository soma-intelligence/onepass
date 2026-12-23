import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

#if os(iOS)

/// Watchtower in the RX look: the score over the person's wallpaper (a tap says how it is counted),
/// then one verdict, the counts and the checks that flagged something, what was not checked and the
/// settings. A check with nothing to report stays silent. Every count opens the list it counts.
struct RXWatchtowerContent<Scan: View>: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    /// Pushed from Accueil: the bar's back button takes the avatar's place, so the header drops it.
    @Environment(\.watchtowerPushed) private var pushed
    @State private var duplicates = DuplicatesLoader()
    let score: Int?
    /// Captures only: where the page starts scrolled to.
    let initialOffset: CGFloat?
    let scrollToTop: Int
    let scanCard: Scan

    private typealias RX = Theme.RX
    private var watchtower: WatchtowerModel { model.watchtower }

    var body: some View {
        RXWallpaperPage(initialOffset: initialOffset, scrollToTop: scrollToTop) {
            VStack(spacing: RX.Space.xl) {
                header
                if !model.session.summaries.isEmpty { WatchtowerScore(score: score, onPhoto: true) }
            }
            .padding(.top, pushed ? 0 : RX.Space.xl)
        } sheet: {
            VStack(alignment: .leading, spacing: RX.Space.l) {
                scanCard
                if !model.session.summaries.isEmpty, let report = watchtower.report { verdict(report) }
                // The report is the data of this page: loading (skeleton), empty vault, failure
                // (retry; over an older report, an error toast with Retry) and content (UX-STATE-01).
                DBLoadableView(Self.state(report: watchtower.report, phase: watchtower.phase, items: model.session.summaries.count),
                               empty: emptyState, retry: retry) { report in
                    VStack(alignment: .leading, spacing: RX.Space.l) {
                        CryptoPhraseAlertCard()
                        statTiles(report)
                        improve(report)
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
            .environment(\.rxAlertWash, true)
        }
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
                RXStatTile(value: 0, label: Text(stat.label), disc: stat.disc)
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
                    let tile = RXStatTile(value: ids.count, label: Text(stat.label), disc: stat.disc)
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

    /// "Améliorer": the other flagged checks, the alerts after the first one on top, the duplicates (the same
    /// groups as their review) and the items a former member saw.
    @ViewBuilder private func improve(_ report: FfiWatchtowerReport) -> some View {
        let shown = Set(RXWatchtowerStat.all.map(\.id) + alertCards(report).prefix(1).map(\.id) + ["duplicate"])
        let cards = WatchtowerCard.all.filter { !shown.contains($0.id) && $0.isFlagged(in: report) }
        let seen = model.seenByFormerMemberIDs
        if !cards.isEmpty || !seen.isEmpty || !duplicates.groups.isEmpty {
            RXCard {
                RXCardHeader(Text("rx.watchtower.improve"))
                ForEach(cards.filter(\.isAlert) + cards.filter { !$0.isAlert }) { card in
                    row(card, ids: card.itemIDs(in: report))
                }
                if !seen.isEmpty {
                    row(.seenByFormerMember, ids: seen)
                }
                if !duplicates.groups.isEmpty {
                    row(String(localized: "browse.duplicates"), count: duplicates.groups.count, route: .duplicates,
                        id: "duplicate", symbol: "square.on.square")
                }
            }
        }
    }

    private func row(_ card: WatchtowerCard, ids: Set<String>) -> some View {
        row(card.title, count: ids.count,
            route: .watchtower(title: card.title, itemIDs: ids, check: card.siteCheck), id: card.id, symbol: card.symbol)
    }

    private func row(_ title: String, count: Int, route: PhoneRoute, id: String, symbol: String) -> some View {
        NavigationLink(value: route) {
            HStack(spacing: RX.Space.m) {
                ColorDisc(systemImage: symbol, color: Self.discColor(id), diameter: RX.Metrics.statDisc, filled: true)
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

    /// One hue per kind of finding: red for a leak, orange for what fails or runs out, blue for a
    /// connection in clear, indigo for a passkey to add, slate for what can wait.
    private static func discColor(_ id: String) -> Color {
        let tone = switch id {
        case "compromised", "breached_site", "rotation_failed": RX.Disc.red
        case "provider_exposed", "seen_by_former_member": RX.Disc.pink
        case "expiring", "wifi", "ssh", "wallet", "rotation_due": RX.Disc.orange
        case "http", "transport": RX.Disc.blue
        case "passkey": RX.Disc.indigo
        default: RX.Disc.slate
        }
        return tone.color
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

/// The checks the stat tiles show. The iPhone draws the disc, the Mac does not.
struct RXWatchtowerStat {
    let id: String
    let label: LocalizedStringKey
    let disc: ColorDisc

    @MainActor init(id: String, label: LocalizedStringKey, symbol: String, tone: Theme.RX.Tone) {
        self.id = id
        self.label = label
        disc = ColorDisc(systemImage: symbol, color: tone.color, diameter: Theme.RX.Metrics.statDisc, filled: true)
    }

    /// The three tiles side by side, stacked at accessibility text sizes so they never truncate.
    static func layout(_ size: DynamicTypeSize) -> AnyLayout {
        size.isAccessibilitySize
            ? AnyLayout(VStackLayout(spacing: Theme.RX.Space.m))
            : AnyLayout(HStackLayout(alignment: .top, spacing: Theme.RX.Space.m))
    }

    @MainActor static let all: [RXWatchtowerStat] = [
        .init(id: "weak", label: "rx.watchtower.stat.weak", symbol: "lock.fill", tone: Theme.RX.Disc.orange),
        .init(id: "reused", label: "rx.watchtower.stat.reused", symbol: "square.on.square.fill", tone: Theme.RX.Disc.violet),
        .init(id: "2fa", label: "rx.watchtower.stat.twoFactor", symbol: "checkmark.shield.fill", tone: Theme.RX.Disc.teal),
    ]
}

extension EnvironmentValues {
    /// The verdict cards of the iPhone Watchtower: white words on red, or on green when all is clear
    /// (docs/design-rules.md 8). Off, they sit on the card surface.
    @Entry var rxAlertWash = false
}

/// The verdict of Watchtower: the title (Headline), the fact or the advice under it (Callout), one
/// action. The symbol marks what needs a look; on the card surface, all clear is words alone.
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

    @Environment(\.rxAlertWash) private var washes
    @Environment(\.dynamicTypeSize) private var typeSize

    /// The fill, top and bottom, when the page washes its verdicts.
    private var wash: [RX.Tone]? {
        guard washes else { return nil }
        return switch tone {
        case .alert: RX.Wash.alertTones
        case .positive: RX.Wash.positiveTones
        case .neutral: nil
        }
    }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: RX.Radius.card, style: .continuous)
        if let wash {
            content(glyph: wash[1].color)
                .washBackground(
                    LinearGradient(colors: wash.map(\.color), startPoint: .top, endPoint: .bottom),
                    flat: wash[1].color, in: shape)
                .accessibilityElement(children: .combine)
        } else {
            content(glyph: nil)
                .background(RX.Palette.cardBackground.color, in: shape)
                .accessibilityElement(children: .combine)
        }
    }

    /// `glyph`: the colour of the symbol on its white disc, on a wash. Nil on the card surface.
    private func content(glyph: Color?) -> some View {
        // Accessibility text sizes: the disc above the words, which then have the whole width.
        let layout = glyph != nil && typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: RX.Space.m))
            : AnyLayout(HStackLayout(spacing: RX.Space.m))
        return layout {
            if let glyph {
                Image(systemName: tone == .positive ? "checkmark" : "exclamationmark")
                    .font(RX.Glyph.font(RX.Glyph.action, weight: .bold))
                    .foregroundStyle(glyph)
                    .frame(width: RX.Metrics.glassButton, height: RX.Metrics.glassButton)
                    .background(.white, in: Circle())
                    .accessibilityHidden(true)
            } else if let systemImage, tone != .positive {
                Image(systemName: systemImage)
                    .font(.title2)
                    .foregroundStyle(tone == .alert ? RX.Palette.textPrimary.color : RX.Palette.textSecondary.color)
                    .accessibilityHidden(true)
            }
            VStack(alignment: .leading, spacing: RX.Space.xxs) {
                title
                    .rxFont(.headline)
                    .foregroundStyle(glyph == nil ? RX.Palette.textPrimary.color : .white)
                    .dbText()
                if let message {
                    message
                        .rxFont(.callout)
                        .foregroundStyle(glyph == nil ? RX.Palette.textSecondary.color : .white)
                        .dbText()
                }
                if let action {
                    action
                        .rxFont(.calloutMedium)
                        .foregroundStyle(glyph == nil ? RX.Palette.accentText.color : .white)
                        .dbText()
                        .padding(.top, RX.Space.s)
                }
            }
            .multilineTextAlignment(.leading)
            // The words take the whole width left (a Spacer beside them shared it, and the title
            // broke after two words with room to spare).
            .frame(maxWidth: .infinity, alignment: .leading)
            // A card that names its action has no chevron, except on a wash, where the words are white.
            if glyph != nil, chevron || action != nil, !typeSize.isAccessibilitySize {
                Image(systemName: "chevron.right")
                    .font(RX.Glyph.font(RX.Glyph.chevron, weight: .bold))
                    .foregroundStyle(.white)
                    .accessibilityHidden(true)
            } else if glyph == nil, chevron {
                RXChevron()
            }
        }
        .padding(RX.Space.l)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
