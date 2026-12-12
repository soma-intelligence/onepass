import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

#if os(iOS)

/// Watchtower in the RX look (Penpot "iPhone · Watchtower"), with the score gauge kept in place of
/// the mock's line chart (owner decision): the header row (account menu, title, share button), the gauge, one alert card per
/// red issue (or a green all-clear card), three stat tiles (weak, reused, 2FA), the Improve card with
/// the other flagged checks, then the classic strength, clear checks and breach setting cards.
/// Every tile and row pushes the same flagged items list as the classic tab.
/// The centre line of the Watchtower title: the avatar and the share button sit on it, not on the
/// centre of the title and subtitle block.
private extension VerticalAlignment {
    enum RXTitleCentre: AlignmentID {
        static func defaultValue(in context: ViewDimensions) -> CGFloat { context[VerticalAlignment.center] }
    }
    static let rxTitleCentre = VerticalAlignment(RXTitleCentre.self)
}

struct RXWatchtowerContent<Scan: View, Status: View>: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    /// Pushed from Accueil: the bar's back button takes the avatar's place, so the header drops it.
    @Environment(\.watchtowerPushed) private var pushed
    let score: Int?
    let scanCard: Scan
    let statusLine: Status

    private typealias RX = Theme.RX
    private var watchtower: WatchtowerModel { model.watchtower }

    var body: some View {
        VStack(alignment: .leading, spacing: RX.Space.l) {
            header
            // The gauge, the status and the scan card: the only part that animates with the run.
            VStack(spacing: RX.Space.l) {
                RXScoreCard(
                    score: score, report: watchtower.report, phase: watchtower.phase,
                    isEmptyVault: model.session.summaries.isEmpty, alerts: alertCount
                ) {
                    statusLine
                }
                scanCard
            }
            .dbAnimation(value: watchtower.isRunning)
            // The report is the data of this page: loading (skeleton), empty vault, failure
            // (retry; over an older report, an error toast with Retry) and content (UX-STATE-01).
            DBLoadableView(Self.state(report: watchtower.report, phase: watchtower.phase, items: model.session.summaries.count),
                           empty: emptyState, retry: retry) { report in
                VStack(alignment: .leading, spacing: RX.Space.l) {
                    alerts(report)
                    statTiles(report)
                    improve(report)
                    // Passkeys a 1PUX import left behind, until each one is recreated (hidden at zero).
                    PasskeyMigrationEntry(boxed: true)
                    CryptoPhraseAlertCard()
                    StrengthCard(levels: report.strength.map(Int.init))
                    let clear = WatchtowerCard.all.filter { !$0.isFlagged(in: report) }
                    if !clear.isEmpty {
                        ClearChecksCard(
                            cards: clear, report: report, checkBreaches: watchtower.checkBreaches,
                            breachCatalog: watchtower.breachCatalogUsed)
                    }
                }
            } placeholder: {
                placeholder
            }
            BreachSettingCard()
        }
        .environment(\.rxCards, true)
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
            message: String(localized: "rx.watchtower.empty.message"),
            actionTitle: String(localized: "Nouvel élément")) { model.showNewItemPicker = true }
    }

    /// While the first report runs: the stat tiles at zero, redacted with the shimmer.
    private var placeholder: some View {
        RXWatchtowerStat.layout(dynamicTypeSize).callAsFunction {
            ForEach(RXWatchtowerStat.all, id: \.id) { stat in
                RXStatTile(value: 0, label: Text(stat.label), systemImage: stat.symbol, color: stat.color)
            }
        }
    }

    /// One header row: the account menu, "Watchtower" (Large title) over "Security score", and the
    /// share button, all on the avatar's centre line (owner feedback 2026-11-16: the title sits
    /// beside the avatar, the share button lives in the header). At accessibility text sizes the
    /// title moves under the avatar row so it keeps its full width.
    @ViewBuilder private var header: some View {
        if dynamicTypeSize.isAccessibilitySize {
            VStack(alignment: .leading, spacing: RX.Space.s) {
                HStack {
                    if !pushed { AccountMenu() }
                    Spacer(minLength: RX.Space.s)
                    shareButton
                }
                titleBlock
            }
        } else {
            HStack(alignment: .rxTitleCentre, spacing: RX.Space.m) {
                if !pushed {
                    AccountMenu()
                        .alignmentGuide(.rxTitleCentre) { $0[VerticalAlignment.center] }
                }
                titleBlock
                Spacer(minLength: RX.Space.s)
                shareButton
                    .alignmentGuide(.rxTitleCentre) { $0[VerticalAlignment.center] }
            }
        }
    }

    private var titleBlock: some View {
        VStack(alignment: .leading, spacing: 0) {
            // swiftlint:disable:next db_unlocalized_string - product name, the same in every language
            Text(verbatim: "Watchtower")
                .rxFont(.largeTitle)
                .foregroundStyle(RX.Palette.textPrimary.color)
                .dbText(maxLines: 1, minimumScale: 0.7)
                .accessibilityAddTraits(.isHeader)
                .alignmentGuide(.rxTitleCentre) { $0[VerticalAlignment.center] }
            Text("browse.securityScore")
                .rxFont(.calloutMedium)
                .foregroundStyle(RX.Palette.textSecondary.color)
        }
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

    /// One red card per alert check that flagged items. With none: a green card only when every
    /// red check really ran, else a neutral card that says what was not checked.
    @ViewBuilder private func alerts(_ report: FfiWatchtowerReport) -> some View {
        let flagged = WatchtowerCard.all.filter { $0.isAlert && $0.isFlagged(in: report) }
        let gap = WatchtowerCard.alertGap(
            report: report, checkBreaches: watchtower.checkBreaches, breachCatalog: watchtower.breachCatalogUsed,
            isRunning: watchtower.isRunning)
        if flagged.isEmpty, let gap {
            RXAlertCard(
                title: Text("rx.watchtower.notChecked"), message: Text(gap),
                systemImage: "shield.slash", tone: .neutral, chevron: false)
                .accessibilityIdentifier("rx.watchtower.notChecked")
        } else if flagged.isEmpty {
            RXAlertCard(
                title: Text("rx.watchtower.allClear"), message: Text("rx.watchtower.allClear.message"),
                systemImage: "checkmark.seal.fill", positive: true, chevron: false)
                .accessibilityIdentifier("rx.watchtower.allClear")
        } else {
            ForEach(flagged) { card in
                let ids = card.itemIDs(in: report)
                NavigationLink(value: PhoneRoute.watchtower(title: card.title, itemIDs: ids, check: card.siteCheck)) {
                    RXAlertCard(
                        title: RXWatchtowerText.alertTitle(card, count: ids.count),
                        message: RXWatchtowerText.alertMessage(card),
                        systemImage: "exclamationmark", positive: false, chevron: true)
                }
                .rxPress()
                .routeZoomSource(.watchtower(title: card.title, itemIDs: ids, check: card.siteCheck))
                .accessibilityIdentifier("watchtower.show.\(card.id)")
            }
        }
    }

    /// The red checks with items: the score card's pill says how many are left to handle.
    private var alertCount: Int {
        guard let report = watchtower.report else { return 0 }
        return WatchtowerCard.all.filter { $0.isAlert && $0.isFlagged(in: report) }.count
    }

    private func statTiles(_ report: FfiWatchtowerReport) -> some View {
        RXWatchtowerStat.layout(dynamicTypeSize).callAsFunction {
            // The exposed items first: every red check together (leaks, breached sites, exposed
            // sign-in accounts), so the tiles never miss what the alert above is about.
            let exposed = WatchtowerCard.exposureIDs(in: report)
            let title = String(localized: "rx.watchtower.stat.exposed")
            NavigationLink(value: PhoneRoute.watchtower(title: title, itemIDs: exposed, check: nil)) {
                RXStatTile(
                    value: exposed.count, label: Text("rx.watchtower.stat.exposed"),
                    systemImage: "exclamationmark.shield.fill", color: Theme.RX.Hue.red)
            }
            .rxPress()
            .routeZoomSource(.watchtower(title: title, itemIDs: exposed, check: nil))
            .disabled(exposed.isEmpty)
            .accessibilityIdentifier("rx.watchtower.stat.exposed")
            ForEach(RXWatchtowerStat.all, id: \.id) { stat in
                if let card = WatchtowerCard.all.first(where: { $0.id == stat.id }) {
                    let ids = card.itemIDs(in: report)
                    NavigationLink(value: PhoneRoute.watchtower(title: card.title, itemIDs: ids, check: card.siteCheck)) {
                        RXStatTile(
                            value: ids.count, label: Text(stat.label), systemImage: stat.symbol, color: stat.color)
                    }
                    .rxPress()
                    .routeZoomSource(.watchtower(title: card.title, itemIDs: ids, check: card.siteCheck))
                    .disabled(ids.isEmpty)
                    .accessibilityIdentifier("rx.watchtower.stat.\(stat.id)")
                }
            }
        }
        // Every tile as tall as the tallest ("Deux étapes" on two lines).
        .fixedSize(horizontal: false, vertical: true)
    }

    /// The other flagged checks (not an alert, not a stat tile), and the items a former member saw.
    @ViewBuilder private func improve(_ report: FfiWatchtowerReport) -> some View {
        let statIDs = Set(RXWatchtowerStat.all.map(\.id))
        let cards = WatchtowerCard.all.filter {
            !$0.isAlert && !statIDs.contains($0.id) && $0.isFlagged(in: report)
        }
        let seen = model.seenByFormerMemberIDs
        if !cards.isEmpty || !seen.isEmpty {
            RXCard {
                RXCardHeader(Text("rx.watchtower.improve"))
                ForEach(cards) { card in
                    row(card, ids: card.itemIDs(in: report))
                }
                if !seen.isEmpty {
                    row(.seenByFormerMember, ids: seen)
                }
            }
        }
    }

    private func row(_ card: WatchtowerCard, ids: Set<String>) -> some View {
        NavigationLink(value: PhoneRoute.watchtower(title: card.title, itemIDs: ids, check: card.siteCheck)) {
            RXItemRow(title: Text(card.title), subtitle: Text(card.message), count: ids.count, chevron: true) {
                ColorDisc(systemImage: card.symbol, color: card.color)
            }
        }
        .rxPress()
        .routeZoomSource(.watchtower(title: card.title, itemIDs: ids, check: card.siteCheck))
        .accessibilityIdentifier("watchtower.show.\(card.id)")
    }
}

#endif

extension WatchtowerCard {
    /// The checks that expose an account: a known leak, a breached site, an exposed sign-in account.
    static let exposureIDs: Set<String> = ["compromised", "breached_site", "provider_exposed"]

    /// Every item one of those checks flagged (an item in two of them counts once).
    static func exposureIDs(in report: FfiWatchtowerReport) -> Set<String> {
        all.filter { exposureIDs.contains($0.id) }.reduce(into: Set<String>()) { $0.formUnion($1.itemIDs(in: report)) }
    }
}

#if os(iOS)
/// The score on its card (owner choice 2026-12-11, "Anneau Cléon"): the ring of the onboarding
/// plan, the score in the accent, then a short segment for what each kind of issue costs (exposed
/// in red, reused in violet, weak in orange, two-step in teal, the tiles' colors), the figure over
/// "sur 100", a pill (the alerts left to handle in red, else the score's word in green), and the
/// page's status line under it.
struct RXScoreCard<Status: View>: View {
    let score: Int?
    let report: FfiWatchtowerReport?
    let phase: WatchtowerModel.Phase
    let isEmptyVault: Bool
    let alerts: Int
    @ViewBuilder let status: Status

    private typealias RX = Theme.RX
    @ScaledMetric(relativeTo: .largeTitle) private var digits: CGFloat = 52

    private var losses: [RXScoreRing.Loss] {
        guard let report else { return [] }
        let findings = OnboardingFindings(report: report)
        return [
            .init(id: "exposed", points: findings.leakPoints, color: RX.Hue.red),
            .init(id: "reused", points: findings.reusedPoints, color: RX.Hue.violet),
            .init(id: "weak", points: findings.weakPoints, color: RX.Hue.orange),
            .init(id: "2fa", points: findings.twoFactorPoints, color: RX.Hue.teal),
        ].filter { $0.points > 0 }
    }

    /// Under the figure: "sur 100", "Analyse…" while the first run comes, else nothing.
    private var caption: Text? {
        if score != nil { return Text("rx.watchtower.outOf100") }
        if isEmptyVault { return nil }
        if case .failed = phase { return nil }
        return Text("browse.analyzing")
    }

    var body: some View {
        VStack(spacing: RX.Space.m) {
            ZStack {
                RXScoreRing(score: score, losses: losses)
                VStack(spacing: 0) {
                    Group {
                        if let score { DBNumber(score) } else { Text(verbatim: "–") }
                    }
                    .font(.system(size: digits, weight: .heavy))
                    .tracking(-1.5)
                    .monospacedDigit()
                    .lineLimit(1)
                    .minimumScaleFactor(0.5)
                    .foregroundStyle(RX.Palette.textPrimary.color)
                    caption?
                        .rxFont(.footnote)
                        .foregroundStyle(RX.Palette.textSecondary.color)
                }
                .padding(28)
            }
            .frame(width: 196, height: 196)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(Text("browse.securityScore"))
            .accessibilityValue(score.map { ScoreGauge.accessibilityValue($0) } ?? Text(verbatim: ""))
            if let score { pill(score) }
            status
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, RX.Space.l)
        .padding(.horizontal, RX.Space.m)
        .background(RX.Palette.cardBackground.color, in: RoundedRectangle(cornerRadius: RX.Radius.card, style: .continuous))
    }

    @ViewBuilder private func pill(_ score: Int) -> some View {
        let alert = alerts > 0
        let tint = alert ? RX.Hue.red : RX.Palette.positive.color
        HStack(spacing: 6) {
            Circle().fill(tint).frame(width: 7, height: 7)
            if alert {
                Text("rx.watchtower.toFix \(alerts)")
            } else {
                Text(ScoreGauge.label(score))
            }
        }
        .rxFont(.footnote)
        .fontWeight(.bold)
        .foregroundStyle(tint)
        .padding(.horizontal, 12)
        .padding(.vertical, 5)
        .background(tint.opacity(0.14), in: Capsule())
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("rx.watchtower.status")
    }
}

/// The ring: a faint track, the score in the accent from the top, then each loss as a short
/// colored segment, a small gap between them. Without a score: the track only.
struct RXScoreRing: View {
    struct Loss: Identifiable {
        let id: String
        let points: Int
        let color: Color
    }

    let score: Int?
    let losses: [Loss]

    private static let width: CGFloat = 14
    private static let gap = 0.008

    private var spans: [(loss: Loss, start: Double, end: Double)] {
        var cursor = Double(score ?? 0) / 100
        return losses.compactMap { loss in
            let start = cursor
            let end = min(1, start + Double(loss.points) / 100)
            cursor = end
            return end - start > Self.gap ? (loss, start, end) : nil
        }
    }

    var body: some View {
        let fraction = Double(score ?? 0) / 100
        ZStack {
            Circle()
                .stroke(Theme.RX.Palette.textPrimary.color.opacity(0.08), lineWidth: Self.width)
            if score != nil {
                Circle()
                    .trim(from: 0, to: max(fraction - Self.gap / 2, 0.001))
                    .stroke(Theme.RX.Palette.accent.color, style: StrokeStyle(lineWidth: Self.width, lineCap: .butt))
                    .rotationEffect(.degrees(-90))
                    .dbAnimation(value: fraction)
                ForEach(spans, id: \.loss.id) { span in
                    Circle()
                        .trim(from: span.start + Self.gap / 2, to: span.end - Self.gap / 2)
                        .stroke(span.loss.color, style: StrokeStyle(lineWidth: Self.width, lineCap: .butt))
                        .rotationEffect(.degrees(-90))
                }
            }
        }
        .padding(Self.width / 2)
        .accessibilityHidden(true)
    }
}
#endif

/// The RX Watchtower texts shared by the iPhone tab and the Mac page.
enum RXWatchtowerText {
    /// "1 exposed account": a plural entry per red check (never a figure glued to a title).
    static func alertTitle(_ card: WatchtowerCard, count: Int) -> Text {
        switch card.id {
        case "compromised": Text("rx.watchtower.alert.compromised \(count)")
        case "breached_site": Text("rx.watchtower.alert.breachedSite \(count)")
        case "provider_exposed": Text("rx.watchtower.alert.providerExposed \(count)")
        case "expiring": Text("rx.watchtower.alert.expiring \(count)")
        default: Text(card.title)
        }
    }

    /// The alert's line: the exposed sign-in account gets a short one (its full explanation lives
    /// on the items list it opens), the others keep the check's message.
    static func alertMessage(_ card: WatchtowerCard) -> Text {
        switch card.id {
        case "provider_exposed": Text("rx.watchtower.alert.providerExposed.short")
        default: Text(card.message)
        }
    }

}

/// The checks the stat tiles show, with the disc of the mock.
struct RXWatchtowerStat {
    let id: String
    let label: LocalizedStringKey
    let symbol: String
    let color: Color

    /// The three tiles side by side, stacked at accessibility text sizes so they never truncate.
    static func layout(_ size: DynamicTypeSize) -> AnyLayout {
        size.isAccessibilitySize
            ? AnyLayout(VStackLayout(spacing: Theme.RX.Space.m))
            : AnyLayout(HStackLayout(alignment: .top, spacing: Theme.RX.Space.m))
    }

    @MainActor static let all: [RXWatchtowerStat] = [
        .init(id: "weak", label: "rx.watchtower.stat.weak", symbol: "lock.fill", color: Theme.RX.Hue.orange),
        .init(id: "reused", label: "rx.watchtower.stat.reused", symbol: "square.on.square.fill", color: Theme.RX.Hue.violet),
        .init(id: "2fa", label: "rx.watchtower.stat.twoFactor", symbol: "checkmark.shield.fill", color: Theme.RX.Hue.teal),
    ]
}

/// The alert card: a pale red (or green) wash, the glyph on a tile of the tone, the title (Headline)
/// and one line (Footnote) in the page's ink.
struct RXAlertCard: View {
    /// Red issue, green all-clear, or neutral (a check that did not run: no verdict either way).
    enum Tone { case alert, positive, neutral }

    let title: Text
    let message: Text
    let systemImage: String
    let tone: Tone
    let chevron: Bool

    init(title: Text, message: Text, systemImage: String, tone: Tone, chevron: Bool) {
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
        switch tone {
        case .neutral: neutral
        case .alert: tinted(Theme.RX.Hue.red)
        case .positive: tinted(Theme.RX.Palette.positive.color)
        }
    }

    /// Red or green, light (owner choice 2026-12-11): a pale wash of the tone, the glyph white on a
    /// tile of the tone, the words in the page's ink. Easier to read than white on a saturated red.
    private func tinted(_ tone: Color) -> some View {
        HStack(spacing: Theme.RX.Space.m) {
            Image(systemName: systemImage)
                .font(Theme.RX.Glyph.font(Theme.RX.Glyph.action, weight: .bold))
                .foregroundStyle(.white)
                .frame(width: 34, height: 34)
                .background(tone, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Theme.RX.Space.xxs) {
                title
                    .rxFont(.headline)
                    .foregroundStyle(Theme.RX.Palette.textPrimary.color)
                    .dbText()
                message
                    .rxFont(.footnote)
                    .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                    .dbText()
            }
            .multilineTextAlignment(.leading)
            .frame(maxWidth: .infinity, alignment: .leading)
            if chevron {
                Image(systemName: "chevron.right")
                    .font(Theme.RX.Glyph.font(Theme.RX.Glyph.chevron, weight: .bold))
                    .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                    .accessibilityHidden(true)
            }
        }
        .padding(Theme.RX.Space.l)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(tone.opacity(0.13), in: RoundedRectangle(cornerRadius: Theme.RX.Radius.card, style: .continuous))
        .accessibilityElement(children: .combine)
    }

    /// The card surface with primary words and a secondary glyph.
    private var neutral: some View {
        content(foreground: Theme.RX.Palette.textPrimary.color, glyph: Theme.RX.Palette.textSecondary.color,
                disc: Theme.RX.Palette.raisedBackground.color)
            .background(
                Theme.RX.Palette.cardBackground.color,
                in: RoundedRectangle(cornerRadius: Theme.RX.Radius.card, style: .continuous))
            .accessibilityElement(children: .combine)
    }

    private func content(foreground: Color, glyph: Color, disc: Color) -> some View {
        HStack(spacing: Theme.RX.Space.m) {
            Image(systemName: systemImage)
                .font(Theme.RX.Glyph.font(Theme.RX.Glyph.action, weight: .bold))
                .foregroundStyle(glyph)
                .frame(width: Theme.RX.Metrics.glassButton, height: Theme.RX.Metrics.glassButton)
                .background(disc, in: Circle())
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Theme.RX.Space.xxs) {
                title
                    .rxFont(.headline)
                    .dbText()
                message
                    .rxFont(.footnote)
                    .dbText()
            }
            .multilineTextAlignment(.leading)
            // The words take the whole width left (a Spacer beside them shared it, and the title
            // broke after two words with room to spare).
            .frame(maxWidth: .infinity, alignment: .leading)
            if chevron {
                Image(systemName: "chevron.right")
                    .font(Theme.RX.Glyph.font(Theme.RX.Glyph.chevron, weight: .bold))
                    .accessibilityHidden(true)
            }
        }
        .foregroundStyle(foreground)
        .padding(Theme.RX.Space.l)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
