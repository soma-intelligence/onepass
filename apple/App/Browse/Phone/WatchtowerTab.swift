#if os(iOS)
import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

/// Watchtower on iPhone: the score, then one row per check that flagged something, which pushes the
/// flagged items, what was not checked, and the breach setting. Everything comes from the core's
/// report (`WatchtowerModel`); nothing is shown before it.
struct WatchtowerTab: View {
    @Environment(AppModel.self) private var model
    @Environment(\.horizontalSizeClass) private var sizeClass
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    /// A tap on the selected Watchtower tab at its root scrolls the page back to its top.
    @Environment(\.phoneTabScrollToTop) private var scrollToTop
    /// Pushed from Accueil (zoom out of the score): a back button in place of the root's bar items.
    @Environment(\.watchtowerPushed) private var pushed
    @State private var position = ScrollPosition(edge: .top)

    @AppStorage(RXDesign.storageKey, store: AppModel.browseDefaults) private var rxDesign = RXDesign.launchDefault

    private var watchtower: WatchtowerModel { model.watchtower }

    /// Captures: `-OnePassDemoScroll bottom` starts Watchtower at its end. Debug builds only.
    private static var demoBottom: Bool {
        #if DEBUG
        UserDefaults.standard.string(forKey: "OnePassDemoScroll") == "bottom"
        #else
        false
        #endif
    }

    var body: some View {
        // No item, no score: a perfect figure on an empty vault says nothing true.
        let score = model.session.summaries.isEmpty ? nil : watchtower.report.map { Int($0.score) }
        ScrollView {
            if rxDesign {
                // The run animates inside (gauge, scan card), not the whole page. On a
                // regular width (iPad, unfolded) the column keeps a readable measure.
                RXWatchtowerContent(score: score, scanCard: scanCard)
                    .frame(maxWidth: Self.readableWidth)
                    .frame(maxWidth: .infinity)
                    .padding(.horizontal, Theme.Space.gutter(regularWidth: sizeClass == .regular))
                    .padding(.bottom, Theme.Space.xl)
            } else {
                classicContent(score: score)
            }
        }
        .defaultScrollAnchor(Self.demoBottom ? .bottom : .top)
        .scrollPosition($position)
        .onChange(of: scrollToTop) {
            withDBAnimation(.smooth, reduceMotion: reduceMotion) { position.scrollTo(edge: .top) }
        }
        .background {
            if !rxDesign { PhoneBackground() }
        }
        .rxPlainPage(rxDesign)
        // Always titled: without one VoiceOver reads the bar's class name, and the back button of
        // the lists pushed from here has nothing to say.
        .navigationTitle("Watchtower")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if !pushed { PhoneRootToolbar() }
            if rxDesign, pushed {
                // The page draws its own large title: the bar's stays out of sight.
                ToolbarItem(placement: .principal) { Color.clear.accessibilityHidden(true) }
                    .sharedBackgroundVisibility(.hidden)
            }
        }
        // RX at the tab's root: no navigation bar. A new item is Accueil's quick action and the
        // account menu sits in the page header. Pushed from Accueil the bar shows, empty but for
        // the back button over the art, so the zoomed page has a way back besides the swipe.
        .toolbar(rxDesign && !pushed ? .hidden : .automatic, for: .navigationBar)
        .vaultRefresh { await watchtower.refreshAndWait(model.session) }
        .task(id: model.session.summariesRevision) {
            watchtower.refreshIfNeeded(model.session)
            _ = try? await model.session.seenByFormerMemberItems()
        }
        // Here, not on the recovery phrase card: a card that is not shown never runs its task.
        .task { await model.prepareCryptoWatch() }
        .onChange(of: watchtower.checkBreaches) { watchtower.refreshIfNeeded(model.session) }
        .onChange(of: watchtower.checkTransport) { watchtower.refreshIfNeeded(model.session) }
        .onChange(of: model.session.hiddenVaultIDs) { watchtower.refreshIfNeeded(model.session) }
        .accessibilityIdentifier("page.watchtower")
    }

    /// The classic layout (the RX look off).
    private func classicContent(score: Int?) -> some View {
        VStack(alignment: .leading, spacing: Theme.Space.l) {
            VStack(spacing: Theme.Space.l) {
                WatchtowerScore(score: score)
                    .padding(.top, Theme.Space.xs)
                if let score {
                    ShareLink(item: String(localized: "browse.myOnepassSecurityScore \(score)")) {
                        Label("browse.shareMyScore", systemImage: "square.and.arrow.up")
                            .font(.subheadline.weight(.semibold))
                            .frame(minHeight: 30)
                    }
                    .neutralGlass()
                    .accessibilityIdentifier("watchtower.share")
                }
            }
            .frame(maxWidth: .infinity)
            if case .failed = watchtower.phase {
                Label(WatchtowerModel.failureMessage, systemImage: "exclamationmark.triangle.fill")
                    .font(.footnote)
                    .foregroundStyle(Theme.RX.Palette.warning.color)
            }
            scanCard
            if let report = watchtower.report {
                CryptoPhraseAlertCard()
                let flagged = WatchtowerCard.all.filter { $0.isFlagged(in: report) }
                ForEach(flagged.filter(\.isAlert) + flagged.filter { !$0.isAlert }) { card in
                    PhoneWatchtowerCard(card: card, ids: card.itemIDs(in: report))
                }
                let seen = model.seenByFormerMemberIDs
                if !seen.isEmpty {
                    PhoneWatchtowerCard(card: .seenByFormerMember, ids: seen)
                }
                // Passkeys a 1PUX import left behind, until each one is recreated (hidden at zero).
                PasskeyMigrationEntry(boxed: true)
                SkippedChecksCard(report: report, saysBreaches: false)
            }
            PrivacyEntryCard()
            BreachSettingCard()
        }
        .padding(.horizontal, Theme.Space.gutter(regularWidth: sizeClass == .regular))
        .padding(.bottom, Theme.Space.xl)
        .animation(Motion.fade, value: watchtower.isRunning)
    }

    /// The widest the RX column grows on a regular width (iPad, unfolded): a readable measure.
    /// No RX token holds it yet.
    private static let readableWidth: CGFloat = 640

    /// While the breaches are checked: how far the requests went. The analysis itself is local and
    /// keeps the last report on screen.
    @ViewBuilder private var scanCard: some View {
        if case .checkingBreaches(let done, let total) = watchtower.phase {
            ScanProgressBar(
                title: Text("browse.checkingForBreaches"), detail: Text("app.of \(done) \(total)"), done: done,
                total: total)
                .padding(Theme.Space.l)
                .phoneCard()
                // Leaves at once: fading out, it showed under the tiles that move up into its place.
                .transition(.asymmetric(insertion: .opacity, removal: .identity))
                .accessibilityIdentifier("watchtower.scan")
        }
    }
}

/// The score. A tap opens how it is counted.
struct WatchtowerScore: View {
    @Environment(AppModel.self) private var model
    @State private var showsFormula = false
    let score: Int?

    var body: some View {
        if score == nil {
            PhoneScoreGauge(score: nil)
        } else {
            Button { showsFormula = true } label: { PhoneScoreGauge(score: score) }
                .buttonStyle(PressableButtonStyle())
                .accessibilityHint(Text("watchtower.formula.hint.a11y"))
                .accessibilityIdentifier("watchtower.formula")
                .sheet(isPresented: $showsFormula) {
                    if let report = model.watchtower.report { ScoreFormulaSheet(report: report) }
                }
        }
    }
}

/// The score on a three-quarter dial: a track, the filled arc, the figure in the middle. It grows with
/// the figure up to `maxSide`, then the figure shrinks to fit.
private struct PhoneScoreGauge: View {
    let score: Int?
    nonisolated private static let sweep = 270.0
    private static let side: CGFloat = 210
    private static let maxSide: CGFloat = 320
    private static let stroke = StrokeStyle(lineWidth: 14, lineCap: .round)

    @ScaledMetric(relativeTo: .largeTitle) private var digits = Theme.RX.Typography.display.spec.size

    var body: some View {
        let side = min(Self.side * digits / Theme.RX.Typography.display.spec.size, Self.maxSide)
        ZStack {
            Dial(fraction: 1)
                .stroke(Color.primary.opacity(0.10), style: Self.stroke)
            if let score {
                Dial(fraction: Double(score) / 100)
                    .stroke(Theme.RX.Palette.accentText.color, style: Self.stroke)
            }
            Text(verbatim: score.map { "\($0)/100" } ?? "–")
                .font(Theme.RX.Typography.display.font(size: digits))
                .foregroundStyle(Theme.RX.Palette.textPrimary.color)
                .monospacedDigit()
                .lineLimit(1)
                .minimumScaleFactor(0.5)
                // Inside the arc, so the figure never touches it.
                .frame(maxWidth: side * 0.66)
        }
        // A square no wider than the screen allows.
        .aspectRatio(1, contentMode: .fit)
        .frame(maxWidth: side, maxHeight: side)
        .contentShape(Circle())
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("browse.securityScore"))
        .accessibilityValue(score.map { Text(verbatim: "\($0)/100") } ?? Text("browse.analyzing"))
    }

    /// The arc, opening at the bottom, filled clockwise from the lower left by `fraction`.
    private struct Dial: Shape {
        let fraction: Double

        func path(in rect: CGRect) -> Path {
            let radius = min(rect.width, rect.height) / 2 - 7
            var path = Path()
            path.addArc(
                center: CGPoint(x: rect.midX, y: rect.midY), radius: radius, startAngle: .degrees(135),
                endAngle: .degrees(135 + PhoneScoreGauge.sweep * min(max(fraction, 0), 1)), clockwise: false)
            return path
        }
    }
}

/// One check that flagged items, in the classic look: its title, what an alert asks for, and the count.
/// The row pushes the flagged items.
private struct PhoneWatchtowerCard: View {
    let card: WatchtowerCard
    let ids: Set<String>

    var body: some View {
        NavigationLink(value: PhoneRoute.watchtower(title: card.title, itemIDs: ids, check: card.siteCheck)) {
            HStack(spacing: Theme.Space.m) {
                VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                    Text(card.title).font(.headline).foregroundStyle(.primary)
                    if card.isAlert {
                        RXWatchtowerText.advice(card).font(.subheadline).foregroundStyle(.secondaryInk)
                    }
                }
                .multilineTextAlignment(.leading)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                Text(ids.count, format: .number)
                    .font(.headline)
                    .monospacedDigit()
                    .foregroundStyle(.primary)
                RXChevron()
            }
            .padding(Theme.Space.l)
            .phoneCard()
            .contentShape(.rect(cornerRadius: PhoneCard.radius))
        }
        .buttonStyle(PressableButtonStyle())
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("watchtower.show.\(card.id)")
    }
}

/// The items a Watchtower card flagged, pushed from the Watchtower tab.
struct WatchtowerItemsList: View {
    @Environment(AppModel.self) private var model
    let title: String
    let itemIDs: Set<String>
    /// The card's site check: its rows carry the setup button (`WatchtowerSetupRow`).
    let check: String?

    var body: some View {
        let items = model.session.items(filter: .all, query: "", sort: .title).filter { itemIDs.contains($0.id) }
        let showVault = model.session.vaults.count > 1
        List {
            ForEach(items, id: \.id) { summary in
                WatchtowerSetupRow(itemID: summary.id, check: check) {
                    PhoneItemLink(ref: ItemRef(vaultID: summary.vaultId, itemID: summary.id)) {
                        RXListRow(
                            summary: summary, value: nil,
                            vaultName: showVault ? model.session.allVaults.first { $0.id == summary.vaultId }?.meta.name : nil)
                    }
                }
                // The row has its own margins; the list keeps the chevron's.
                .listRowInsets(EdgeInsets(top: 0, leading: 0, bottom: 0, trailing: Theme.Space.l))
                .itemZoomSource(ItemRef(vaultID: summary.vaultId, itemID: summary.id))
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(PhoneBackground())
        .overlay {
            if items.isEmpty {
                ContentUnavailableView("browse.nothingToReport", systemImage: "checkmark.shield")
            }
        }
        .navigationTitle(title)
        // Inline: the finding titles are long, a large title cut them ("Comptes de connexio...",
        // jank audit J15).
        .navigationBarTitleDisplayMode(.inline)
    }
}
#endif
