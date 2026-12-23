import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

/// The one paywall of Cléon Pro and Famille: the plan's name, the features it unlocks, the plans with
/// their App Store prices (the billed amount is the large one), then the main button with the
/// renewal terms, restore, terms and privacy under it. It offers only products above what the person
/// already owns (`CleonProduct.offered(above:)`); with nothing left to buy it says the plan is
/// already included. It never blocks security: only the feature it was opened for waits behind it.
///
/// Wide (iPad page sheet, Mac): the plan on the left, the prices on the right. Narrow, or an
/// accessibility text size: one column.
struct CleonPaywall: View {
    let request: PaywallRequest

    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var tier: PlanTier
    @State private var kind: CleonProduct.Kind = .annual
    /// The free trials StoreKit offers this person, by product (annual products only).
    @State private var trials: [CleonProduct: TrialOffer] = [:]
    /// The plan asked for is now owned: the buy button turns into a check for a moment, then the
    /// sheet closes, so the purchase visibly lands before the screen goes.
    @State private var unlocked = false
    /// "Signaler le problème" of the error card: the message form, preset to a bug.
    @State private var reportingProblem = false
    /// "Restaurer mes achats" is asking the App Store: a spinner beside it, the button off.
    @State private var restoring = false
    @State private var width: CGFloat = 0
    /// Bumped each time a buy, restore or retry ends in a failure, even the same one twice: the
    /// sheet scrolls the problem card into view and VoiceOver reads it. On a short screen the card
    /// sits under the plans, below the fold, so without this a failed tap shows nothing.
    @State private var failureShown = 0

    /// The scroll anchor of the problem card and of the restore outcome line.
    private static let outcomeAnchor = "pro.paywall.outcome"

    /// How long the check stays on the buy button before the sheet closes.
    private static let unlockedHold: Duration = .milliseconds(900)

    init(request: PaywallRequest) {
        self.request = request
        _tier = State(initialValue: (request.feature?.minimumTier ?? .pro) >= .family ? .family : .pro)
    }

    private var store: CleonStore { model.store }

    /// What the store lets this person buy: products above what they own. Soma One (bought here or
    /// in another app) already covers Pro, so only Famille is left then.
    private var offered: [CleonProduct] {
        let somaOne = store.somaOneOwned || model.somaOneAccount.grantsSomaOne
        return CleonProduct.offered(above: CleonProduct.offerFloor(owned: store.ownedProduct, somaOne: somaOne))
    }

    /// The plans with something to buy. Both while the person owns nothing; one once they own Pro.
    private var offeredTiers: [PlanTier] { [PlanTier.pro, .family].filter { t in offered.contains { $0.tier == t } } }

    /// The plan shown: the one asked for, or the other when the asked one has nothing left to sell.
    private var shownTier: PlanTier { offeredTiers.contains(tier) ? tier : (offeredTiers.first ?? tier) }

    /// The cards of the shown plan, annual first.
    private var cards: [CleonProduct] {
        [CleonProduct.Kind.annual, .monthly, .lifetime].map { Self.product(shownTier, $0) }.filter(offered.contains)
    }

    /// Everything the person could own is already theirs.
    private var alreadyIncluded: Bool { offered.isEmpty }

    private var selected: CleonProduct? {
        cards.first { $0.kind == kind } ?? cards.first
    }
    private var canBuy: Bool { selected.map { store.available.contains($0) && !store.purchasing } ?? false }

    /// The trial of the selected product, when StoreKit offers one.
    private var selectedTrial: TrialOffer? { selected.flatMap { trials[$0] } }

    /// A subscription renews by itself: buying a lifetime on top of it would keep billing.
    private var lifetimeOverSubscription: Bool {
        selected?.kind == .lifetime && CleonProduct.isManageable(store.ownedProduct, familyShared: store.familySharedBy)
    }

    /// A request for organisations: Business is sold to teams, never here.
    private var isBusiness: Bool { request.feature == .organizations }

    private var selling: Bool { !isBusiness && !alreadyIncluded }

    private var wide: Bool { width >= 700 && !typeSize.isAccessibilitySize }

    /// One column: the renewal terms stay on screen with the button, up to the text sizes that
    /// leave room for the plans above them.
    private var pinsLegal: Bool { !wide && typeSize <= .xLarge }

    var body: some View {
        NavigationStack {
            ScrollViewReader { proxy in
                ScrollView {
                    Group {
                        if wide {
                            HStack(alignment: .top, spacing: 48) {
                                planColumn.frame(maxWidth: .infinity, alignment: .leading)
                                offerColumn.frame(width: 360)
                            }
                            .frame(maxWidth: 860)
                        } else {
                            VStack(alignment: .leading, spacing: Theme.Space.xl) {
                                planColumn
                                offerColumn
                            }
                            .frame(maxWidth: 540)
                        }
                    }
                    .padding(.horizontal, 24)
                    .padding(.top, 8)
                    .padding(.bottom, 24)
                    .frame(maxWidth: .infinity)
                }
                .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width = $0 }
                // The bars are opaque and in the color of the page: no plan shows through the buy
                // button, and no seam between them and the page. The Mac keeps the system's hard edge.
                #if os(iOS)
                .scrollEdgeEffectHidden(true, for: .vertical)
                #else
                .scrollEdgeEffectStyle(.hard, for: .vertical)
                #endif
                .safeAreaBar(edge: .bottom, spacing: 0) { if selling { buyBar } }
                #if !os(macOS)
                // Fermer in a bar of its own, not the navigation bar: in the page sheet the
                // navigation bar, and its Fermer, went away as soon as the plans scrolled, leaving
                // no way out but the swipe down.
                .safeAreaBar(edge: .top, spacing: 0) {
                    HStack {
                        closeButton
                            .neutralGlass()
                            .tint(.primary)
                            .controlSize(.large)
                        Spacer(minLength: 0)
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 12)
                    .padding(.bottom, 8)
                    .modifier(PaywallPage())
                }
                #endif
                .onChange(of: failureShown) { _, _ in
                    reveal(with: proxy)
                    if let failure = store.lastError {
                        let (title, message, _) = Self.problemText(failure)
                        AccessibilityNotification.Announcement("\(title). \(message)").post()
                    }
                }
                .onChange(of: store.restoreOutcome) { _, new in
                    if new != nil { reveal(with: proxy) }
                }
            }
            #if os(macOS)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { closeButton.tint(.primary) }
            }
            #else
            .toolbar(.hidden, for: .navigationBar)
            .modifier(PaywallPage())
            #endif
        }
        #if os(macOS)
        .frame(minWidth: 760, idealWidth: 820, minHeight: 640, idealHeight: 700)
        #else
        .presentationSizing(.page)
        #endif
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("pro.paywall")
        .task(id: store.available) { await loadTrials() }
        .onChange(of: store.storeTier) { _, new in
            guard new >= (request.feature?.minimumTier ?? .pro), !unlocked else { return }
            withAnimation(reduceMotion ? .easeOut(duration: 0.2) : .spring(duration: 0.35, bounce: 0)) {
                unlocked = true
            }
            Task {
                try? await Task.sleep(for: Self.unlockedHold)
                dismiss()
            }
        }
        .animation(.easeOut(duration: 0.2), value: store.lastError)
        .animation(.easeOut(duration: 0.2), value: store.restoreOutcome)
        .animation(.easeOut(duration: 0.2), value: selected)
        // One haptic per outcome of a tap: the plan unlocked, or the store refused. A tick per plan
        // picked.
        .dbHaptic(trigger: unlocked) { _, now in now ? .success : nil }
        .dbHaptic(trigger: store.lastError) { _, new in new != nil ? .error : nil }
        .dbHaptic(.selection, trigger: selected)
        .sheet(isPresented: $reportingProblem) { FeatureRequestSheet(kind: .bug) }
    }

    private var closeButton: some View {
        Button("common.close") { dismiss() }
            .accessibilityIdentifier("pro.paywall.close")
    }

    // MARK: - Columns

    /// The plan's name and the features it unlocks.
    private var planColumn: some View {
        VStack(alignment: .leading, spacing: Theme.Space.l) {
            header
            if !isBusiness { benefits }
        }
    }

    /// What to buy, or why there is nothing to buy here.
    @ViewBuilder private var offerColumn: some View {
        VStack(alignment: .leading, spacing: 16) {
            if isBusiness {
                // Organisations are not sold in the app: one line on how a team gets in.
                Text("pro.paywall.business.line")
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("pro.paywall.business.line")
                // Never a way out to buy in a store build (guideline 3.1.1, no steering), and the
                // page is not published yet. Builds from source keep the link.
                if !CleonProduct.isStoreBuild {
                    Link("pro.paywall.team", destination: CleonLinks.team)
                        .font(.headline)
                        .accessibilityIdentifier("pro.paywall.team")
                }
            } else if alreadyIncluded {
                includedState
                links
            } else {
                planPicker
                VStack(spacing: 10) {
                    ForEach(cards, id: \.self) { card($0) }
                }
                if lifetimeOverSubscription { renewalNote }
                if store.awaitingApproval {
                    note("pro.paywall.pending", id: "pro.paywall.pending")
                }
                // One message for one fact: a store that did not answer says so once, in the error.
                if store.available.isEmpty, store.lastError != .storeUnreachable {
                    note("pro.paywall.unavailable", id: "pro.paywall.unavailable")
                }
            }
            if let failure = store.lastError {
                problemCard(failure)
                    .transition(.opacity)
                    .id(Self.outcomeAnchor)
            } else if let outcome = store.restoreOutcome, !unlocked {
                restoreLine(outcome)
                    .transition(.opacity)
                    .id(Self.outcomeAnchor)
            }
            // At the accessibility sizes the bar is the button alone: the rest took the whole screen.
            if selling, typeSize.isAccessibilitySize { trialNote }
            if selling, !pinsLegal { legal }
            if selling, typeSize.isAccessibilitySize { links }
        }
    }

    private var legal: some View {
        Text("pro.paywall.legal")
            .font(.caption2)
            .foregroundStyle(.secondaryInk)
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityIdentifier("pro.paywall.legal")
    }

    // MARK: - Sections

    private var header: some View {
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            Text(shownTier == .family && !isBusiness
                ? LocalizedStringKey("pro.paywall.title.family") : LocalizedStringKey("pro.paywall.title"))
                .font(.largeTitle.bold())
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityAddTraits(.isHeader)
                .accessibilityIdentifier("pro.paywall.headline")
            if let contextLine {
                Text(contextLine)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("pro.paywall.context")
            }
        }
    }

    /// Why the paywall opened: the locked feature. Nil when the person opened it themselves.
    private var contextLine: String? {
        if isBusiness { return String(localized: "pro.paywall.context.business") }
        guard let feature = request.feature else { return nil }
        if feature.minimumTier >= .family { return String(localized: "pro.paywall.context.family") }
        return String(localized: "pro.paywall.context.feature \(feature.paywallName)")
    }

    /// The benefit the context line already names.
    private var namedBenefit: PaywallBenefit? {
        switch request.feature {
        case .travelMode: .travelMode
        case .attachments: .attachments
        default: nil
        }
    }

    private var benefits: some View {
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            // The feature the paywall opened for is in the line above: not said twice.
            ForEach(PaywallBenefit.list(for: shownTier).filter { $0 != namedBenefit }, id: \.self) { benefit in
                Text(benefit.title)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("pro.paywall.benefit.\(benefit)")
            }
        }
    }

    /// Everything that could be sold is owned: nothing to buy, the subscription to manage if there is one.
    private var includedState: some View {
        VStack(alignment: .leading, spacing: Theme.Space.m) {
            Text("pro.paywall.included")
                .font(.headline)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("pro.paywall.included")
            if CleonProduct.isManageable(store.ownedProduct, familyShared: store.familySharedBy) {
                ManageSubscriptionButton { Text("pro.settings.manage") }
                    .accessibilityIdentifier("pro.paywall.manage")
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    /// Under a lifetime card while a subscription is live: the subscription keeps renewing.
    private var renewalNote: some View {
        VStack(alignment: .leading, spacing: 6) {
            note("pro.paywall.lifetime.renewing", id: "pro.paywall.renewing")
            ManageSubscriptionButton { Text("pro.settings.manage").font(.subheadline.weight(.semibold)) }
                .accessibilityIdentifier("pro.paywall.manage")
        }
    }

    private func note(_ key: LocalizedStringKey, id: String) -> some View {
        Text(key)
            .font(.subheadline)
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityIdentifier(id)
    }

    @ViewBuilder private var planPicker: some View {
        if offeredTiers.count > 1 {
            Picker("pro.paywall.plan.label", selection: $tier) {
                Text("pro.paywall.plan.pro").tag(PlanTier.pro)
                Text("pro.paywall.plan.family").tag(PlanTier.family)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .accessibilityIdentifier("pro.paywall.plan")
        }
    }

    /// One plan: its name on the left, the billed amount and its period on the right. Prices come from the App Store only; until it answers they are
    /// placeholders and the button stays off.
    private func card(_ product: CleonProduct) -> some View {
        let isSelected = product == selected
        let shape = RoundedRectangle(cornerRadius: Theme.RX.Radius.card, style: .continuous)
        return Button {
            kind = product.kind
        } label: {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .center, spacing: Theme.Space.s) {
                    cardName(product)
                    Spacer(minLength: 0)
                    cardPrice(product)
                }
                VStack(alignment: .leading, spacing: Theme.Space.s) {
                    cardName(product)
                    cardPrice(product)
                }
            }
            .padding(.horizontal, Theme.Space.l)
            .padding(.vertical, Theme.Space.m)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Self.cardFill, in: shape)
            .overlay(shape.strokeBorder(isSelected ? Theme.controlTint : .clear, lineWidth: 2))
            .contentShape(shape)
        }
        .buttonStyle(PaywallCardButtonStyle())
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
        .accessibilityIdentifier("pro.paywall.card.\(Self.slug(product.kind))")
    }

    /// White on the grouped page of the iPhone, as every card of the app; the Mac window is white.
    private static var cardFill: AnyShapeStyle {
        #if os(iOS)
        AnyShapeStyle(Theme.card)
        #else
        AnyShapeStyle(.fill.quaternary)
        #endif
    }

    private func cardName(_ product: CleonProduct) -> some View {
        VStack(alignment: .leading, spacing: Theme.Space.xxs) {
            HStack(alignment: .firstTextBaseline, spacing: Theme.Space.s) {
                Text(title(of: product)).font(.headline)
                if product.kind == .annual, let percent = savingPercent {
                    Text("pro.paywall.saving \(percent)").font(.subheadline)
                }
            }
            if let monthly = store.monthlyEquivalent(product) {
                Text("pro.paywall.monthlyEquivalent \(monthly)")
                    .font(.subheadline)
                    .foregroundStyle(.secondaryInk)
            }
        }
    }

    /// The large figure is what the App Store bills, with its period.
    @ViewBuilder private func cardPrice(_ product: CleonProduct) -> some View {
        let price = store.displayPrice(product)
        let figure = HStack(alignment: .firstTextBaseline, spacing: Theme.Space.xs) {
            Text(verbatim: price ?? Self.placeholderPrice).font(.title3.weight(.semibold).monospacedDigit())
            Text(Self.period(product.kind)).font(.subheadline)
        }
        if price != nil {
            figure
        } else {
            figure
                .redacted(reason: .placeholder)
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(Text("pro.paywall.price.loading"))
        }
    }

    private static func period(_ kind: CleonProduct.Kind) -> LocalizedStringKey {
        switch kind {
        case .annual: "pro.paywall.perYear.short"
        case .monthly: "pro.paywall.perMonth.short"
        case .lifetime: "pro.paywall.once.short"
        }
    }

    /// Only the shape of a price for the placeholder: never read, never a real amount.
    private static let placeholderPrice = "0000,00"

    /// When the free trial ends and what is billed then.
    @ViewBuilder private var trialNote: some View {
        if let selected, let trial = selectedTrial, let price = store.displayPrice(selected) {
            Text("pro.paywall.trial.note \(trial.ends.formatted(.dateTime.day().month(.wide))) \(price)")
                .font(.subheadline)
                .multilineTextAlignment(typeSize.isAccessibilitySize ? .leading : .center)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("pro.paywall.trial.note")
        }
    }

    private var buyBar: some View {
        VStack(spacing: Theme.Space.s) {
            if !typeSize.isAccessibilitySize { trialNote }
            Button {
                if let selected { Task { await run { await store.buy(selected) } } }
            } label: {
                ZStack {
                    if unlocked {
                        // The button morphs into a check: the purchase landed.
                        Label("pro.paywall.unlocked", systemImage: "checkmark")
                            .transition(.opacity)
                    } else {
                        HStack(spacing: 8) {
                            if store.purchasing { ProgressView().controlSize(.small).tint(Theme.RX.Palette.onAccent.color) }
                            Text(ctaTitle)
                        }
                        .transition(.opacity)
                    }
                }
                .font(.headline)
                .frame(maxWidth: .infinity, minHeight: Theme.RX.Metrics.minTapTarget)
            }
            .mainActionStyle()
            .buttonBorderShape(.capsule)
            .disabled(!canBuy && !unlocked)
            .allowsHitTesting(!unlocked)
            .accessibilityIdentifier("pro.paywall.buy")
            if pinsLegal { legal }
            if !typeSize.isAccessibilitySize { links }
        }
        .frame(maxWidth: 420)
        .padding(.horizontal, 24)
        .padding(.top, 12)
        .padding(.bottom, 8)
        .frame(maxWidth: .infinity)
        .modifier(PaywallPage())
    }

    /// Restore, terms and privacy, one quiet line of three columns; stacked at the accessibility sizes.
    private var links: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(spacing: 0)) : AnyLayout(HStackLayout(spacing: Theme.Space.s))
        return layout {
            Button {
                Task {
                    restoring = true
                    await run { await store.restore() }
                    restoring = false
                }
            } label: {
                HStack(spacing: Theme.Space.xs) {
                    Text("pro.paywall.restore")
                    if restoring { ProgressView().controlSize(.mini) }
                }
                .modifier(LinkTarget())
            }
            .disabled(store.purchasing || restoring)
            .accessibilityIdentifier("pro.paywall.restore")
            Link(destination: CleonLinks.terms) { Text("pro.paywall.terms").modifier(LinkTarget()) }
                .accessibilityIdentifier("pro.paywall.terms")
            Link(destination: CleonLinks.privacy) { Text("pro.paywall.privacy").modifier(LinkTarget()) }
                .accessibilityIdentifier("pro.paywall.privacy")
        }
        .buttonStyle(.borderless)
        .font(.footnote)
        .foregroundStyle(.secondaryInk)
        .tint(Color.secondaryInk)
    }

    /// A third of the line, at the height of a finger.
    private struct LinkTarget: ViewModifier {
        func body(content: Content) -> some View {
            content
                .multilineTextAlignment(.center)
                .frame(maxWidth: .infinity, minHeight: Platform.isMac ? 28 : 44)
                .contentShape(.rect)
        }
    }

    // MARK: - Values

    private var ctaTitle: LocalizedStringKey {
        guard let selected else { return "pro.paywall.cta.buy" }
        if selected.kind == .lifetime { return "pro.paywall.cta.lifetime" }
        if trials[selected] != nil { return "pro.paywall.cta.trial" }
        return "pro.paywall.cta.buy"
    }

    private func title(of product: CleonProduct) -> LocalizedStringKey {
        switch product.kind {
        case .annual: "pro.paywall.annual"
        case .monthly: "pro.paywall.monthly"
        case .lifetime: "pro.paywall.lifetime"
        }
    }

    /// `(1 - annual / (monthly * 12)) * 100`, rounded down, from the store's prices; nil when it is
    /// not a saving or the store has not answered.
    private var savingPercent: Int? {
        guard let monthly = store.priceValue(Self.product(shownTier, .monthly)),
            let annual = store.priceValue(Self.product(shownTier, .annual)), monthly > 0
        else { return nil }
        let value = (1 - annual / (monthly * 12)) * 100
        let percent = Int(truncating: NSDecimalNumber(decimal: value).rounding(accordingToBehavior: Self.roundDown))
        return percent > 0 ? percent : nil
    }

    private static let roundDown = NSDecimalNumberHandler(
        roundingMode: .down, scale: 0, raiseOnExactness: false, raiseOnOverflow: false,
        raiseOnUnderflow: false, raiseOnDivideByZero: false)

    private func loadTrials() async {
        var offers: [CleonProduct: TrialOffer] = [:]
        for product in store.available where product.hasTrial {
            if let offer = await store.trial(product) { offers[product] = offer }
        }
        trials = offers
    }

    private static func product(_ tier: PlanTier, _ kind: CleonProduct.Kind) -> CleonProduct {
        CleonProduct.allCases.first { $0.tier == tier && $0.kind == kind } ?? .proAnnual
    }

    /// A failure says what happened, what to check, and offers Réessayer (the same action again)
    /// and "Signaler le problème".
    private func problemCard(_ failure: CleonStore.Failure) -> some View {
        let (title, message, symbol) = Self.problemText(failure)
        return ProblemCard(
            title: title, message: message, systemImage: symbol,
            tone: failure == .storeUnreachable ? .warning : .error, identifier: "pro.paywall.error",
            retry: { retry(failure) }, support: { reportingProblem = true })
    }

    /// The title, message and symbol of a failure, shared by the card and the VoiceOver announcement.
    private static func problemText(_ failure: CleonStore.Failure) -> (String, String, String) {
        switch failure {
        case .purchase:
            (String(localized: "pro.paywall.problem.purchase.title"), String(localized: "pro.paywall.problem.purchase.message"),
             "creditcard.trianglebadge.exclamationmark")
        case .restore:
            (String(localized: "pro.paywall.problem.restore.title"), String(localized: "pro.paywall.problem.restore.message"),
             "arrow.clockwise")
        case .verification:
            (String(localized: "pro.paywall.problem.verification.title"), String(localized: "pro.paywall.problem.verification.message"),
             "checkmark.seal")
        case .storeUnreachable:
            (String(localized: "pro.paywall.problem.store.title"), String(localized: "pro.paywall.problem.store.message"),
             "wifi.slash")
        }
    }

    private func retry(_ failure: CleonStore.Failure) {
        Task {
            await run {
                switch failure {
                case .purchase: if let selected { await store.buy(selected) }
                case .restore, .verification: await store.restore()
                case .storeUnreachable: await store.reloadProducts()
                }
            }
        }
    }

    /// Scrolls the outcome (problem card or restore line) into view, once it is laid out.
    private func reveal(with proxy: ScrollViewProxy) {
        Task {
            try? await Task.sleep(for: .milliseconds(60))
            withAnimation(reduceMotion ? nil : .easeOut(duration: 0.3)) {
                proxy.scrollTo(Self.outcomeAnchor, anchor: .center)
            }
        }
    }

    /// Runs a store action, then brings its failure, if any, into view.
    private func run(_ action: () async -> Void) async {
        await action()
        if store.lastError != nil { failureShown += 1 }
    }

    /// After "Restaurer mes achats": restored (the sheet closes on its own when it unlocks the
    /// plan asked for), or nothing on this Apple account, said plainly.
    private func restoreLine(_ outcome: CleonStore.RestoreOutcome) -> some View {
        note(
            outcome == .restored ? "pro.paywall.restore.done" : "pro.paywall.restore.nothing",
            id: "pro.paywall.restoreOutcome")
    }

    private static func slug(_ kind: CleonProduct.Kind) -> String {
        switch kind {
        case .monthly: "monthly"
        case .annual: "annual"
        case .lifetime: "lifetime"
        }
    }
}

/// The one background of the offer on iPhone and iPad: the page and its two bars.
private struct PaywallPage: ViewModifier {
    func body(content: Content) -> some View {
        #if os(iOS)
        content.background(Theme.page.ignoresSafeArea())
        #else
        content
        #endif
    }
}

/// A plan card settles a little under the finger.
private struct PaywallCardButtonStyle: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed && !reduceMotion ? 0.97 : 1)
            .opacity(configuration.isPressed && reduceMotion ? 0.82 : 1)
            .animation(.easeOut(duration: 0.15), value: configuration.isPressed)
    }
}
