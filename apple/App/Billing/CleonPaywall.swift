import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

/// The one paywall of Cléon Pro and Famille, after the onboarding mock v4 (screen 8): the plan's
/// name, one promise (or the trial and its timeline when StoreKit offers one), four things Cléon
/// really does, the plans with their App Store prices, then a single ink button with restore, terms
/// and privacy under it. It offers only products above what the person already owns
/// (`CleonProduct.offered(above:)`); with nothing left to buy it says the plan is already included.
/// It never blocks security: only the feature it was opened for waits behind it.
///
/// Wide (iPad page sheet, Mac): the promise and the benefits on the left, the plans on the right.
/// Narrow, or an accessibility text size: one column.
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

    /// The trial the headline speaks of: the selected one, else the plan's annual one.
    private var headlineTrial: TrialOffer? { selectedTrial ?? trials[Self.product(shownTier, .annual)] }

    /// A subscription renews by itself: buying a lifetime on top of it would keep billing.
    private var lifetimeOverSubscription: Bool {
        selected?.kind == .lifetime && CleonProduct.isManageable(store.ownedProduct, familyShared: store.familySharedBy)
    }

    /// A request for organisations: Business is sold to teams, never here.
    private var isBusiness: Bool { request.feature == .organizations }

    private var selling: Bool { !isBusiness && !alreadyIncluded }

    private var wide: Bool { width >= 700 && !typeSize.isAccessibilitySize }

    var body: some View {
        NavigationStack {
            ScrollViewReader { proxy in
                ScrollView {
                    Group {
                        if wide {
                            HStack(alignment: .top, spacing: 48) {
                                promiseColumn.frame(maxWidth: .infinity, alignment: .leading)
                                offerColumn.frame(width: 360)
                            }
                            .frame(maxWidth: 860)
                        } else {
                            VStack(alignment: .leading, spacing: 28) {
                                promiseColumn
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
                .scrollEdgeEffectStyle(.hard, for: .vertical)
                // A bar, not an inset: the scroll edge effect only fades content under a safe area bar;
                // under a plain inset the plans and benefits showed through the buy button. Hard, so
                // the trial note and Fermer never sit on a line of text.
                .safeAreaBar(edge: .bottom, spacing: 0) { if selling { buyBar } }
                #if !os(macOS)
                // Fermer in a bar of its own, not the navigation bar: in the page sheet the
                // navigation bar, and its Fermer, went away as soon as the plans scrolled, leaving
                // no way out but the swipe down.
                .safeAreaBar(edge: .top, spacing: 0) {
                    HStack {
                        closeButton
                            .buttonStyle(.glass)
                            .controlSize(.large)
                        Spacer(minLength: 0)
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 12)
                    .padding(.bottom, 8)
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
                ToolbarItem(placement: .cancellationAction) { closeButton }
            }
            #else
            .toolbar(.hidden, for: .navigationBar)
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
            withAnimation(reduceMotion ? .easeOut(duration: 0.2) : .spring(duration: 0.35, bounce: 0.2)) {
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

    /// The plan's name, the promise, the trial timeline when there is one, the benefits.
    private var promiseColumn: some View {
        VStack(alignment: .leading, spacing: 24) {
            header
            if selling, let trial = headlineTrial { TrialTimeline(trial: trial) }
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
            if selling {
                Text("pro.paywall.legal")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 4)
                    .accessibilityIdentifier("pro.paywall.legal")
            }
        }
    }

    // MARK: - Sections

    private var header: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                AppGlyph(size: 26)
                    .accessibilityHidden(true)
                Text(shownTier == .family && !isBusiness
                    ? LocalizedStringKey("pro.paywall.title.family") : LocalizedStringKey("pro.paywall.title"))
                    .font(.headline)
            }
            Group {
                if selling, let trial = headlineTrial {
                    Text("pro.paywall.trial.headline \(trial.days)")
                } else {
                    Text("pro.paywall.headline")
                }
            }
            .font(.largeTitle.bold())
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityAddTraits(.isHeader)
            .accessibilityIdentifier("pro.paywall.headline")
            Text(contextLine)
                .font(.body)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("pro.paywall.context")
        }
    }

    private var contextLine: String {
        if isBusiness { return String(localized: "pro.paywall.context.business") }
        guard let feature = request.feature else { return String(localized: "pro.paywall.context.default") }
        if feature.minimumTier >= .family { return String(localized: "pro.paywall.context.family") }
        return String(localized: "pro.paywall.context.feature \(feature.paywallName)")
    }

    private var benefits: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(PaywallBenefit.list(for: shownTier), id: \.self) { benefit in
                Divider()
                PaywallBenefitRow(benefit: benefit)
                    .padding(.vertical, 14)
            }
            Divider()
        }
    }

    /// Everything that could be sold is owned: nothing to buy, the subscription to manage if there is one.
    private var includedState: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label {
                Text("pro.paywall.included")
                    .font(.headline)
                    .fixedSize(horizontal: false, vertical: true)
            } icon: {
                Image(systemName: "checkmark.seal.fill")
                    .foregroundStyle(.tint)
            }
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("pro.paywall.included")
            if CleonProduct.isManageable(store.ownedProduct, familyShared: store.familySharedBy) {
                ManageSubscriptionButton { Text("pro.settings.manage") }
                    .accessibilityIdentifier("pro.paywall.manage")
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.fill.quaternary, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
    }

    /// Under a lifetime card while a subscription is live: the subscription keeps renewing.
    private var renewalNote: some View {
        VStack(alignment: .leading, spacing: 6) {
            note("pro.paywall.lifetime.renewing", id: "pro.paywall.renewing")
            ManageSubscriptionButton { Text("pro.settings.manage").font(.footnote.weight(.semibold)) }
                .accessibilityIdentifier("pro.paywall.manage")
        }
    }

    private func note(_ key: LocalizedStringKey, id: String) -> some View {
        Text(key)
            .font(.footnote)
            .foregroundStyle(.secondary)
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

    /// One plan, as in the mock: its name and what it costs on the left, the price per month (or
    /// once) large on the right. Prices come from the App Store only; until it answers they are
    /// placeholders and the button stays off.
    private func card(_ product: CleonProduct) -> some View {
        let isSelected = product == selected
        let shape = RoundedRectangle(cornerRadius: 18, style: .continuous)
        return Button {
            kind = product.kind
        } label: {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .center, spacing: 12) {
                    cardName(product)
                    Spacer(minLength: 8)
                    cardPrice(product, alignment: .trailing)
                }
                VStack(alignment: .leading, spacing: 8) {
                    cardName(product)
                    cardPrice(product, alignment: .leading)
                }
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.fill.quaternary, in: shape)
            .overlay(shape.strokeBorder(isSelected ? Color.primary : .clear, lineWidth: 2))
            .contentShape(shape)
        }
        .buttonStyle(PaywallCardButtonStyle())
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
        .accessibilityIdentifier("pro.paywall.card.\(Self.slug(product.kind))")
    }

    private func cardName(_ product: CleonProduct) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 8) {
                Text(title(of: product)).font(.headline)
                if product.kind == .annual, let percent = savingPercent {
                    Text("pro.paywall.saving \(percent)")
                        .font(.caption.weight(.bold))
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .foregroundStyle(.background)
                        .background(.primary, in: Capsule())
                }
            }
            detailLine(product)
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder private func detailLine(_ product: CleonProduct) -> some View {
        switch product.kind {
        case .annual:
            if let price = store.displayPrice(product) {
                Text("pro.paywall.perYear \(price)")
            } else {
                Text(verbatim: Self.placeholderPrice)
                    .redacted(reason: .placeholder)
                    .accessibilityHidden(true)
            }
        case .monthly: Text("pro.paywall.monthly.detail")
        case .lifetime: Text("pro.paywall.lifetime.detail")
        }
    }

    /// The large figure: per month for annual and monthly, the whole price for lifetime.
    @ViewBuilder private func cardPrice(_ product: CleonProduct, alignment: HorizontalAlignment) -> some View {
        let figure = product.kind == .annual ? store.monthlyEquivalent(product) : store.displayPrice(product)
        let unit: LocalizedStringKey = product.kind == .lifetime ? "pro.paywall.once.short" : "pro.paywall.perMonth.short"
        if let figure {
            VStack(alignment: alignment, spacing: 1) {
                Text(figure).font(.headline.monospacedDigit())
                Text(unit).font(.footnote).foregroundStyle(.secondary)
            }
        } else {
            VStack(alignment: alignment, spacing: 1) {
                Text(verbatim: Self.placeholderPrice).font(.headline.monospacedDigit())
                Text(unit).font(.footnote).foregroundStyle(.secondary)
            }
            .redacted(reason: .placeholder)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(Text("pro.paywall.price.loading"))
        }
    }

    /// Only the shape of a price for the placeholder: never read, never a real amount.
    private static let placeholderPrice = "0000,00"

    private var buyBar: some View {
        VStack(spacing: 12) {
            if let selected, let trial = selectedTrial, let price = store.displayPrice(selected) {
                Text("pro.paywall.trial.note \(trial.ends.formatted(.dateTime.day().month(.wide))) \(price)")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("pro.paywall.trial.note")
            }
            Button {
                if let selected { Task { await run { await store.buy(selected) } } }
            } label: {
                ZStack {
                    if unlocked {
                        // The button morphs into a check: the purchase landed.
                        Label("pro.paywall.unlocked", systemImage: "checkmark")
                            .transition(reduceMotion ? .opacity : .scale(scale: 0.6).combined(with: .opacity))
                    } else {
                        HStack(spacing: 8) {
                            if store.purchasing { ProgressView().controlSize(.small).tint(Color(white: 0.5)) }
                            Text(ctaTitle)
                        }
                        .transition(.opacity)
                    }
                }
                .font(.headline)
                .frame(maxWidth: .infinity, minHeight: 54)
            }
            .buttonStyle(PaywallPrimaryButtonStyle())
            .disabled(!canBuy && !unlocked)
            .allowsHitTesting(!unlocked)
            .accessibilityIdentifier("pro.paywall.buy")
            links
        }
        .frame(maxWidth: 420)
        .padding(.horizontal, 24)
        .padding(.top, 12)
        .padding(.bottom, 8)
        .frame(maxWidth: .infinity)
    }

    /// Restaurer · Conditions · Confidentialité, one quiet line.
    private var links: some View {
        HStack(spacing: 16) {
            Button {
                Task {
                    restoring = true
                    await run { await store.restore() }
                    restoring = false
                }
            } label: {
                HStack(spacing: 6) {
                    Text("pro.paywall.restore")
                    if restoring { ProgressView().controlSize(.mini) }
                }
            }
            .disabled(store.purchasing || restoring)
            .accessibilityIdentifier("pro.paywall.restore")
            Link("pro.paywall.terms", destination: CleonLinks.terms)
                .accessibilityIdentifier("pro.paywall.terms")
            Link("pro.paywall.privacy", destination: CleonLinks.privacy)
                .accessibilityIdentifier("pro.paywall.privacy")
        }
        .buttonStyle(.borderless)
        .font(.footnote)
        .foregroundStyle(.secondary)
        .tint(.secondary)
        .frame(maxWidth: .infinity)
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
        Label {
            Text(outcome == .restored ? "pro.paywall.restore.done" : "pro.paywall.restore.nothing")
                .fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: outcome == .restored ? "checkmark.circle" : "info.circle")
        }
        .font(.footnote)
        .foregroundStyle(.secondary)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("pro.paywall.restoreOutcome")
    }

    private static func slug(_ kind: CleonProduct.Kind) -> String {
        switch kind {
        case .monthly: "monthly"
        case .annual: "annual"
        case .lifetime: "lifetime"
        }
    }
}

/// The trial as two dated steps (mock v4): today everything is open; on the end date the
/// subscription starts unless it was stopped. Both from StoreKit's offer, never a fixed length.
private struct TrialTimeline: View {
    let trial: TrialOffer

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            step(symbol: "lock.open.fill", filled: true, title: Text("pro.paywall.trial.today.title"),
                 detail: Text("pro.paywall.trial.today.detail"))
            Capsule()
                .fill(.quaternary)
                .frame(width: 2, height: 18)
                .padding(.leading, 15)
                .padding(.vertical, 2)
                .accessibilityHidden(true)
            step(symbol: "star.fill", filled: false,
                 title: Text(trial.ends, format: .dateTime.day().month(.wide)),
                 detail: Text("pro.paywall.trial.end.detail"))
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("pro.paywall.trial.timeline")
    }

    private func step(symbol: String, filled: Bool, title: Text, detail: Text) -> some View {
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: symbol)
                .font(.footnote.weight(.semibold))
                .foregroundStyle(filled ? AnyShapeStyle(BackgroundStyle()) : AnyShapeStyle(HierarchicalShapeStyle.primary))
                .frame(width: 32, height: 32)
                .background(
                    filled ? AnyShapeStyle(HierarchicalShapeStyle.primary) : AnyShapeStyle(FillShapeStyle().tertiary),
                    in: Circle())
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                title.font(.headline)
                detail
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.top, 5)
        }
        .accessibilityElement(children: .combine)
    }
}

/// The ink button of the mock: primary-coloured capsule, background-coloured label, so it is black
/// on light and white on dark. Pressing dims and settles it; disabled fades it.
private struct PaywallPrimaryButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .foregroundStyle(.background)
            .background(.primary, in: Capsule())
            .opacity(isEnabled ? (configuration.isPressed ? 0.82 : 1) : 0.3)
            .scaleEffect(configuration.isPressed ? 0.98 : 1)
            .animation(.easeOut(duration: 0.15), value: configuration.isPressed)
            .contentShape(Capsule())
    }
}

/// A plan card settles a little under the finger.
private struct PaywallCardButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.985 : 1)
            .animation(.easeOut(duration: 0.15), value: configuration.isPressed)
    }
}
