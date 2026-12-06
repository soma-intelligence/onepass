import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

/// The one paywall of Cleon Pro and Famille: a plan picker, up to three price cards with the annual
/// one chosen, the perks, then the buy and restore buttons. It offers only products above what the
/// person already owns (`CleonProduct.offered(above:)`); at the top it says the plan is already
/// included. It never blocks security: only the feature it was opened for waits behind it.
struct CleonPaywall: View {
    let request: PaywallRequest

    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.locale) private var locale
    @State private var tier: PlanTier
    @State private var kind: CleonProduct.Kind = .annual
    /// The annual products the store still offers the free trial on.
    @State private var trials: Set<CleonProduct> = []
    /// The plan asked for is now owned: the buy button turns into a check for a moment, then the
    /// sheet closes, so the purchase visibly lands before the screen goes.
    @State private var unlocked = false
    /// "Signaler le problème" of the error card: the message form, preset to a bug.
    @State private var reportingProblem = false
    /// "Restaurer mes achats" is asking the App Store: a spinner beside it, the button off.
    @State private var restoring = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    /// How long the check stays on the buy button before the sheet closes.
    private static let unlockedHold: Duration = .milliseconds(900)

    init(request: PaywallRequest) {
        self.request = request
        _tier = State(initialValue: (request.feature?.minimumTier ?? .pro) >= .family ? .family : .pro)
    }

    private var store: CleonStore { model.store }

    /// What the store lets this person buy: products above what they own.
    private var offered: [CleonProduct] { CleonProduct.offered(above: store.ownedProduct) }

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

    /// A subscription renews by itself: buying a lifetime on top of it would keep billing.
    private var lifetimeOverSubscription: Bool {
        selected?.kind == .lifetime && CleonProduct.isManageable(store.ownedProduct, familyShared: store.familySharedBy)
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 20) {
                    header
                    if isBusiness {
                        // Organisations are not sold in the app: the team line and the link out.
                        Text("pro.paywall.business.line")
                            .font(.callout)
                            .multilineTextAlignment(.center)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("pro.paywall.business.line")
                        Link("pro.paywall.team", destination: CleonLinks.team)
                            .font(.headline)
                            .accessibilityIdentifier("pro.paywall.team")
                    } else if alreadyIncluded {
                        includedState
                    } else {
                        planPicker
                        VStack(spacing: 10) {
                            ForEach(cards, id: \.self) { card($0) }
                        }
                        if lifetimeOverSubscription { renewalNote }
                        perks
                    }
                    if !isBusiness, !alreadyIncluded, store.awaitingApproval {
                        Text("pro.paywall.pending")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .accessibilityIdentifier("pro.paywall.pending")
                    }
                    // One message for one fact: a store that did not answer says so once, in the error.
                    if !isBusiness, !alreadyIncluded, store.available.isEmpty, store.lastError != .storeUnreachable {
                        Text("pro.paywall.unavailable")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .accessibilityIdentifier("pro.paywall.unavailable")
                    }
                    if let failure = store.lastError {
                        problemCard(failure)
                            .transition(.opacity)
                    } else if let outcome = store.restoreOutcome, !unlocked {
                        restoreLine(outcome)
                            .transition(.opacity)
                    }
                    if !isBusiness { footer }
                }
                .padding(.horizontal, 20)
                .padding(.top, 8)
                .padding(.bottom, 16)
                .frame(maxWidth: 520)
                .frame(maxWidth: .infinity)
            }
            .safeAreaInset(edge: .bottom, spacing: 0) { if !isBusiness, !alreadyIncluded { buyBar } }
            #if !os(macOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("common.close") { dismiss() }
                        .accessibilityIdentifier("pro.paywall.close")
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 460, minHeight: 680)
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
        // One haptic per outcome of a tap: the plan unlocked, or the store refused.
        .dbHaptic(trigger: unlocked) { _, now in now ? .success : nil }
        .dbHaptic(trigger: store.lastError) { _, new in new != nil ? .error : nil }
        .sheet(isPresented: $reportingProblem) { FeatureRequestSheet(kind: .bug) }
    }

    // MARK: - Sections

    private var header: some View {
        VStack(spacing: 8) {
            AppGlyph(size: 64)
                .accessibilityHidden(true)
            Text("pro.paywall.title")
                .font(.title.bold())
                .accessibilityAddTraits(.isHeader)
            Text(contextLine)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("pro.paywall.context")
        }
    }

    /// A request for organisations: Business is sold to teams, never here.
    private var isBusiness: Bool { request.feature == .organizations }

    private var contextLine: String {
        if isBusiness { return String(localized: "pro.paywall.context.business") }
        guard let feature = request.feature else { return String(localized: "pro.paywall.context.default") }
        if feature.minimumTier >= .family { return String(localized: "pro.paywall.context.family") }
        return String(localized: "pro.paywall.context.feature \(feature.paywallName)")
    }

    /// Everything that could be sold is owned: nothing to buy, the subscription to manage if there is one.
    private var includedState: some View {
        VStack(spacing: 14) {
            Image(systemName: "checkmark.seal.fill")
                .font(.largeTitle)
                .foregroundStyle(.tint)
                .accessibilityHidden(true)
            Text("pro.paywall.included")
                .font(.headline)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("pro.paywall.included")
            if CleonProduct.isManageable(store.ownedProduct, familyShared: store.familySharedBy) {
                ManageSubscriptionButton { Text("pro.settings.manage") }
                    .accessibilityIdentifier("pro.paywall.manage")
            }
        }
        .padding(.vertical, 12)
    }

    /// Under a lifetime card while a subscription is live: the subscription keeps renewing.
    private var renewalNote: some View {
        VStack(spacing: 6) {
            Text("pro.paywall.lifetime.renewing")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("pro.paywall.renewing")
            ManageSubscriptionButton { Text("pro.settings.manage").font(.footnote.weight(.semibold)) }
                .accessibilityIdentifier("pro.paywall.manage")
        }
    }

    private var planPicker: some View {
        VStack(spacing: 6) {
            if offeredTiers.count > 1 {
                Picker("pro.paywall.plan.label", selection: $tier) {
                    Text("pro.paywall.plan.pro").tag(PlanTier.pro)
                    Text("pro.paywall.plan.family").tag(PlanTier.family)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .accessibilityIdentifier("pro.paywall.plan")
            }
            if shownTier == .family {
                Text("pro.paywall.family.people")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier("pro.paywall.family.people")
            }
        }
    }

    private func card(_ product: CleonProduct) -> some View {
        let isSelected = product == selected
        return Button {
            kind = product.kind
        } label: {
            HStack(alignment: .center, spacing: 12) {
                Image(systemName: isSelected ? "largecircle.fill.circle" : "circle")
                    .font(.title3)
                    .foregroundStyle(isSelected ? AnyShapeStyle(.tint) : AnyShapeStyle(.secondary))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(title(of: product)).font(.headline)
                        if product.kind == .annual, let percent = savingPercent {
                            Text("pro.paywall.saving \(percent)")
                                .font(.caption.weight(.bold))
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(.tint, in: Capsule())
                                .foregroundStyle(.white)
                        }
                    }
                    Text(priceLine(of: product))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    if trials.contains(product) {
                        Text("pro.paywall.trial \(store.displayPrice(product, locale: locale))")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(14)
            .background(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(isSelected ? AnyShapeStyle(.tint.opacity(0.10)) : AnyShapeStyle(.quaternary.opacity(0.5)))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(isSelected ? AnyShapeStyle(.tint) : AnyShapeStyle(.separator), lineWidth: isSelected ? 2 : 1)
            )
            .contentShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
        .accessibilityIdentifier("pro.paywall.card.\(Self.slug(product.kind))")
    }

    private var perks: some View {
        VStack(alignment: .leading, spacing: 10) {
            ForEach(ProFeature.perks(for: shownTier), id: \.self) { PaywallFeatureLine(feature: $0) }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.top, 4)
    }

    private var buyBar: some View {
        VStack(spacing: 0) {
            Divider()
            Button {
                if let selected { Task { await store.buy(selected) } }
            } label: {
                ZStack {
                    if unlocked {
                        // The button morphs into a check: the purchase landed.
                        Label("pro.paywall.unlocked", systemImage: "checkmark")
                            .font(.headline)
                            .transition(reduceMotion ? .opacity : .scale(scale: 0.6).combined(with: .opacity))
                    } else {
                        HStack {
                            if store.purchasing { ProgressView().controlSize(.small) }
                            Text(ctaTitle).font(.headline)
                        }
                        .transition(.opacity)
                    }
                }
                .frame(maxWidth: .infinity, minHeight: 28)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(!canBuy && !unlocked)
            .allowsHitTesting(!unlocked)
            .accessibilityIdentifier("pro.paywall.buy")
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
        }
        .frame(maxWidth: .infinity)
        .background(.bar)
    }

    private var footer: some View {
        VStack(spacing: 14) {
            Button {
                Task {
                    restoring = true
                    await store.restore()
                    restoring = false
                }
            } label: {
                HStack(spacing: 8) {
                    Text("pro.paywall.restore")
                    if restoring { ProgressView().controlSize(.small) }
                }
            }
            .disabled(store.purchasing || restoring)
            .accessibilityIdentifier("pro.paywall.restore")
            HStack(spacing: 18) {
                Link("pro.paywall.terms", destination: CleonLinks.terms)
                    .accessibilityIdentifier("pro.paywall.terms")
                Link("pro.paywall.privacy", destination: CleonLinks.privacy)
                    .accessibilityIdentifier("pro.paywall.privacy")
            }
            .font(.footnote)
            Text("pro.paywall.legal")
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("pro.paywall.legal")
        }
    }

    // MARK: - Values

    private var ctaTitle: LocalizedStringKey {
        guard let selected else { return "pro.paywall.cta.buy" }
        if selected.kind == .lifetime { return "pro.paywall.cta.lifetime" }
        if trials.contains(selected) { return "pro.paywall.cta.trial" }
        return "pro.paywall.cta.buy"
    }

    private func title(of product: CleonProduct) -> LocalizedStringKey {
        switch product.kind {
        case .annual: "pro.paywall.annual"
        case .monthly: "pro.paywall.monthly"
        case .lifetime: "pro.paywall.lifetime"
        }
    }

    private func priceLine(of product: CleonProduct) -> LocalizedStringKey {
        let price = store.displayPrice(product, locale: locale)
        switch product.kind {
        case .annual: return "pro.paywall.perYear \(price)"
        case .monthly: return "pro.paywall.perMonth \(price)"
        case .lifetime: return "pro.paywall.once \(price)"
        }
    }

    /// `(1 - annual / (monthly * 12)) * 100`, rounded down; nil when it is not a saving.
    private var savingPercent: Int? {
        let monthly = price(Self.product(shownTier, .monthly))
        let annual = price(Self.product(shownTier, .annual))
        guard monthly > 0 else { return nil }
        let value = (1 - annual / (monthly * 12)) * 100
        let percent = Int(truncating: NSDecimalNumber(decimal: value).rounding(accordingToBehavior: Self.roundDown))
        return percent > 0 ? percent : nil
    }

    private static let roundDown = NSDecimalNumberHandler(
        roundingMode: .down, scale: 0, raiseOnExactness: false, raiseOnOverflow: false,
        raiseOnUnderflow: false, raiseOnDivideByZero: false)

    private func price(_ product: CleonProduct) -> Decimal {
        store.products[product]?.price ?? product.fallbackPrice
    }

    private func loadTrials() async {
        var offered: Set<CleonProduct> = []
        for product in store.available where product.hasTrial {
            if await store.trialAvailable(product) { offered.insert(product) }
        }
        trials = offered
    }

    private static func product(_ tier: PlanTier, _ kind: CleonProduct.Kind) -> CleonProduct {
        CleonProduct.allCases.first { $0.tier == tier && $0.kind == kind } ?? .proAnnual
    }

    /// A failure says what happened, what to check, and offers Réessayer (the same action again)
    /// and "Signaler le problème".
    private func problemCard(_ failure: CleonStore.Failure) -> some View {
        let (title, message, symbol): (String, String, String) = switch failure {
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
        return ProblemCard(
            title: title, message: message, systemImage: symbol,
            tone: failure == .storeUnreachable ? .warning : .error, identifier: "pro.paywall.error",
            retry: { retry(failure) }, support: { reportingProblem = true })
    }

    private func retry(_ failure: CleonStore.Failure) {
        Task {
            switch failure {
            case .purchase: if let selected { await store.buy(selected) }
            case .restore, .verification: await store.restore()
            case .storeUnreachable: await store.reloadProducts()
            }
        }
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
        .multilineTextAlignment(.center)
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
