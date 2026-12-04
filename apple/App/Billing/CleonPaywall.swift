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
                        Text(Self.message(for: failure))
                            .font(.footnote)
                            .foregroundStyle(.red)
                            .multilineTextAlignment(.center)
                            .accessibilityIdentifier("pro.paywall.error")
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
            if new >= (request.feature?.minimumTier ?? .pro) { dismiss() }
        }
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
                HStack {
                    if store.purchasing { ProgressView().controlSize(.small) }
                    Text(ctaTitle).font(.headline)
                }
                .frame(maxWidth: .infinity, minHeight: 28)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(!canBuy)
            .accessibilityIdentifier("pro.paywall.buy")
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
        }
        .frame(maxWidth: .infinity)
        .background(.bar)
    }

    private var footer: some View {
        VStack(spacing: 14) {
            Button("pro.paywall.restore") { Task { await store.restore() } }
                .disabled(store.purchasing)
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

    private static func message(for failure: CleonStore.Failure) -> LocalizedStringKey {
        switch failure {
        case .purchase: "pro.paywall.error.purchase"
        case .restore: "pro.paywall.error.restore"
        case .verification: "pro.paywall.error.verification"
        case .storeUnreachable: "pro.paywall.error.store"
        }
    }

    private static func slug(_ kind: CleonProduct.Kind) -> String {
        switch kind {
        case .monthly: "monthly"
        case .annual: "annual"
        case .lifetime: "lifetime"
        }
    }
}
