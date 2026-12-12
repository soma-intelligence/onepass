import Foundation
import GlanceKit
import Observation
import StoreKit
import os
#if DEBUG
import notify
#endif
#if os(visionOS)
import UIKit
#endif
import VaultKit

/// The StoreKit 2 client of Cléon Pro and Famille. It reads what the user owns, listens to
/// transaction updates for the life of the app, and writes the resulting tier to the App Group
/// cache so extensions need no StoreKit. It only reports a plan: it never locks anything.
@MainActor @Observable
final class CleonStore {
    /// Products the store returned, by catalog entry. Empty until `start()` loads them, and when
    /// the store is unreachable (the UI then shows fallback prices and no buy button).
    private(set) var products: [CleonProduct: Product] = [:]
    /// The highest plan among live purchases (free when none, or before the first check).
    private(set) var storeTier: PlanTier = .free
    private(set) var purchasing = false
    /// True once the first check of what is owned finished this launch. Until then `storeTier` is
    /// only the cache, and nothing may be switched off because of it.
    private(set) var firstCheckDone = false
    /// What went wrong, for the paywall to word in the user's language. The raw error is logged.
    private(set) var lastError: Failure?

    enum Failure: Sendable { case purchase, restore, verification, storeUnreachable }
    /// What the last "Restaurer mes achats" found, so the paywall can say it (nil until one ends
    /// without an error). A restore that finds nothing is not a failure, but it must not look like a
    /// button that did nothing.
    private(set) var restoreOutcome: RestoreOutcome?

    enum RestoreOutcome: Sendable, Equatable { case restored, nothingFound }
    /// The last purchase waits for an approval (Ask to Buy): nothing is owned yet, nothing failed.
    private(set) var awaitingApproval = false
    /// True when the live family purchase is shared by a family organizer, not bought here.
    private(set) var familySharedBy = false
    /// The live purchase behind `storeTier` (its period shows on the Réglages card). Nil when free,
    /// and until the first check returns: the cache keeps the tier only.
    private(set) var ownedProduct: CleonProduct?
    /// True when a live Soma One bought in Cléon itself is owned (it counts as Pro). Soma One bought
    /// in another app comes from `SomaOneAccount`, not from here.
    private(set) var somaOneOwned = false
    /// The Soma One products the store returned (not sold by the paywall yet).
    private(set) var somaOneProducts: [SomaOneProduct: Product] = [:]

    /// The app account token purchases carry when the person signed in for Soma One (nil otherwise).
    @ObservationIgnored var appAccountToken: @MainActor () -> UUID? = { nil }
    /// Receives the JWS of each verified transaction after a purchase or a restore, for the Soma One
    /// server. Nil while the server is off.
    @ObservationIgnored var onVerifiedTransaction: (@MainActor (String) async -> Void)?

    #if DEBUG
    /// UI tests (`-CleonStoreFake YES`): no StoreKit, six products available, purchases succeed at once.
    @ObservationIgnored private let fake = UserDefaults.standard.bool(forKey: "CleonStoreFake")
    /// UI tests (`-CleonStoreNoProducts YES`): products never load.
    @ObservationIgnored private let noProducts = UserDefaults.standard.bool(forKey: "CleonStoreNoProducts")
    #endif

    @ObservationIgnored private let cache: EntitlementCache
    @ObservationIgnored private let log = Logger(subsystem: "me.somalabs.onepass", category: "billing")
    @ObservationIgnored private var listener: Task<Void, Never>?
    @ObservationIgnored private var recheck: Task<Void, Never>?
    @ObservationIgnored private var started = false

    init(defaults: UserDefaults = UserDefaults(suiteName: AppGroup.identifier) ?? .standard) {
        #if DEBUG
        if UserDefaults.standard.bool(forKey: "CleonStoreFake") {
            // Own suite, wiped at each launch: a fake purchase never reaches the real App Group
            // cache, and every UI test starts free.
            let suite = "CleonStoreFake"
            let fakeDefaults = UserDefaults(suiteName: suite) ?? .standard
            fakeDefaults.removePersistentDomain(forName: suite)
            cache = EntitlementCache(defaults: fakeDefaults)
            // `-CleonStoreFakeTier pro|family` starts with that plan owned (annual).
            switch UserDefaults.standard.string(forKey: "CleonStoreFakeTier") {
            case "pro": storeTier = .pro; ownedProduct = .proAnnual
            case "family": storeTier = .family; ownedProduct = .familyAnnual
            default: break
            }
            return
        }
        #endif
        cache = EntitlementCache(defaults: defaults)
        // A paying user must not flash as free before the first check returns.
        storeTier = cache.read(now: .now)
    }

    isolated deinit {
        listener?.cancel()
        recheck?.cancel()
    }

    /// The products a buy button can act on: the store's, or all six with the fake source.
    var available: Set<CleonProduct> {
        #if DEBUG
        if fake { return Set(CleonProduct.allCases) }
        #endif
        return Set(products.keys)
    }

    /// Loads the products, reads what is owned, then keeps listening. Called once after launch.
    func start() async {
        guard !started else { return }
        started = true
        #if DEBUG
        if fake {
            observeDebugExpiry()
            firstCheckDone = true
            return
        }
        #endif
        listener = Task { [weak self] in
            for await update in Transaction.updates {
                guard let self else { return }
                await self.handle(update, fromListener: true)
            }
        }
        #if DEBUG
        if !noProducts { await loadProducts() }
        #else
        await loadProducts()
        #endif
        await refreshOwned()
    }

    /// Writes whether limits apply (`Entitlement.storeBuild`: a store build with the offer on) to
    /// the App Group, for the extensions, which can tell neither. The app calls it at launch and on
    /// every change of the plan or of the offer.
    func noteGated(_ gated: Bool) {
        #if DEBUG
        if fake { return }
        #endif
        cache.writeStoreBuild(gated)
    }

    func buy(_ product: CleonProduct) async {
        guard !purchasing else { return }
        lastError = nil
        restoreOutcome = nil
        awaitingApproval = false
        #if DEBUG
        if fake {
            if UserDefaults.standard.bool(forKey: "CleonStoreFakeFail") {
                // UI tests and manual checks (`-CleonStoreFakeFail YES`): every purchase fails.
                lastError = .purchase
                return
            }
            storeTier = product.tier
            ownedProduct = product
            cache.write(storeTier, checkedAt: .now)
            return
        }
        #endif
        guard let storeProduct = products[product] else { return }
        purchasing = true
        defer { purchasing = false }
        do {
            switch try await purchase(storeProduct) {
            case .success(let result):
                await handle(result)
            case .pending:
                awaitingApproval = true
            case .userCancelled:
                break
            @unknown default:
                break
            }
        } catch {
            // Closing the App Store sheet can arrive as an error: a choice, never a failure.
            if Self.isCancellation(error) { return }
            log.error("purchase_failed error=\(error.localizedDescription, privacy: .public)")
            lastError = .purchase
        }
    }

    /// `Product.purchase()` is unavailable on visionOS, which needs the scene the confirmation
    /// sheet appears in. Taking it here keeps `buy(_:)` free of any view argument for callers.
    private func purchase(_ product: Product) async throws -> Product.PurchaseResult {
        var options: Set<Product.PurchaseOption> = []
        if let token = appAccountToken() { options.insert(.appAccountToken(token)) }
        #if os(visionOS)
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        guard let scene = scenes.first(where: { $0.activationState == .foregroundActive }) ?? scenes.first
        else { throw StoreKitError.unknown }
        return try await product.purchase(confirmIn: scene, options: options)
        #else
        return try await product.purchase(options: options)
        #endif
    }

    /// Reads what is owned again, when the app comes to the front: an expiry or a refund sends no
    /// transaction update, so without this a lapse is noticed only at the next cold launch.
    func refresh() async {
        guard started else { return }
        #if DEBUG
        if fake { return }
        #endif
        await refreshOwned()
    }

    /// "Restore purchases": asks the App Store to sync, then reads what is owned again.
    func restore() async {
        lastError = nil
        restoreOutcome = nil
        #if DEBUG
        if fake {
            restoreOutcome = storeTier > .free ? .restored : .nothingFound
            return
        }
        #endif
        do {
            try await AppStore.sync()
        } catch {
            // Cancelling the Apple Account sign-in the sync asks for: nothing to say.
            if Self.isCancellation(error) { return }
            log.error("restore_failed error=\(error.localizedDescription, privacy: .public)")
            lastError = .restore
        }
        let restored = await refreshOwned()
        if let forward = onVerifiedTransaction {
            for jws in restored { await forward(jws) }
        }
        if lastError == nil { restoreOutcome = storeTier > .free ? .restored : .nothingFound }
    }

    /// Asks the App Store for the products again, after it did not answer (the paywall's Réessayer).
    func reloadProducts() async {
        lastError = nil
        #if DEBUG
        if fake || noProducts { return }
        #endif
        await loadProducts()
    }

    /// The free trial StoreKit offers this person on `product`, nil when there is none (not an
    /// annual product, already used in the group, or the store has not answered). The paywall words
    /// the trial only from this: its length and its exact end date.
    func trial(_ product: CleonProduct, from start: Date = .now, calendar: Calendar = .current) async -> TrialOffer? {
        guard product.hasTrial else { return nil }
        #if DEBUG
        if fake {
            let end = calendar.date(byAdding: .day, value: 14, to: start) ?? start
            return TrialOffer(days: 14, ends: end)
        }
        #endif
        guard let info = products[product]?.subscription, let offer = info.introductoryOffer,
            offer.paymentMode == .freeTrial, await info.isEligibleForIntroOffer
        else { return nil }
        return TrialOffer(period: offer.period, from: start, calendar: calendar)
    }

    /// The store's localized price, nil until the store answered. Prices are never written in the
    /// app: a price shows only as the App Store gives it.
    func displayPrice(_ product: CleonProduct) -> String? {
        if let price = products[product]?.displayPrice { return price }
        #if DEBUG
        // UI tests and screenshots without StoreKit: the catalog's prices, in USD.
        if fake { return product.fallbackPrice.formatted(.currency(code: "USD")) }
        #endif
        return nil
    }

    /// An annual price spread over twelve months, in the store's currency and format; nil for the
    /// other periods or until the store answered.
    func monthlyEquivalent(_ product: CleonProduct) -> String? {
        guard product.kind == .annual else { return nil }
        if let store = products[product] {
            return (store.price / 12).formatted(store.priceFormatStyle)
        }
        #if DEBUG
        if fake { return (product.fallbackPrice / 12).formatted(.currency(code: "USD")) }
        #endif
        return nil
    }

    /// The store's price as a number, for the annual saving; nil until the store answered.
    func priceValue(_ product: CleonProduct) -> Decimal? {
        if let price = products[product]?.price { return price }
        #if DEBUG
        if fake { return product.fallbackPrice }
        #endif
        return nil
    }

    #if DEBUG
    /// The Darwin notification a UI test posts to end the fake plan while the app runs: the store
    /// reports free, as when a subscription expires or is refunded.
    static let debugExpiryNotification = "me.somalabs.onepass.debug.expireFakeStore"

    @ObservationIgnored private var expiryToken: Int32 = 0

    private func observeDebugExpiry() {
        notify_register_dispatch(Self.debugExpiryNotification, &expiryToken, .main) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.storeTier = .free
                self.ownedProduct = nil
                self.cache.write(.free, checkedAt: .now)
            }
        }
    }
    #endif

    // MARK: - Private

    /// The person closed the App Store sheet or the sign-in: StoreKit reports it as an error on
    /// some paths (`StoreKitError.userCancelled`), as `.userCancelled` on others.
    private static func isCancellation(_ error: any Error) -> Bool {
        if case StoreKitError.userCancelled = error { return true }
        return false
    }

    private func loadProducts() async {
        do {
            let ids = CleonProduct.allCases.map(\.rawValue) + SomaOneProduct.allCases.map(\.rawValue)
            let loaded = try await Product.products(for: ids)
            var byCatalog: [CleonProduct: Product] = [:]
            var bundle: [SomaOneProduct: Product] = [:]
            for product in loaded {
                if let known = CleonProduct(rawValue: product.id) { byCatalog[known] = product }
                if let one = SomaOneProduct(rawValue: product.id) { bundle[one] = product }
            }
            products = byCatalog
            somaOneProducts = bundle
            let missing = CleonProduct.allCases.filter { byCatalog[$0] == nil }.map(\.rawValue)
            log.info("products_loaded count=\(byCatalog.count) missing=\(missing.joined(separator: ","), privacy: .public)")
        } catch {
            log.error("products_load_failed error=\(error.localizedDescription, privacy: .public)")
            lastError = .storeUnreachable
        }
    }

    private func handle(_ result: VerificationResult<Transaction>, fromListener: Bool = false) async {
        switch result {
        case .verified(let transaction):
            await transaction.finish()
            await refreshOwned()
            if let forward = onVerifiedTransaction { await forward(result.jwsRepresentation) }
        case .unverified(_, let error):
            log.error("transaction_unverified error=\(error.localizedDescription, privacy: .public)")
            if !fromListener { lastError = .verification }
        }
    }

    /// The end of the billing grace period when this subscription's renewal failed and the App
    /// Store still grants access (App Store Connect billing grace period). Nil otherwise: billing
    /// retry without grace, expired, lifetime, or a status that does not verify.
    private static func graceEnd(of transaction: Transaction) async -> Date? {
        guard transaction.productType == .autoRenewable, let status = await transaction.subscriptionStatus,
            status.state == .inGracePeriod, case .verified(let renewal) = status.renewalInfo
        else { return nil }
        return renewal.gracePeriodExpirationDate
    }

    /// Recomputes the tier from the verified current entitlements and caches it. Returns the JWS of
    /// every verified current entitlement, for the Soma One server after a restore.
    @discardableResult
    private func refreshOwned() async -> [String] {
        var owned: [OwnedProduct] = []
        var shared = false
        var signed: [String] = []
        for await result in Transaction.currentEntitlements {
            guard case .verified(let transaction) = result else { continue }
            signed.append(result.jwsRepresentation)
            owned.append(
                OwnedProduct(
                    productID: transaction.productID,
                    revoked: transaction.revocationDate != nil,
                    expires: transaction.expirationDate,
                    graceUntil: await Self.graceEnd(of: transaction)))
            if transaction.ownershipType == .familyShared, transaction.revocationDate == nil,
                CleonProduct(rawValue: transaction.productID)?.tier == .family
            {
                shared = true
            }
        }
        let now = Date.now
        somaOneOwned = SomaOneProduct.owned(owned, now: now)
        // Soma One bought here grants Pro; a higher Cléon plan keeps its own tier.
        storeTier = max(CleonProduct.storeTier(owned, now: now), somaOneOwned ? SomaOneProduct.annual.tier : .free)
        if storeTier > .free { awaitingApproval = false }
        ownedProduct = CleonProduct.ownedProduct(owned, now: now)
        familySharedBy = shared && storeTier == .family
        cache.write(storeTier, checkedAt: now)
        firstCheckDone = true
        scheduleRecheck(at: CleonProduct.nextChange(owned, now: now))
        return signed
    }

    /// Reads what is owned again when a live subscription ends (expiry or grace end), so the plan
    /// follows while the app stays open. One pending check at a time.
    private func scheduleRecheck(at date: Date?) {
        recheck?.cancel()
        guard let date else { return }
        recheck = Task { [weak self] in
            let delay = max(1, date.timeIntervalSinceNow + 1)
            try? await Task.sleep(for: .seconds(delay))
            guard !Task.isCancelled else { return }
            await self?.refreshOwned()
        }
    }
}

/// A free trial as StoreKit offers it: how many days, and the day it ends (when the first payment
/// is taken unless the person stops it before).
struct TrialOffer: Equatable, Sendable {
    let days: Int
    let ends: Date

    init(days: Int, ends: Date) {
        self.days = days
        self.ends = ends
    }

    init(period: Product.SubscriptionPeriod, from start: Date, calendar: Calendar) {
        let component: Calendar.Component =
            switch period.unit {
            case .day: .day
            case .week: .weekOfYear
            case .month: .month
            case .year: .year
            @unknown default: .day
            }
        let end = calendar.date(byAdding: component, value: period.value, to: start) ?? start
        self.ends = end
        self.days = max(1, calendar.dateComponents([.day], from: start, to: end).day ?? 1)
    }
}
