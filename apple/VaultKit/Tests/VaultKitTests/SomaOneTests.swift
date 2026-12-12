import CryptoKit
import Foundation
import Testing

@testable import VaultKit

/// Soma One (OP-2): the bundle bought in any Soma Labs app grants Cléon Pro.
struct SomaOneTests {
    private let t = Date(timeIntervalSince1970: 1_800_000_000)
    private let day: TimeInterval = 86_400
    private let account = "6F9619FF-8B86-D011-B42D-00C04FC964FF"

    // MARK: - Products

    @Test func productsAreTheCleonIdsAndGrantPro() {
        #expect(SomaOneProduct.monthly.rawValue == "me.somalabs.onepass.one.monthly")
        #expect(SomaOneProduct.annual.rawValue == "me.somalabs.onepass.one.annual")
        #expect(SomaOneProduct.allCases.allSatisfy { $0.tier == .pro })
        #expect(SomaOneProduct.annual.hasTrial)
        #expect(!SomaOneProduct.monthly.hasTrial)
    }

    @Test func storeTierCountsOnlyLiveSomaOne() {
        let live = OwnedProduct(productID: SomaOneProduct.annual.rawValue, revoked: false, expires: t + day)
        let lapsed = OwnedProduct(productID: SomaOneProduct.monthly.rawValue, revoked: false, expires: t - 1)
        let refunded = OwnedProduct(productID: SomaOneProduct.annual.rawValue, revoked: true, expires: t + day)
        let pro = OwnedProduct(productID: CleonProduct.proAnnual.rawValue, revoked: false, expires: t + day)
        #expect(SomaOneProduct.owned([live], now: t))
        #expect(!SomaOneProduct.owned([lapsed, refunded, pro], now: t))
        // Cléon's own table never learns the bundle ids.
        #expect(CleonProduct.storeTier([live], now: t) == .free)
    }

    /// Soma One sits between Famille and Pro: with it, the paywall sells only Famille.
    @Test func paywallFloorWithSomaOne() {
        #expect(CleonProduct.offerFloor(owned: nil, somaOne: false) == nil)
        #expect(CleonProduct.offerFloor(owned: nil, somaOne: true) == .proLifetime)
        #expect(CleonProduct.offerFloor(owned: .proMonthly, somaOne: true) == .proLifetime)
        #expect(CleonProduct.offerFloor(owned: .familyAnnual, somaOne: true) == .familyAnnual)
        #expect(CleonProduct.offerFloor(owned: .proAnnual, somaOne: false) == .proAnnual)
        let offered = CleonProduct.offered(above: CleonProduct.offerFloor(owned: nil, somaOne: true))
        #expect(offered.allSatisfy { $0.tier == .family })
        #expect(offered.count == 3)
    }

    // MARK: - Entitlement

    @Test func somaOneLiftsFreeToPro() {
        let e = Entitlement.resolve(storeTier: .free, org: nil, somaOne: true, storeBuild: true)
        #expect(e.tier == .pro)
        #expect(e.allows(.travelMode))
        #expect(!e.allows(.familyVault))
    }

    @Test func somaOneNeverLowersAHigherPlan() {
        #expect(Entitlement.resolve(storeTier: .family, org: nil, somaOne: true, storeBuild: true).tier == .family)
        let business = OrgStanding(memberActive: true, billingActive: true)
        #expect(Entitlement.resolve(storeTier: .free, org: business, somaOne: true, storeBuild: true).tier == .business)
        #expect(Entitlement.resolve(storeTier: .free, org: nil, somaOne: false, storeBuild: true).tier == .free)
        // The three-argument call is unchanged.
        #expect(Entitlement.resolve(storeTier: .pro, org: nil, storeBuild: true).tier == .pro)
    }

    // MARK: - Signed answer

    private func sign(_ key: Curve25519.Signing.PrivateKey, _ json: String) throws -> String {
        let head = Data(json.utf8).base64URLEncodedString()
        let sig = try key.signature(for: Data(head.utf8))
        return head + "." + sig.base64URLEncodedString()
    }

    private func answerJSON(one: String = "null", validUntil: String = "2027-01-22T08:00:00Z", account: String? = nil) -> String {
        """
        {"account":"\(account ?? self.account)","one":\(one),"apps":{},"issued_at":"2027-01-15T08:00:00.123456Z","valid_until":"\(validUntil)"}
        """
    }

    private let liveOne = #"{"app":"news","product_id":"me.somalabs.news.one.annual","status":"active","expires_at":"2027-06-01T00:00:00Z"}"#
    // 2027-01-15T08:00:00Z
    private let issued = Date(timeIntervalSince1970: 1_800_000_000 + 0)

    @Test func verifiesAndDecodes() throws {
        let key = Curve25519.Signing.PrivateKey()
        let compact = try sign(key, answerJSON(one: liveOne))
        let answer = try SignedEntitlements(compact: compact, publicKey: key.publicKey)
        #expect(answer.account == account)
        #expect(answer.one?.app == "news")
        #expect(answer.one?.productID == "me.somalabs.news.one.annual")
        let now = try #require(ISO8601DateFormatter().date(from: "2027-01-16T00:00:00Z"))
        #expect(answer.grantsSomaOne(now: now, account: account))
        #expect(!answer.grantsSomaOne(now: now, account: "someone-else"))
    }

    @Test func refusesTamperedOrForeignAnswers() throws {
        let key = Curve25519.Signing.PrivateKey()
        let compact = try sign(key, answerJSON(one: liveOne))
        let parts = compact.split(separator: ".").map(String.init)
        let forged = Data(answerJSON(one: liveOne, account: "x").utf8).base64URLEncodedString() + "." + parts[1]
        #expect(throws: SignedEntitlements.Failure.self) { try SignedEntitlements(compact: forged, publicKey: key.publicKey) }
        let other = Curve25519.Signing.PrivateKey()
        #expect(throws: SignedEntitlements.Failure.self) { try SignedEntitlements(compact: compact, publicKey: other.publicKey) }
        #expect(throws: SignedEntitlements.Failure.self) { try SignedEntitlements(compact: "garbage", publicKey: key.publicKey) }
    }

    @Test func staleAnswerGrantsNothing() throws {
        let key = Curve25519.Signing.PrivateKey()
        let answer = try SignedEntitlements(compact: sign(key, answerJSON(one: liveOne)), publicKey: key.publicKey)
        let after = try #require(ISO8601DateFormatter().date(from: "2027-01-22T08:00:01Z"))
        #expect(!answer.grantsSomaOne(now: after, account: account))
    }

    @Test func expiredOrAbsentOneGrantsNothing() throws {
        let key = Curve25519.Signing.PrivateKey()
        let none = try SignedEntitlements(compact: sign(key, answerJSON()), publicKey: key.publicKey)
        let now = try #require(ISO8601DateFormatter().date(from: "2027-01-16T00:00:00Z"))
        #expect(!none.grantsSomaOne(now: now, account: account))
        let ended = #"{"app":"news","product_id":"p","status":"active","expires_at":"2027-01-15T12:00:00Z"}"#
        let lapsed = try SignedEntitlements(compact: sign(key, answerJSON(one: ended)), publicKey: key.publicKey)
        #expect(!lapsed.grantsSomaOne(now: now, account: account))
        let grace = #"{"app":"news","product_id":"p","status":"grace","expires_at":"2027-01-15T12:00:00Z"}"#
        let inGrace = try SignedEntitlements(compact: sign(key, answerJSON(one: grace)), publicKey: key.publicKey)
        #expect(inGrace.grantsSomaOne(now: now, account: account))
    }

    // MARK: - Cache

    @Test func cacheKeepsAVerifiedAnswerUntilValidUntil() throws {
        let key = Curve25519.Signing.PrivateKey()
        let cache = SomaOneCache(defaults: UserDefaults(suiteName: "SomaOneTests-\(UUID())")!, publicKey: key.publicKey)
        let now = try #require(ISO8601DateFormatter().date(from: "2027-01-16T00:00:00Z"))
        #expect(!cache.grantsSomaOne(now: now, account: account))
        try cache.write(compact: sign(key, answerJSON(one: liveOne)))
        #expect(cache.grantsSomaOne(now: now, account: account))
        let later = try #require(ISO8601DateFormatter().date(from: "2027-01-23T00:00:00Z"))
        #expect(!cache.grantsSomaOne(now: later, account: account))
        cache.clear()
        #expect(!cache.grantsSomaOne(now: now, account: account))
    }

    @Test func cacheRefusesAForgedWrite() throws {
        let key = Curve25519.Signing.PrivateKey()
        let other = Curve25519.Signing.PrivateKey()
        let cache = SomaOneCache(defaults: UserDefaults(suiteName: "SomaOneTests-\(UUID())")!, publicKey: key.publicKey)
        #expect(throws: SignedEntitlements.Failure.self) { try cache.write(compact: try sign(other, answerJSON(one: liveOne))) }
        let now = try #require(ISO8601DateFormatter().date(from: "2027-01-16T00:00:00Z"))
        #expect(!cache.grantsSomaOne(now: now, account: account))
    }

    @Test func shippingBuildsKeepTheServerOff() {
        #expect(SomaOne.serverLive == false)
    }
}
