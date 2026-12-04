import XCTest
import notify

/// The Cleon Pro paywall, reached from the first gate (Réglages > Travel Mode > Activer), on the
/// demo account in a store build (`-CleonStoreBuild YES`). StoreKit is not driven: `-CleonStoreFake YES`
/// offers the six products at their fallback prices and buys at once, `-CleonStoreNoProducts YES`
/// offers none. Debug only.
@MainActor
final class PaywallUITests: XCTestCase {
    private static let seedTimeout: TimeInterval = 240
    private static let uiTimeout: TimeInterval = 15

    private var app: XCUIApplication!

    override func setUp() async throws {
        continueAfterFailure = false
    }

    /// `ready` is the identifier of an element that shows when the opening page is up; `rx` turns
    /// the RX look on (the tests default to the classic Réglages list).
    private func launch(
        _ storeArguments: [String], opening openingArguments: [String] = ["-OnePassDemoSettings", "YES", "-OnePassDemoSettingsPage", "travel"],
        ready: String = "settings.travel.enter", rx: Bool = false
    ) {
        app = XCUIApplication()
        app.launchArguments += [
            "-OnePassTestIsolation", "YES", "-OnePassUITestReset", "YES", "-OnePassDemoData", "YES", "-OnePassRX", rx ? "YES" : "NO",
            "-OnePassDemoBiometrics", "NO", "-OnePassDemoCrypto", "NO",
            "-AppleLanguages", "(fr)", "-AppleLocale", "fr_FR", "-CleonStoreBuild", "YES",
        ] + openingArguments + storeArguments
        app.launch()
        // The demo opens Réglages on Travel Mode by itself. A lock screen (the demo auto-locks
        // when idle) takes the demo password.
        let enter = element(ready)
        let field = app.secureTextFields.firstMatch
        let deadline = Date().addingTimeInterval(Self.seedTimeout)
        while !enter.exists, Date() < deadline {
            if field.exists {
                field.tap()
                field.typeText("demo-onepass-2026\n")
            }
            _ = enter.waitForExistence(timeout: 5)
        }
        XCTAssertTrue(enter.exists, "\(ready) not shown")
    }

    private func element(_ id: String) -> XCUIElement {
        app.descendants(matching: .any)[id].firstMatch
    }

    /// Taps "Activer le Travel Mode" on the page the demo opened.
    private func tapTurnOnTravel() {
        let enter = element("settings.travel.enter")
        XCTAssertTrue(enter.waitForExistence(timeout: Self.uiTimeout), "no Activer button")
        var swipes = 0
        while !enter.isHittable, swipes < 4 {
            app.swipeUp()
            swipes += 1
        }
        XCTAssertTrue(enter.isEnabled, "Activer is disabled on the demo account")
        enter.tap()
    }

    private func waitForPaywall() {
        XCTAssertTrue(element("pro.paywall").waitForExistence(timeout: Self.uiTimeout), "no paywall")
    }

    func testTravelModeOpensPaywallWithContext() throws {
        launch(["-CleonStoreFake", "YES"])
        tapTurnOnTravel()
        waitForPaywall()
        let context = element("pro.paywall.context")
        XCTAssertTrue(context.waitForExistence(timeout: Self.uiTimeout))
        XCTAssertEqual(context.label, "Travel Mode fait partie de Cleon Pro.")
    }

    /// "Tu voyages ? > Oui" opens Travel Mode in a sheet of its own: the paywall must appear over it.
    func testTravelSheetOpensPaywall() throws {
        launch(["-CleonStoreFake", "YES"], opening: ["-OnePassDemoPage", "travelEnter"])
        waitForPaywall()
        XCTAssertEqual(element("pro.paywall.context").label, "Travel Mode fait partie de Cleon Pro.")
        element("pro.paywall.close").tap()
        XCTAssertTrue(element("pro.paywall").waitForNonExistence(timeout: Self.uiTimeout), "paywall still open after Fermer")
    }

    func testPurchaseAnnualUnlocks() throws {
        launch(["-CleonStoreFake", "YES"])
        tapTurnOnTravel()
        waitForPaywall()
        element("pro.paywall.card.annual").tap()
        let buy = element("pro.paywall.buy")
        XCTAssertTrue(buy.isEnabled, "buy is disabled with the fake store")
        buy.tap()
        XCTAssertTrue(element("pro.paywall").waitForNonExistence(timeout: Self.uiTimeout), "paywall still open after the purchase")
        tapTurnOnTravel()
        XCTAssertTrue(element("settings.travel.confirm").waitForExistence(timeout: Self.uiTimeout), "no travel confirmation after buying")
        XCTAssertFalse(element("pro.paywall").exists, "the paywall came back after buying")
    }

    func testNoProductsShowsFallbackAndDisabledBuy() throws {
        launch(["-CleonStoreNoProducts", "YES"])
        tapTurnOnTravel()
        waitForPaywall()
        let annual = element("pro.paywall.card.annual")
        XCTAssertTrue(annual.waitForExistence(timeout: Self.uiTimeout))
        XCTAssertTrue(annual.label.contains("34,99"), "no fallback price in: \(annual.label)")
        XCTAssertFalse(element("pro.paywall.buy").isEnabled, "buy is enabled with no product")
        XCTAssertTrue(element("pro.paywall.restore").isEnabled)
    }

    func testRestoreButtonExists() throws {
        launch(["-CleonStoreFake", "YES"])
        tapTurnOnTravel()
        waitForPaywall()
        XCTAssertTrue(element("pro.paywall.restore").waitForExistence(timeout: Self.uiTimeout))
    }

    // MARK: - Réglages plan card

    private static let rootArguments = ["-OnePassDemoSettings", "YES"]

    private func launchSettingsRoot(rx: Bool = false) {
        launch(["-CleonStoreFake", "YES"], opening: Self.rootArguments, ready: "settings.plan", rx: rx)
    }

    /// Scrolls until the card is on screen (the RX page is taller than the iPad window at large sizes).
    private func card() -> XCUIElement {
        let card = element("settings.plan")
        XCTAssertTrue(card.waitForExistence(timeout: Self.uiTimeout), "no plan card")
        return card
    }

    func testSettingsCardShowsUpgradeWhenFree() throws {
        launchSettingsRoot()
        let card = card()
        XCTAssertTrue(card.label.contains("Passer à Pro"), "card reads: \(card.label)")
        XCTAssertFalse(element("settings.plan.manage").exists, "manage row on the free plan")
        card.tap()
        waitForPaywall()
        XCTAssertFalse(element("pro.paywall.context").label.contains("Travel Mode"), "a feature context without a feature")
    }

    func testSettingsCardShowsProAfterPurchase() throws {
        launchSettingsRoot()
        card().tap()
        waitForPaywall()
        element("pro.paywall.card.annual").tap()
        element("pro.paywall.buy").tap()
        XCTAssertTrue(element("pro.paywall").waitForNonExistence(timeout: Self.uiTimeout), "paywall still open after the purchase")
        let card = card()
        XCTAssertTrue(card.label.contains("Cleon Pro · annuel"), "card reads: \(card.label)")
        XCTAssertFalse(card.label.contains("Passer à Pro"), "still offers the upgrade: \(card.label)")
        XCTAssertTrue(element("settings.plan.manage").waitForExistence(timeout: Self.uiTimeout), "no manage row on a paid plan")
    }

    func testRXSettingsCardOpensPaywallThenShowsPlan() throws {
        launchSettingsRoot(rx: true)
        let card = card()
        XCTAssertTrue(card.label.contains("Passer à Pro"), "card reads: \(card.label)")
        card.tap()
        waitForPaywall()
        element("pro.paywall.card.annual").tap()
        element("pro.paywall.buy").tap()
        XCTAssertTrue(element("pro.paywall").waitForNonExistence(timeout: Self.uiTimeout), "paywall still open after the purchase")
        let paid = self.card()
        XCTAssertTrue(paid.label.contains("Cleon Pro · annuel"), "card reads: \(paid.label)")
        paid.tap()
        XCTAssertTrue(element("rx.plan").waitForExistence(timeout: Self.uiTimeout), "plan page not pushed")
        XCTAssertTrue(element("rx.plan.manage").waitForExistence(timeout: Self.uiTimeout), "no manage row on the plan page")
    }

    // MARK: - Badges and downgrade

    private static let generalArguments = ["-OnePassDemoSettings", "YES", "-OnePassDemoSettingsPage", "general"]

    /// Free plan: gated rows carry the "Pro" badge, the ungated ones do not.
    func testFreePlanShowsProBadgesOnGatedRows() throws {
        launch(["-CleonStoreFake", "YES"])
        XCTAssertTrue(element("pro.badge.travelMode").firstMatch.waitForExistence(timeout: Self.uiTimeout), "no Pro badge on Travel Mode")
        XCTAssertEqual(element("pro.badge.travelMode").firstMatch.label, "Pro")
        if let path = ProcessInfo.processInfo.environment["CLEON_BADGE_SHOT"] {
            try app.screenshot().pngRepresentation.write(to: URL(fileURLWithPath: path))
        }
    }

    /// Pro plan: no badge, and the gated row opens the picker instead of the paywall.
    func testProPlanShowsNoBadges() throws {
        launch(["-CleonStoreFake", "YES", "-CleonStoreFakeTier", "pro"])
        XCTAssertFalse(element("pro.badge.travelMode").exists, "a Pro badge on a Pro plan")
        tapTurnOnTravel()
        XCTAssertTrue(element("settings.travel.confirm").waitForExistence(timeout: Self.uiTimeout), "no travel confirmation on Pro")
        XCTAssertFalse(element("pro.paywall").exists)
    }

    /// Pro plan, a custom wallpaper, then the plan expires while the app runs: the wallpaper goes
    /// back to the default and the vault stays open (no lock screen, Réglages still up).
    /// MCP and the SSH agent only exist on the Mac (Réglages > Développeur), so the iPad run
    /// proves the controller on the appearance switch; the MCP and SSH decisions are covered by
    /// VaultKit `DowngradeTests`.
    func testPlanExpiryResetsWallpaperAndKeepsVaultOpen() throws {
        launch(
            ["-CleonStoreFake", "YES", "-CleonStoreFakeTier", "pro"], opening: Self.generalArguments, ready: "settings.wallpaper",
            rx: true)
        let row = element("settings.wallpaper")
        XCTAssertEqual(row.value as? String, "auto")
        row.tap()
        let tile = element("rx.wallpaper.wp-soma-2")
        XCTAssertTrue(tile.waitForExistence(timeout: Self.uiTimeout), "no wallpaper tile")
        tile.tap()
        element("rx.wallpaper.close").tap()
        XCTAssertTrue(waitForValue(of: row, "wp-soma-2"), "wallpaper not applied: \(String(describing: row.value))")
        // The plan ends.
        notify_post("me.somalabs.onepass.debug.expireFakeStore")
        XCTAssertTrue(waitForValue(of: row, "auto"), "wallpaper not reset: \(String(describing: row.value))")
        XCTAssertTrue(row.exists, "Réglages closed")
        XCTAssertFalse(app.secureTextFields.firstMatch.exists, "the vault locked")
        XCTAssertFalse(element("pro.paywall").exists, "a paywall opened on its own")
    }

    /// Free plan: the picker opens, the default wallpaper is free to pick, any other one opens the
    /// paywall over the picker (the picker is a sheet with its own host).
    func testFreePlanPicksDefaultWallpaperButNotOthers() throws {
        launch(["-CleonStoreFake", "YES"], opening: Self.generalArguments, ready: "settings.wallpaper", rx: true)
        element("settings.wallpaper").tap()
        let other = element("rx.wallpaper.wp-soma-2")
        XCTAssertTrue(other.waitForExistence(timeout: Self.uiTimeout), "the picker did not open on the free plan")
        element("rx.wallpaper.auto").tap()
        XCTAssertFalse(element("pro.paywall").waitForExistence(timeout: 2), "the default wallpaper opened the paywall")
        other.tap()
        waitForPaywall()
        element("pro.paywall.close").tap()
        XCTAssertTrue(element("pro.paywall").waitForNonExistence(timeout: Self.uiTimeout))
        element("rx.wallpaper.close").tap()
        XCTAssertEqual(element("settings.wallpaper").value as? String, "auto")
    }

    private func waitForValue(of element: XCUIElement, _ expected: String) -> Bool {
        let deadline = Date().addingTimeInterval(Self.uiTimeout)
        while Date() < deadline {
            if element.value as? String == expected { return true }
            Thread.sleep(forTimeInterval: 0.3)
        }
        return false
    }
}
