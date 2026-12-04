import XCTest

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

    private func launch(_ storeArguments: [String], opening openingArguments: [String] = ["-OnePassDemoSettings", "YES", "-OnePassDemoSettingsPage", "travel"]) {
        app = XCUIApplication()
        app.launchArguments += [
            "-OnePassTestIsolation", "YES", "-OnePassUITestReset", "YES", "-OnePassDemoData", "YES", "-OnePassRX", "NO",
            "-OnePassDemoBiometrics", "NO", "-OnePassDemoCrypto", "NO",
            "-AppleLanguages", "(fr)", "-AppleLocale", "fr_FR", "-CleonStoreBuild", "YES",
        ] + openingArguments + storeArguments
        app.launch()
        // The demo opens Réglages on Travel Mode by itself. A lock screen (the demo auto-locks
        // when idle) takes the demo password.
        let enter = element("settings.travel.enter")
        let field = app.secureTextFields.firstMatch
        let deadline = Date().addingTimeInterval(Self.seedTimeout)
        while !enter.exists, Date() < deadline {
            if field.exists {
                field.tap()
                field.typeText("demo-onepass-2026\n")
            }
            _ = enter.waitForExistence(timeout: 5)
        }
        XCTAssertTrue(enter.exists, "Travel Mode settings not shown")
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
}
