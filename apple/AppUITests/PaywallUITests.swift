import XCTest
import notify

/// The Cléon Pro paywall, reached from the first gate (Réglages > Travel Mode > Activer), on the
/// demo account in a store build with the offer switched on (`-CleonStoreBuild YES -CleonProForce
/// YES`: UI tests never ask the server). StoreKit is not driven: `-CleonStoreFake YES` offers the
/// six products at their fallback prices and buys at once, `-CleonStoreNoProducts YES` offers
/// none. Debug only.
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
        ready: String = "settings.travel.enter", rx: Bool = false, reset: Bool = true,
        openingSidebar: Bool = false, storeBuild: Bool = true, scrollToReady: Bool = false
    ) {
        app = XCUIApplication()
        app.launchArguments += [
            "-OnePassTestIsolation", "YES", "-OnePassUITestReset", reset ? "YES" : "NO", "-OnePassDemoData", "YES", "-OnePassRX", rx ? "YES" : "NO",
            "-OnePassDemoBiometrics", "NO", "-OnePassDemoCrypto", "NO",
            "-AppleLanguages", "(fr)", "-AppleLocale", "fr_FR",
        ] + (storeBuild ? ["-CleonStoreBuild", "YES", "-CleonProForce", "YES"] : []) + openingArguments + storeArguments
        app.launch()
        // The demo opens Réglages on Travel Mode by itself. A lock screen (the demo auto-locks
        // when idle) takes the demo password.
        let enter = element(ready)
        let field = app.secureTextFields.firstMatch
        let deadline = Date().addingTimeInterval(Self.seedTimeout)
        var sidebarOpened = !openingSidebar
        var swipes = 0
        var waited = false
        while !enter.exists, Date() < deadline {
            if field.exists {
                field.tap()
                field.typeText("demo-onepass-2026\n")
            } else if !sidebarOpened, app.searchFields.firstMatch.exists {
                openSidebar()
                sidebarOpened = true
            } else if scrollToReady, waited, swipes < 6 {
                // A row low on the page (Général > Fond d'écran on the folded iPhone Duo) is not
                // built until the list scrolls to it.
                app.swipeUp()
                swipes += 1
                continue
            }
            _ = enter.waitForExistence(timeout: 5)
            waited = true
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
        XCTAssertEqual(context.label, "Travel Mode fait partie de Cléon Pro.")
    }

    /// "Tu voyages ? > Oui" opens Travel Mode in a sheet of its own: the paywall must appear over it.
    func testTravelSheetOpensPaywall() throws {
        launch(["-CleonStoreFake", "YES"], opening: ["-OnePassDemoPage", "travelEnter"])
        waitForPaywall()
        XCTAssertEqual(element("pro.paywall.context").label, "Travel Mode fait partie de Cléon Pro.")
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

    /// Prices come from the App Store only: until it answers, the cards show a placeholder that
    /// VoiceOver reads as loading, never a made-up amount, and the buy button stays off.
    func testNoProductsHidesPricesAndDisablesBuy() throws {
        launch(["-CleonStoreNoProducts", "YES"])
        tapTurnOnTravel()
        waitForPaywall()
        let annual = element("pro.paywall.card.annual")
        XCTAssertTrue(annual.waitForExistence(timeout: Self.uiTimeout))
        XCTAssertTrue(annual.label.contains("Prix en cours de chargement"), "no loading price in: \(annual.label)")
        for amount in ["34,99", "€", "$", "0000"] {
            XCTAssertFalse(annual.label.contains(amount), "a price shows before the store answered: \(annual.label)")
        }
        XCTAssertTrue(element("pro.paywall.unavailable").exists, "no line saying purchases are unavailable")
        XCTAssertFalse(element("pro.paywall.buy").isEnabled, "buy is enabled with no product")
        XCTAssertTrue(element("pro.paywall.restore").isEnabled)
    }

    /// A failed purchase brings its problem card on screen (on a short screen it sits under the
    /// plans, below the fold) with Réessayer and "Signaler le problème".
    func testFailedPurchaseShowsProblemCardOnScreen() throws {
        launch(["-CleonStoreFake", "YES", "-CleonStoreFakeFail", "YES"])
        tapTurnOnTravel()
        waitForPaywall()
        shot("cleon-paywall-v2")
        element("pro.paywall.buy").tap()
        let card = element("pro.paywall.error")
        XCTAssertTrue(card.waitForExistence(timeout: Self.uiTimeout), "no problem card after a failed purchase")
        let retry = element("pro.paywall.error.retry")
        XCTAssertTrue(waitUntilHittable(retry), "the problem card stayed below the fold")
        // Above the buy bar, not hidden under it.
        let buy = element("pro.paywall.buy")
        XCTAssertLessThanOrEqual(retry.frame.maxY, buy.frame.minY, "Réessayer sits under the buy bar")
        XCTAssertTrue(element("pro.paywall").exists, "the paywall closed on a failure")
        XCTAssertTrue(element("pro.paywall.close").isHittable, "Fermer went away with the scroll")
        shot("cleon-paywall-failure-v2")
    }

    /// Fermer stays on screen while the plans scroll (it used to leave with the navigation bar).
    func testScrollingKeepsClose() throws {
        launch(["-CleonStoreFake", "YES"])
        tapTurnOnTravel()
        waitForPaywall()
        app.swipeUp()
        app.swipeUp()
        XCTAssertTrue(waitUntilHittable(element("pro.paywall.close")), "Fermer went away with the scroll")
        element("pro.paywall.close").tap()
        XCTAssertTrue(element("pro.paywall").waitForNonExistence(timeout: Self.uiTimeout), "paywall still open after Fermer")
    }

    private func waitUntilHittable(_ element: XCUIElement) -> Bool {
        let deadline = Date().addingTimeInterval(Self.uiTimeout)
        while Date() < deadline {
            if element.exists, element.isHittable { return true }
            Thread.sleep(forTimeInterval: 0.3)
        }
        return false
    }

    func testRestoreButtonExists() throws {
        launch(["-CleonStoreFake", "YES"])
        tapTurnOnTravel()
        waitForPaywall()
        XCTAssertTrue(element("pro.paywall.restore").waitForExistence(timeout: Self.uiTimeout))
    }

    /// Apple's paywall rules: restore, terms and privacy sit beside the buy button, and the consumer
    /// paywall carries no external purchase link (the team link lives on the Business variant).
    func testPaywallHasRestoreTermsAndPrivacy() throws {
        launch(["-CleonStoreFake", "YES"])
        tapTurnOnTravel()
        waitForPaywall()
        for id in ["pro.paywall.restore", "pro.paywall.terms", "pro.paywall.privacy", "pro.paywall.legal"] {
            XCTAssertTrue(element(id).waitForExistence(timeout: Self.uiTimeout), "no \(id) on the paywall")
        }
        XCTAssertFalse(element("pro.paywall.team").exists, "an external team link beside the purchase buttons")
    }

    /// A Pro subscriber who meets a Famille gate is offered Famille, and on the Pro tab only what is
    /// above the annual plan they own: the lifetime purchase, no second annual or monthly plan.
    func testPaywallOffersOnlyProductsAboveWhatIsOwned() throws {
        launch(
            ["-CleonStoreFake", "YES", "-CleonStoreFakeTier", "pro"],
            opening: ["-OnePassDemoSettings", "YES", "-OnePassDemoSettingsPage", "family"], ready: "family.create")
        element("family.create").tap()
        waitForPaywall()
        XCTAssertTrue(element("pro.paywall.card.annual").waitForExistence(timeout: Self.uiTimeout), "no Famille annual card")
        let picker = element("pro.paywall.plan")
        XCTAssertTrue(picker.exists, "no plan picker while two plans are on offer")
        picker.buttons["Pro"].tap()
        XCTAssertTrue(element("pro.paywall.card.lifetime").waitForExistence(timeout: Self.uiTimeout), "no Pro lifetime card")
        XCTAssertFalse(element("pro.paywall.card.annual").exists, "the owned annual plan is on sale again")
        XCTAssertFalse(element("pro.paywall.card.monthly").exists, "a lower plan is on sale")
    }

    /// No paywall during the onboarding, in a store build.
    func testOnboardingNeverShowsThePaywall() throws {
        app = XCUIApplication()
        app.launchArguments += [
            "-OnePassTestIsolation", "YES", "-OnePassUITestReset", "YES", "-OnePassRX", "NO", "-AppleLanguages", "(fr)",
            "-AppleLocale", "fr_FR", "-CleonStoreBuild", "YES", "-CleonProForce", "YES", "-CleonStoreFake", "YES", "-CleonFirstUse", "2026-01-01",
        ]
        app.launch()
        XCTAssertTrue(app.buttons["onboarding.create"].waitForExistence(timeout: Self.uiTimeout), "the onboarding did not open")
        XCTAssertFalse(element("pro.paywall").waitForExistence(timeout: 5), "the paywall showed during the onboarding")
        XCTAssertFalse(element("pro.offer").exists, "the Pro card showed during the onboarding")
    }

    /// Receiving a share is never paid: accepting an invitation opens no paywall.
    func testAcceptingAShareInvitationStaysFree() throws {
        launch(
            ["-CleonStoreFake", "YES", "-OnePassDemoSharing", "YES"],
            opening: ["-OnePassDemoSettings", "YES", "-OnePassDemoSettingsPage", "contacts"], ready: "sharing.invites",
            scrollToReady: true)
        element("sharing.invites").tap()
        let accept = element("sharing.invites.accept")
        XCTAssertTrue(accept.waitForExistence(timeout: Self.uiTimeout), "no invitation to accept")
        accept.tap()
        XCTAssertFalse(element("pro.paywall").waitForExistence(timeout: 4), "accepting a share opened the paywall")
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
        XCTAssertTrue(card.label.contains("Cléon Pro · annuel"), "card reads: \(card.label)")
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
        XCTAssertTrue(paid.label.contains("Cléon Pro · annuel"), "card reads: \(paid.label)")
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
            rx: true, scrollToReady: true)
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
        launch(["-CleonStoreFake", "YES"], opening: Self.generalArguments, ready: "settings.wallpaper", rx: true, scrollToReady: true)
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

    // MARK: - Home card

    private static let cardArguments = ["-CleonStoreFake", "YES", "-CleonFirstUse", "2026-01-01"]

    /// The demo has well over 20 items; `-CleonFirstUse` puts the first unlock months back.
    private func launchHome(rx: Bool = false, reset: Bool = true) {
        launch(Self.cardArguments, opening: [], ready: "pro.offer", rx: rx, reset: reset, openingSidebar: true)
    }

    /// The iPad in portrait folds the sidebar (the home of the iPad) behind its toggle, at the top
    /// left of the list column.
    private func openSidebar() {
        app.coordinate(withNormalizedOffset: CGVector(dx: 0.037, dy: 0.045)).tap()
    }

    func testHomeCardOpensPaywallThenCloseHidesItForGood() throws {
        launchHome()
        element("pro.offer.open").tap()
        waitForPaywall()
        XCTAssertTrue(element("pro.paywall.context").label.hasPrefix("Mots de passe, passkeys"), "context reads: \(element("pro.paywall.context").label)")
        element("pro.paywall.close").tap()
        XCTAssertTrue(element("pro.paywall").waitForNonExistence(timeout: Self.uiTimeout), "paywall still open after Fermer")
        XCTAssertTrue(element("pro.offer").exists, "the card left without being closed")
        element("pro.offer.dismiss").tap()
        XCTAssertTrue(element("pro.offer").waitForNonExistence(timeout: Self.uiTimeout), "card still shown after its close button")
        app.terminate()
        // Same isolated store, no reset: the close must have been kept.
        app.launchArguments[app.launchArguments.firstIndex(of: "-OnePassUITestReset")! + 1] = "NO"
        app.launch()
        unlockIfNeeded()
        XCTAssertTrue(app.searchFields.firstMatch.waitForExistence(timeout: Self.uiTimeout))
        openSidebar()
        XCTAssertTrue(element("autofill.tip").waitForExistence(timeout: Self.uiTimeout), "the sidebar did not open")
        XCTAssertFalse(element("pro.offer").waitForExistence(timeout: 8), "the card came back after a relaunch")
    }

    func testHomeCardHiddenBeforeTwoWeeks() throws {
        app = XCUIApplication()
        app.launchArguments += [
            "-OnePassTestIsolation", "YES", "-OnePassUITestReset", "YES", "-OnePassDemoData", "YES", "-OnePassRX", "NO",
            "-OnePassDemoBiometrics", "NO", "-OnePassDemoCrypto", "NO", "-AppleLanguages", "(fr)", "-AppleLocale", "fr_FR",
            "-CleonStoreBuild", "YES", "-CleonProForce", "YES", "-CleonStoreFake", "YES",
        ]
        app.launch()
        unlockIfNeeded()
        XCTAssertTrue(app.searchFields.firstMatch.waitForExistence(timeout: Self.seedTimeout))
        openSidebar()
        XCTAssertTrue(element("autofill.tip").waitForExistence(timeout: Self.uiTimeout), "the sidebar did not open")
        XCTAssertFalse(element("pro.offer").waitForExistence(timeout: 8), "the card shows on the first day")
    }

    // MARK: - Source build

    /// No `-CleonStoreBuild`: an AGPL build from source has every feature unlocked, so there is no
    /// plan card in Réglages, no Pro badge, no Home offer card (despite `-CleonFirstUse` months
    /// back) and Travel Mode turns on with no paywall.
    func testSourceBuildShowsNoPaywall() throws {
        let sources = ["-CleonStoreFake", "YES", "-CleonFirstUse", "2026-01-01"]
        // Réglages root: no plan card.
        launch(sources, opening: Self.rootArguments, ready: "settings.general", storeBuild: false)
        XCTAssertFalse(element("settings.plan").waitForExistence(timeout: 3), "a plan card in a source build")
        shot("task-9-source-settings")
        app.terminate()
        // Travel Mode page: no badge, Activer goes straight through.
        launch(sources, storeBuild: false)
        XCTAssertFalse(element("pro.badge.travelMode").exists, "a Pro badge in a source build")
        shot("task-9-source-travel")
        tapTurnOnTravel()
        XCTAssertTrue(element("settings.travel.confirm").waitForExistence(timeout: Self.uiTimeout), "no travel confirmation")
        XCTAssertFalse(element("pro.paywall").exists, "a paywall in a source build")
        app.terminate()
        // Home: no offer card.
        launch(sources, opening: [], ready: "autofill.tip", openingSidebar: true, storeBuild: false)
        XCTAssertFalse(element("pro.offer").waitForExistence(timeout: 8), "the Home card shows in a source build")
        shot("task-9-source-home")
    }

    /// Writes a screenshot to `$CLEON_SHOT_DIR/<name>.png` when that variable is set.
    private func shot(_ name: String) {
        guard let dir = ProcessInfo.processInfo.environment["CLEON_SHOT_DIR"] else { return }
        try? app.screenshot().pngRepresentation.write(to: URL(fileURLWithPath: "\(dir)/\(name).png"))
    }

    private func unlockIfNeeded() {
        let field = app.secureTextFields.firstMatch
        if field.waitForExistence(timeout: 20) {
            field.tap()
            field.typeText("demo-onepass-2026\n")
        }
    }
}
