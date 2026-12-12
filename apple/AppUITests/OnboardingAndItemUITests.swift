import XCTest

/// End-to-end flow on the iPhone simulator (spec 10): create an account with the real Argon2id
/// (256 MiB), add a Login, find it by search, lock (the lock screen asks the master password only),
/// unlock, then relaunch the app: the same password-only lock screen.
/// Fictional data only (`exemple.fr`, Camille Durand, Projet Atlas).
@MainActor
final class OnboardingAndItemUITests: XCTestCase {
    private static let password = "ruisseau-tapis-orage-comète"
    private static let title = "Exemple Atlas"
    private static let username = "camille.durand@exemple.fr"

    /// Account creation and unlock run Argon2id 256 MiB: the real cost, never lowered for the test.
    private static let kdfTimeout: TimeInterval = 90
    private static let uiTimeout: TimeInterval = 15

    /// Debug: the app's own test store, defaults suite and keychain service
    /// (`me.somalabs.onepass.uitest`), never the real ones. The app is
    /// localized: the labels below are checked in French, its source language, whatever the
    /// language of the simulator.
    private static let isolated = [
        "-OnePassTestIsolation", "YES", "-AppleLanguages", "(fr)", "-AppleLocale", "fr_FR", "-OnePassRX", "NO",
    ]

    override func setUp() async throws {
        continueAfterFailure = false
    }

    override func tearDown() async throws {
        // Empties the isolated store, defaults suite and keychain service.
        let cleanup = XCUIApplication()
        cleanup.launchArguments += Self.isolated + ["-OnePassUITestReset", "YES"]
        cleanup.launch()
        cleanup.terminate()
    }

    func testCreateAccountAddLoginLockUnlock() throws {
        let app = XCUIApplication()
        // Starts from an empty isolated store.
        app.launchArguments += Self.isolated + ["-OnePassUITestReset", "YES"]
        app.launch()

        // Bienvenue (personal is assumed: no device question).
        tap(app.buttons["onboarding.create"])

        // Mot de passe maître: the button stays off, and says why, until every rule is met.
        let primary = app.buttons["onboarding.primary"]
        XCTAssertTrue(primary.waitForExistence(timeout: Self.uiTimeout))
        XCTAssertFalse(primary.isEnabled, "Continuer enabled before a password")
        XCTAssertTrue(app.staticTexts["onboarding.hint"].exists, "no reason under a disabled Continuer")
        // Return moves to the confirmation (scrolled into view above the keyboard).
        type(Self.password + "\n", into: app.secureTextFields["onboarding.password"])
        let confirm = app.secureTextFields["onboarding.confirm"]
        confirm.typeText("x")
        XCTAssertTrue(app.descendants(matching: .any)["onboarding.mismatch"].waitForExistence(timeout: Self.uiTimeout),
                      "no inline mismatch")
        XCTAssertFalse(primary.isEnabled, "Continuer enabled with a mismatch")
        confirm.typeText(XCUIKeyboardKey.delete.rawValue + Self.password)
        XCTAssertTrue(primary.waitForEnabled(timeout: Self.uiTimeout), "Continuer still off with every rule met")
        for rule in ["length", "strength", "match"] {
            let row = app.descendants(matching: .any)["onboarding.rule.\(rule)"].firstMatch
            XCTAssertEqual(row.value as? String, "fait", "rule \(rule) not met")
        }
        tap(primary)

        // Secret Key and Emergency Kit: shown once the account exists (Argon2id).
        let kitStored = app.buttons["onboarding.kitStored"]
        XCTAssertTrue(kitStored.waitForExistence(timeout: Self.kdfTimeout), "account not created")
        tap(kitStored)
        tap(app.buttons["onboarding.primary"])

        // Biometrics: "Plus tard" (the step is skipped where no Secure Enclave is available).
        let later = app.buttons["onboarding.skip"]
        if later.waitForExistence(timeout: 3) { tap(later) }

        // Terminé: "Ouvrir Cleon".
        let open = app.buttons["onboarding.primary"]
        XCTAssertTrue(open.waitForExistence(timeout: Self.uiTimeout))
        XCTAssertEqual(open.label, "Ouvrir Cleon")
        tap(open)

        // New Login.
        tap(app.buttons["items.new"])
        tap(app.buttons["newItem.login"])
        // Return closes the keyboard so the next fields are on screen.
        type(Self.title + "\n", into: app.textFields["editor.title"])
        type(Self.username + "\n", into: app.textFields["editor.field.username"])
        tap(app.buttons["editor.generate.password"])
        let generated = app.staticTexts["generator.value"]
        XCTAssertTrue(generated.waitForExistence(timeout: Self.uiTimeout))
        XCTAssertFalse(generated.label.trimmingCharacters(in: .whitespaces).isEmpty, "no password generated")
        tap(app.buttons["generator.use"])
        // The generated password is in the field (a secure field shows bullets).
        let passwordField = app.secureTextFields["editor.field.password"]
        XCTAssertTrue(passwordField.waitForExistence(timeout: Self.uiTimeout))
        XCTAssertTrue((passwordField.value as? String ?? "").contains("•"), "generated password not in the field")
        tap(app.buttons["editor.save"])

        // Saved: its detail is shown, then the row is in the list.
        XCTAssertTrue(app.staticTexts["item.title"].waitForExistence(timeout: Self.uiTimeout), "item not saved")
        // iOS never offers "Save Password?" for the generated password, whatever the AutoFill
        // provider: the secret fields are empty as they leave the screen (ruling X24). Watched 10 s,
        // the sheet fades in 1 to 4 s after the editor closes when it comes; no dismissal is kept.
        if let sheet = SaveSheetWatch.firstSighting(in: app) {
            XCTFail("system \"Save Password?\" sheet after the Login was saved: \(sheet)")
        }
        // The tab bar's round search tab (2026-12-12).
        let search = app.buttons.matching(NSPredicate(format: "identifier == %@ OR label IN %@", "tab.search", ["Rechercher", "Search"])).firstMatch
        tap(search)
        XCTAssertTrue(row(app).waitForExistence(timeout: Self.uiTimeout), "row missing after save")

        // Search: a query that matches nothing hides the row, then "atlas" finds it.
        // iOS 26 search tab: the field opens when the tab is chosen (tapped again if needed).
        let field = app.searchFields.firstMatch
        if !field.waitForExistence(timeout: 3) { search.tap() }
        tap(field)
        field.typeText("zzqx")
        XCTAssertTrue(app.staticTexts["search.empty"].waitForExistence(timeout: Self.uiTimeout), "no empty state")
        XCTAssertFalse(row(app).exists, "row shown for a query that does not match")
        let clear = field.buttons.firstMatch
        if clear.exists {
            clear.tap()
        } else {
            field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: 4))
        }
        field.typeText("atlas")
        XCTAssertTrue(row(app).waitForExistence(timeout: Self.uiTimeout), "search did not find the item")
        XCTAssertFalse(app.staticTexts["search.empty"].exists)
        XCTAssertTrue((field.value as? String ?? "").localizedCaseInsensitiveContains("atlas"))

        // Leave the search (its close button brings the tab bar back).
        field.typeText("\n")
        let home = tabButton(app, id: "tab.home", label: "Accueil")
        for label in ["Fermer", "Annuler", "Close", "Cancel"] where !home.isHittable {
            let close = app.buttons[label].firstMatch
            if close.exists, close.isHittable { close.tap() }
        }

        // Lock from the account menu (on the Accueil tab).
        tap(home)
        let back = app.navigationBars.buttons.element(boundBy: 0)
        let menu = app.descendants(matching: .any)["account.menu"].firstMatch
        var pops = 0
        while !menu.waitForExistence(timeout: 2), back.exists, pops < 4 {
            back.tap()
            pops += 1
        }
        tap(menu)
        // Menu items keep their label in the accessibility tree, not always their identifier.
        let lockItem = app.descendants(matching: .any)["account.lock"].firstMatch
        tap(lockItem.waitForExistence(timeout: 2) ? lockItem : app.buttons["Verrouiller"].firstMatch)

        // The lock screen asks the master password only, never the Secret Key.
        assertPasswordOnlyLockScreen(app)
        unlock(app)

        // The item is still there. The empty search lists the items opened this session, and
        // those are forgotten on lock: it is found by its name.
        searchAtlas(app)
        XCTAssertTrue(row(app).waitForExistence(timeout: Self.uiTimeout), "row missing after unlock")

        // Relaunched (same isolated store, no reset): the same password-only lock screen.
        app.terminate()
        let relaunched = XCUIApplication()
        relaunched.launchArguments += Self.isolated
        relaunched.launch()
        assertPasswordOnlyLockScreen(relaunched)
        unlock(relaunched)
        searchAtlas(relaunched)
        XCTAssertTrue(row(relaunched).waitForExistence(timeout: Self.uiTimeout), "row missing after relaunch")
    }

    /// Search, open a result, come back: the field keeps "atlas" and the filtered results stay
    /// under it, never the Accueil dashboard (with its "Activer Cleon" card) below a live query.
    /// Debug seed: `-OnePassDebugItem none` unlocks the fictional account and adds its items.
    func testSearchResultBackKeepsResults() throws {
        let app = XCUIApplication()
        app.launchArguments += Self.isolated + ["-OnePassUITestReset", "YES", "-OnePassDebugItem", "none"]
        app.launch()

        // The tab bar's round search tab (2026-12-12).
        let search = app.buttons.matching(NSPredicate(format: "identifier == %@ OR label IN %@", "tab.search", ["Rechercher", "Search"])).firstMatch
        XCTAssertTrue(search.waitForExistence(timeout: Self.kdfTimeout), "debug account not unlocked")
        let seeded = app.descendants(matching: .any)["list.row.Forge Atlas"].firstMatch
        tap(search)
        // Before a query the search screen shows its category tiles (f09227ed), no rows.
        let loginTile = app.descendants(matching: .any)["search.browse.login"].firstMatch
        XCTAssertTrue(loginTile.waitForExistence(timeout: Self.kdfTimeout), "search screen not shown")

        let field = app.searchFields.firstMatch
        if !field.waitForExistence(timeout: 3) { search.tap() }
        tap(field)
        field.typeText("atlas")
        let other = app.descendants(matching: .any)["list.row.Codes du portail"].firstMatch
        XCTAssertTrue(seeded.waitForExistence(timeout: Self.kdfTimeout), "debug items not seeded or not found")
        XCTAssertTrue(other.waitForNonExistence(timeout: Self.uiTimeout), "query not applied")

        // Open the result, then come back with the navigation bar's back button.
        tap(seeded)
        XCTAssertTrue(app.staticTexts["item.title"].waitForExistence(timeout: Self.uiTimeout), "detail not shown")
        app.navigationBars.buttons.element(boundBy: 0).tap()

        // Still the search: the query, its results, no dashboard and no AutoFill card below it.
        XCTAssertTrue(seeded.waitForExistence(timeout: Self.uiTimeout), "results gone after coming back")
        XCTAssertTrue((field.value as? String ?? "").localizedCaseInsensitiveContains("atlas"), "query lost")
        XCTAssertFalse(other.exists, "unfiltered list under the query")
        XCTAssertFalse(app.descendants(matching: .any)["autofill.tip"].exists, "AutoFill card shown during a search")
        XCTAssertFalse(app.descendants(matching: .any)["account.menu"].firstMatch.isHittable, "Accueil shown during a search")

        // The tab button left of the field leaves the search for Accueil: the tab bar comes back
        // and the search stays closed, even after moving inside Accueil (a stale search state
        // used to show the field again over the dashboard, keyboard up, tab bar hidden).
        let previousTab = app.buttons["Accueil"].firstMatch
        XCTAssertTrue(previousTab.waitForExistence(timeout: Self.uiTimeout), "no tab button beside the field")
        previousTab.tap()
        let menu = app.descendants(matching: .any)["account.menu"].firstMatch
        let pop = app.navigationBars.buttons.element(boundBy: 0)
        var pops = 0
        while !menu.waitForExistence(timeout: 2), pop.exists, pops < 4 {
            pop.tap()
            pops += 1
        }
        XCTAssertTrue(menu.waitForExistence(timeout: Self.uiTimeout), "Accueil not shown")
        let shot = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        shot.name = "accueil-after-search"
        shot.lifetime = .keepAlways
        add(shot)
        XCTAssertTrue(search.waitForExistence(timeout: Self.uiTimeout) && search.isHittable, "tab bar hidden on Accueil")
        let liveQuery = app.searchFields.matching(NSPredicate(format: "value CONTAINS[c] %@", "atlas")).firstMatch
        XCTAssertFalse(liveQuery.exists, "search query still shown over Accueil")
        XCTAssertFalse(app.keyboards.firstMatch.exists, "keyboard up on Accueil")

        // An item opened from Accueil, then back: still Accueil, no search coming back over it.
        let homeRow = app.descendants(matching: .any)["list.row.Forge Atlas"].firstMatch
        if homeRow.waitForExistence(timeout: 3), homeRow.isHittable {
            homeRow.tap()
            XCTAssertTrue(app.staticTexts["item.title"].waitForExistence(timeout: Self.uiTimeout))
            app.navigationBars.buttons.element(boundBy: 0).tap()
            XCTAssertTrue(menu.waitForExistence(timeout: Self.uiTimeout))
        }
        XCUIDevice.shared.press(.home)
        app.activate()
        // iPhone locks as soon as the app leaves the screen (default since d8e39c80): unlock the
        // debug account (`AppModel.debugPassword`), then Accueil, never the search, comes back.
        let lockField = app.secureTextFields["lock.password"]
        if lockField.waitForExistence(timeout: Self.uiTimeout) {
            type("ruisseau-tapis-orage-comete", into: lockField)
            tap(app.buttons["lock.unlock"])
        }
        XCTAssertTrue(menu.waitForExistence(timeout: Self.kdfTimeout), "Accueil not shown after coming back")
        let again = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        again.name = "accueil-after-item-and-background"
        again.lifetime = .keepAlways
        add(again)
        XCTAssertFalse(liveQuery.exists, "search query back over Accueil")
        XCTAssertFalse(app.keyboards.firstMatch.exists, "keyboard up on Accueil")
        XCTAssertTrue(search.isHittable, "tab bar hidden on Accueil")

        // Rechercher again: the search opens on its own tab, with its results.
        search.tap()
        XCTAssertTrue(app.searchFields.firstMatch.waitForExistence(timeout: Self.uiTimeout), "search did not open")
        XCTAssertFalse(app.descendants(matching: .any)["autofill.tip"].exists, "AutoFill card shown during a search")
        XCTAssertFalse(menu.isHittable, "Accueil shown during a search")
    }

    // MARK: - Demo data

    /// `-OnePassDemoData YES`: the demo account is made at launch (seconds with the real Argon2id,
    /// far more on a busy Mac), and the onboarding never shows meanwhile. Once seeded, the Crypto
    /// screen (`-OnePassDemoList crypto`) shows the demo wallets' balance from recorded answers.
    func testDemoDataOpensTheVaultWithCryptoBalances() throws {
        let app = XCUIApplication()
        app.launchArguments += ["-OnePassDemoData", "YES", "-OnePassRX", "NO", "-OnePassDemoList", "crypto", "-OnePassDemoBiometrics", "NO"]
        app.launch()

        let welcome = app.buttons["onboarding.create"]
        let total = app.descendants(matching: .any)["crypto.total"].firstMatch
        let deadline = Date().addingTimeInterval(Self.kdfTimeout)
        while !total.exists, Date() < deadline {
            XCTAssertFalse(welcome.exists, "onboarding shown while the demo account is made")
            Thread.sleep(forTimeInterval: 0.25)
        }
        XCTAssertTrue(total.exists, "Crypto screen without a total")
        // Recorded answers: a non-zero balance in the user's currency.
        XCTAssertTrue(total.label.contains(where: { ("1"..."9").contains($0) }), "zero crypto total: \(total.label)")
        XCTAssertTrue(app.descendants(matching: .any)["crypto.coin.bitcoin"].firstMatch.exists, "no Bitcoin holding")
        XCTAssertTrue(app.descendants(matching: .any)["crypto.coin.ethereum"].firstMatch.exists, "no Ethereum holding")
    }

    // MARK: - Unfolded iPhone

    /// Showcase of the unfolded layout (recorded for review): two panes, hold to reveal a
    /// password, drag a row to the vault tray, lock then unlock through the vault door. Runs only
    /// on a wide simulator (there is no foldable one), with the demo data.
    func testFoldShowcase() throws {
        let app = XCUIApplication()
        // Demo data (fictional); `-OnePassDemoVaultPassage` locks the demo vault once, then
        // unlocks it through the session (Face ID simulated), so the vault door plays for real.
        app.launchArguments += ["-OnePassDemoData", "YES", "-OnePassRX", "NO", "-OnePassFoldLayout", "YES", "-OnePassDemoVaultPassage", "YES"]
        app.launch()
        try XCTSkipUnless(app.windows.firstMatch.frame.width >= 600, "needs a wide simulator")
        let rows = app.descendants(matching: .any).matching(NSPredicate(format: "identifier BEGINSWITH 'list.row.'"))
        XCTAssertTrue(rows.firstMatch.waitForExistence(timeout: Self.uiTimeout), "fold list missing")
        // The passages play first (about 6 s).
        sleep(7)
        let item = app.descendants(matching: .any)["list.row.Coffre du bureau Atlas"].firstMatch
        XCTAssertTrue(item.waitForExistence(timeout: Self.uiTimeout))
        item.tap()
        sleep(2)
        // Hold the masked password: shown while held, masked on release.
        let masked = app.staticTexts.matching(NSPredicate(format: "value == 'masqué' OR value == 'hidden'")).firstMatch
        if masked.waitForExistence(timeout: Self.uiTimeout) {
            masked.press(forDuration: 2.5)
        }
        sleep(1)
        // Drag a row onto the tray that rises at the bottom.
        let card = app.descendants(matching: .any)["list.row.Carte Visa Exemple"].firstMatch
        if card.waitForExistence(timeout: Self.uiTimeout) {
            let target = app.windows.firstMatch.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.9))
            card.coordinate(withNormalizedOffset: CGVector(dx: 0.3, dy: 0.5))
                .press(forDuration: 1.2, thenDragTo: target, withVelocity: .slow, thenHoldForDuration: 1.0)
        }
        sleep(3)
    }

    // MARK: - Lock screen

    /// Exactly one secure field (the master password), no Secret Key field, no Emergency Kit screen.
    private func assertPasswordOnlyLockScreen(
        _ app: XCUIApplication, file: StaticString = #filePath, line: UInt = #line
    ) {
        let field = app.secureTextFields["lock.password"]
        XCTAssertTrue(field.waitForExistence(timeout: Self.uiTimeout), "no lock screen", file: file, line: line)
        XCTAssertEqual(app.secureTextFields.count, 1, "more than the master password field", file: file, line: line)
        XCTAssertEqual(app.textFields.count, 0, "a text field on the lock screen", file: file, line: line)
        XCTAssertFalse(app.textFields["onboarding.restoreKey"].exists, "Secret Key asked", file: file, line: line)
        XCTAssertFalse(app.staticTexts["onboarding.secretKeyMissing"].exists, file: file, line: line)
    }

    /// Master password then "Déverrouiller" (Argon2id again).
    private func unlock(_ app: XCUIApplication, file: StaticString = #filePath, line: UInt = #line) {
        type(Self.password, into: app.secureTextFields["lock.password"], file: file, line: line)
        tap(app.buttons["lock.unlock"], file: file, line: line)
        let unlocked = tabButton(app, id: "tab.home", label: "Accueil").waitForExistence(timeout: Self.kdfTimeout)
        if !unlocked, app.staticTexts["lock.error"].exists {
            XCTFail("unlock refused: \(app.staticTexts["lock.error"].label)", file: file, line: line)
        }
        XCTAssertTrue(unlocked, "not unlocked", file: file, line: line)
    }

    // MARK: - Helpers

    /// Rechercher, then "atlas" typed unless the row already shows (a query kept from before).
    private func searchAtlas(_ app: XCUIApplication) {
        // The tab bar's round search tab (2026-12-12).
        let search = app.buttons.matching(NSPredicate(format: "identifier == %@ OR label IN %@", "tab.search", ["Rechercher", "Search"])).firstMatch
        tap(search)
        if row(app).waitForExistence(timeout: 2) { return }
        let field = app.searchFields.firstMatch
        if !field.waitForExistence(timeout: 3) { search.tap() }
        tap(field)
        field.typeText("atlas")
    }

    private func row(_ app: XCUIApplication) -> XCUIElement {
        app.descendants(matching: .any)["list.row.\(Self.title)"].firstMatch
    }

    /// A tab of the iOS 26 tab bar, by identifier when the system keeps it, else by its label.
    private func tabButton(_ app: XCUIApplication, id: String, label: String) -> XCUIElement {
        let byID = app.buttons[id]
        if byID.waitForExistence(timeout: 2) { return byID }
        return app.tabBars.buttons[label].firstMatch
    }

    private func tap(_ element: XCUIElement, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertTrue(element.waitForExistence(timeout: Self.uiTimeout), "missing \(element)", file: file, line: line)
        let enabled = expectation(for: NSPredicate(format: "isEnabled == true"), evaluatedWith: element)
        wait(for: [enabled], timeout: Self.uiTimeout)
        // Under the keyboard or below the fold: scroll the form up a little at a time.
        var attempts = 0
        while !element.isHittable, attempts < 6 {
            let app = XCUIApplication()
            let from = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.7))
            from.press(forDuration: 0.05, thenDragTo: app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)))
            attempts += 1
        }
        if !element.isHittable { print("Screen when \(element) was not reachable:\n\(XCUIApplication().debugDescription)") }
        XCTAssertTrue(element.isHittable, "not reachable: \(element)", file: file, line: line)
        element.tap()
    }

    private func type(_ text: String, into element: XCUIElement, file: StaticString = #filePath, line: UInt = #line) {
        tap(element, file: file, line: line)
        // A tap that lands during a transition may not give the focus: tap again once.
        if !(element.value(forKey: "hasKeyboardFocus") as? Bool ?? true) { element.tap() }
        element.typeText(text)
    }
}

private extension XCUIElement {
    func waitForEnabled(timeout: TimeInterval) -> Bool {
        let enabled = XCTNSPredicateExpectation(predicate: NSPredicate(format: "isEnabled == true"), object: self)
        return XCTWaiter().wait(for: [enabled], timeout: timeout) == .completed
    }
}
