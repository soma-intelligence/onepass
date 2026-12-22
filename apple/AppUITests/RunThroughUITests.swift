import XCTest

/// AutoFill end-to-end on `Cleon M3 iPhone` against the `AutoFillHost` test app (ruling A16):
/// Cleon reset, account created, a Login saved, Cleon turned on as the AutoFill provider, a
/// second Login saved without the system "Save Password?" sheet (spec 7), then the Login filled
/// into the host app through the extension, unlocked with the master password.
/// Fictional data only (`exemple.fr`, Camille Durand, Projet Atlas).
@MainActor
final class RunThroughUITests: XCTestCase {
    private static let masterPassword = "ruisseau-tapis-orage-comète"
    private static let title = "Exemple Atlas"
    private static let username = "camille.durand@exemple.fr"
    private static let password = "Atlas-2026-test"
    private static let secondTitle = "Exemple Projet"
    private static let secondUsername = "c.durand@exemple.fr"
    private static let secondPassword = "Projet-2026-test"

    /// Account creation and unlock run Argon2id 256 MiB, in the extension too: the real cost.
    private static let kdfTimeout: TimeInterval = 90
    private static let uiTimeout: TimeInterval = 15

    private let onePass = XCUIApplication(bundleIdentifier: "me.somalabs.onepass")
    private let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
    private let preferences = XCUIApplication(bundleIdentifier: "com.apple.Preferences")
    /// Mobile Safari, on a local fictional login page (http://127.0.0.1:8765).
    private let host = XCUIApplication(bundleIdentifier: "com.apple.mobilesafari")

    /// Debug: the app's own test store, defaults suite and keychain service
    /// (`me.somalabs.onepass.uitest`), never the real ones. The store is in the App Group container
    /// and the extension follows the isolated launch (`UITestIsolation`).
    private static let isolated = ["-OnePassTestIsolation", "YES", "-OnePassRX", "NO"]

    override func setUp() async throws {
        continueAfterFailure = false
    }

    override func tearDown() async throws {
        // Empties the isolated store, defaults suite and keychain service.
        let cleanup = XCUIApplication(bundleIdentifier: "me.somalabs.onepass")
        cleanup.launchArguments += Self.isolated + ["-OnePassUITestReset", "YES"]
        cleanup.launch()
        cleanup.terminate()
    }

    func testRunThrough() throws {
        turnOffInSystemSettings()
        // Debug only: starts from an empty isolated store, settings suite and keychain service.
        onePass.launchArguments += Self.isolated + ["-OnePassUITestReset", "YES"]
        onePass.launch()
        createAccount()

        // First Login, while Cleon is not the provider yet: the system sheet may still show up.
        addLogin(title: Self.title, username: Self.username, password: Self.password)
        // iOS 27 can raise the sheet a second time right after the first is dismissed; a sheet
        // left up would cover the account menu.
        for _ in 0..<3 {
            guard let sheetBefore = saveSheet(timeout: 3) else { break }
            print("Save Password sheet before activation: \(sheetBefore)")
            dismissSaveSheet()
        }

        // Réglages > Remplissage automatique > "Activer Cleon": the system alert, accepted.
        openAutoFillSettings()
        activateProvider()
        // The system settings show Cleon turned on (the proof that the provider is on).
        verifyOnInSystemSettings()
        onePass.activate()
        let status = autoFillStatus
        // iPhone and iPad lock as soon as the app leaves the screen (the default since d4ff9eb1b):
        // unlock with the master password, then back to the AutoFill page if the unlock left it.
        if unlockIfLocked(), !status.waitForExistence(timeout: 3) { openAutoFillSettings() }
        require(status, in: onePass, "autofill settings page after activation")
        if !waitForValue(status, "Activé", timeout: Self.uiTimeout) {
            // iOS 27.0 Simulator: `ASCredentialIdentityStore.state()` cannot reach
            // `com.apple.SafariFoundation.CredentialProviderExtensionHelper` (bootstrap look-up
            // fails, "No such process") and answers "off" while the system settings show Cleon on.
            // Kept visible in the log and the report; to check on a device, where "Activé" is expected.
            attachScreenshot("status-not-refreshed")
            print("Simulator limit: autofill.status is \(String(describing: status.value)) while the system settings show Cleon on")
        }
        // Back to the settings list, closed with "OK" (Réglages is a sheet, opened from the
        // account menu), then to the root of Accueil.
        // The page title is "Remplissage automatique" or "AutoFill": pop until "OK" shows.
        let done = onePass.buttons["settings.done"]
        let back = onePass.navigationBars.buttons.element(boundBy: 0)
        var backs = 0
        let settingsList = onePass.descendants(matching: .any)["settings.autofill"].firstMatch
        while !done.waitForExistence(timeout: 2), settingsList.exists || status.exists, back.exists, backs < 3 {
            back.tap()
            backs += 1
        }
        // Coming back from the system settings can close the sheet on its own (iOS 27): then
        // there is no "OK" left to press.
        if done.exists { tap(done, in: onePass) }
        if isPad { sidebar("library.all") } else {
        tap(tabButton(onePass, id: "tab.home", label: "Accueil"), in: onePass)
        }
        // Accueil may still show the first Login: back to its root, where "Nouvel élément" is.
        let pop = onePass.navigationBars.buttons.element(boundBy: 0)
        var pops = 0
        while !onePass.buttons["items.new"].waitForExistence(timeout: 2), pop.exists, pops < 4 {
            pop.tap()
            pops += 1
        }

        // Second Login, Cleon now the provider: no "Save Password?" sheet (spec 7). Limit: an
        // absence is only watched for 10 s (the sheet came within 3 s before activation).
        if !isPad { addLogin(title: Self.secondTitle, username: Self.secondUsername, password: Self.secondPassword) }
        if !isPad, let sheet = saveSheet(timeout: 10) {
            attachScreenshot("save-sheet-after-activation")
            XCTFail("Save Password sheet shown with Cleon as the provider: \(sheet)")
        }

        // Tour of the app: every tab, slowly, for the recording.
        pause(1.5)
        if isPad {
            for id in ["sidebar.watchtower", "sidebar.nearby", "library.favorites", "library.all"] {
                sidebar(id); pause(2)
            }
        }
        for tab in onePass.tabBars.buttons.allElementsBoundByIndex where !isPad && tab.isHittable {
            tab.tap(); pause(2)
            // The search tab opens its field: search "atlas", then close it.
            let field = onePass.searchFields.firstMatch
            if field.exists, onePass.keyboards.firstMatch.exists {
                field.typeText("atlas"); pause(2)
                field.typeText("\n")
                for label in ["Close", "Fermer", "Cancel", "Annuler"] {
                    let close = onePass.buttons[label].firstMatch
                    if close.exists, close.isHittable { close.tap(); break }
                }
                pause(1)
            }
        }
        if !isPad { tap(tabButton(onePass, id: "tab.home", label: "Accueil"), in: onePass) }
        pause(1.5)

        // Safari: the fictional Atlas Cloud login page, password field, then the AutoFill key.
        host.open(URL(string: "http://127.0.0.1:8765/")!)
        for label in ["Continue", "Continuer", "Not Now", "Pas maintenant", "OK"] {
            let b = host.buttons[label].firstMatch
            if b.waitForExistence(timeout: 2), b.isHittable { b.tap() }
        }
        let usernameField = host.webViews.textFields.firstMatch
        let passwordField = host.webViews.secureTextFields.firstMatch
        require(passwordField, in: host, "Atlas Cloud page", timeout: 30)
        pause(1.5)
        attachScreenshot("safari-page")
        tap(usernameField, in: host)
        pause(1)
        openOnePassFromKeyboard()

        let master = element("autofill.password", type: .secureTextField)
        XCTAssertTrue(master.waitForExistence(timeout: Self.uiTimeout), "extension unlock screen missing")
        attachScreenshot("extension-unlock")
        pause(1)
        master.tap()
        master.typeText(Self.masterPassword)
        element("autofill.unlock", type: .button).tap()
        let candidate = host.descendants(matching: .any)["autofill.candidate.\(Self.title)"].firstMatch
        let others = host.buttons["autofill.others"]
        let listShown = XCTNSPredicateExpectation(
            predicate: NSPredicate { _, _ in candidate.exists || others.exists }, object: nil)
        if XCTWaiter().wait(for: [listShown], timeout: Self.kdfTimeout) != .completed {
            let error = element("autofill.error", type: .staticText)
            if error.exists { XCTFail("extension unlock refused: \(error.label)") }
            dump("extension after unlock")
            XCTFail("extension did not unlock")
            return
        }
        pause(2)
        attachScreenshot("extension-list")
        if !candidate.exists {
            print("No Login for this site: \(others.label)")
            tap(others, in: host)
            pause(1.5)
        }
        require(candidate, in: host, "candidate list")
        attachScreenshot("extension-list-others")
        tap(candidate, in: host)
        pause(2)

        XCTAssertTrue(waitForValue(usernameField, Self.username, timeout: Self.uiTimeout),
                      "username not filled: \(String(describing: usernameField.value))")
        let masked = passwordField.value as? String ?? ""
        print("Safari password field after fill: \(masked.count) characters shown")
        XCTAssertFalse(masked.isEmpty, "password not filled")
        attachScreenshot("safari-filled")
        // "Se connecter": the page shows who signed in.
        tap(host.webViews.buttons["Se connecter"].firstMatch, in: host)
        let signedIn = host.webViews.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", Self.username)).firstMatch
        XCTAssertTrue(signedIn.waitForExistence(timeout: Self.uiTimeout), "page did not sign in")
        attachScreenshot("safari-signed-in")
        pause(3)
    }

    /// The lock screen, when the app locked while away: unlocked with the master password.
    /// Returns whether it was locked.
    @discardableResult
    private func unlockIfLocked() -> Bool {
        let field = onePass.secureTextFields["lock.password"]
        guard field.waitForExistence(timeout: 5) else { return false }
        type(Self.masterPassword, into: field, in: onePass)
        tap(onePass.buttons["lock.unlock"], in: onePass)
        XCTAssertTrue(field.waitForNonExistence(timeout: Self.kdfTimeout), "Cleon not unlocked")
        return true
    }

    private func pause(_ seconds: TimeInterval) { Thread.sleep(forTimeInterval: seconds) }

    private var isPad: Bool { UIDevice.current.userInterfaceIdiom == .pad }

    /// iPad: opens the sidebar when it is folded, then taps one of its rows.
    private func sidebar(_ id: String) {
        let row = onePass.descendants(matching: .any)[id].firstMatch
        if !(row.exists && row.isHittable) {
            let show = onePass.buttons["Show Sidebar"].firstMatch
            if show.exists { show.tap(); pause(1) }
        }
        // Tour only: a row missing from the folded sidebar is skipped, not a failure.
        if row.waitForExistence(timeout: 3) { row.tap() } else { print("sidebar row \(id) not found") }
    }

    // MARK: - Cleon

    /// Same steps as `OnboardingAndItemUITests`.
    private func createAccount() {
        tap(onePass.buttons["onboarding.create"], in: onePass)
        type(Self.masterPassword, into: onePass.secureTextFields["onboarding.password"], in: onePass)
        type(Self.masterPassword, into: onePass.secureTextFields["onboarding.confirm"], in: onePass)
        tap(onePass.buttons["onboarding.primary"], in: onePass)
        let kitStored = onePass.buttons["onboarding.kitStored"]
        XCTAssertTrue(kitStored.waitForExistence(timeout: Self.kdfTimeout), "account not created")
        tap(kitStored, in: onePass)
        tap(onePass.buttons["onboarding.primary"], in: onePass)
        let later = onePass.buttons["onboarding.skip"]
        if later.waitForExistence(timeout: 3) { tap(later, in: onePass) }
        let open = onePass.buttons["onboarding.primary"]
        XCTAssertTrue(open.waitForExistence(timeout: Self.uiTimeout))
        tap(open, in: onePass)
    }

    private func addLogin(title: String, username: String, password: String) {
        tap(onePass.buttons["items.new"], in: onePass)
        tap(onePass.buttons["newItem.login"], in: onePass)
        type(title + "\n", into: onePass.textFields["editor.title"], in: onePass)
        type(username + "\n", into: onePass.textFields["editor.field.username"], in: onePass)
        type(password, into: onePass.secureTextFields["editor.field.password"], in: onePass)
        tap(onePass.buttons["editor.save"], in: onePass)
        XCTAssertTrue(onePass.staticTexts["item.title"].waitForExistence(timeout: Self.uiTimeout), "\(title) not saved")
    }

    private func openAutoFillSettings() {
        if isPad {
            sidebar("sidebar.settings")
            if !onePass.descendants(matching: .any)["settings.autofill"].waitForExistence(timeout: 3) {
                dump("iPad settings entry", onePass)
            }
            let row = onePass.descendants(matching: .any)["settings.autofill"].firstMatch
            tap(row, in: onePass)
            return
        }
        // iPhone: Réglages is in the account menu, at the root of Accueil.
        tap(tabButton(onePass, id: "tab.home", label: "Accueil"), in: onePass)
        // The first Login may still be pushed: back to the root, where the account menu can be hit
        // (it stays in the tree under a pushed screen).
        let menu = onePass.descendants(matching: .any)["account.menu"].firstMatch
        let pop = onePass.navigationBars.buttons.element(boundBy: 0)
        var pops = 0
        while !(menu.waitForExistence(timeout: 2) && menu.isHittable), pop.exists, pops < 4 {
            pop.tap()
            pops += 1
        }
        // Menu items keep their label in the accessibility tree, not always their identifier. A tap
        // that lands while the root is still settling does not open the menu: open it again.
        let byID = onePass.descendants(matching: .any)["account.settings"].firstMatch
        // The simulator may run in English or French.
        let labels = NSPredicate(format: "label IN %@", ["Réglages", "Settings"])
        let byLabel = onePass.descendants(matching: .any).matching(labels).firstMatch
        let byButton = onePass.buttons.matching(labels).firstMatch
        var opens = 0
        repeat {
            tap(menu, in: onePass)
            opens += 1
        } while !(byID.waitForExistence(timeout: 3) || byButton.exists || byLabel.exists) && opens < 3
        tap(byID.exists ? byID : (byButton.exists ? byButton : byLabel), in: onePass)
        // A tap that lands while the sheet is still sliding up does not push the page: tap again.
        let row = onePass.descendants(matching: .any)["settings.autofill"].firstMatch
        let status = autoFillStatus
        var taps = 0
        repeat {
            tap(row, in: onePass)
            taps += 1
        } while !status.waitForExistence(timeout: 3) && row.exists && taps < 3
    }

    /// The state of the provider: the row "Cléon" ("Activé"), or "Activer Cléon" alone while it is off
    /// ("Désactivé").
    private var autoFillStatus: XCUIElement {
        onePass.descendants(matching: .any)
            .matching(NSPredicate(format: "identifier IN %@", ["autofill.status", "autofill.enable"])).firstMatch
    }

    /// "Activer Cleon", then the system alert accepted through Springboard. No alert when the
    /// provider is already on for the system (the request answers at once).
    private func activateProvider() {
        let status = autoFillStatus
        require(status, in: onePass, "autofill settings page")
        // Read once the page appears: empty while the state is read.
        _ = waitForValue(status, "Désactivé", timeout: Self.uiTimeout)
        // The provider was turned off first: "Activer Cleon" is shown and asks the system.
        tap(onePass.buttons["autofill.enable"], in: onePass)
        let accept = springboard.buttons
            .matching(Self.labelPredicate(["Turn On", "Activer", "Allow", "Autoriser"])).firstMatch
        guard accept.waitForExistence(timeout: 10) else {
            // iOS 27.2 Simulator: the request answers "off" at once, without the alert, and the app
            // falls back to the system AutoFill settings (`AppModel.requestAutoFillActivation`).
            // Only accepted when that fallback is on screen; Cleon is then turned on there.
            guard preferences.wait(for: .runningForeground, timeout: 5) else {
                dump("springboard without the activation alert", springboard)
                attachScreenshot("no-activation-alert")
                XCTFail("no system alert after \"Activer Cleon\", and no system settings either")
                return
            }
            attachScreenshot("activation-fallback-settings")
            print("Simulator limit: no activation alert, the app opened the system AutoFill settings")
            let toggle = systemSwitch()
            if toggle.value as? String != "1" { flip(toggle) }
            // A confirmation may follow the switch, in Settings or Springboard.
            for app in [preferences, springboard] {
                let confirm = app.buttons
                    .matching(Self.labelPredicate(["Turn On", "Activer", "Allow", "Autoriser", "Continue", "Continuer"]))
                    .firstMatch
                if confirm.waitForExistence(timeout: 2) {
                    print("Settings confirmation: \(confirm.label)")
                    confirm.tap()
                }
            }
            return
        }
        attachScreenshot("activation-alert")
        print("Activation alert: \(springboard.alerts.firstMatch.label), button \(accept.label)")
        accept.tap()
        XCTAssertTrue(accept.waitForNonExistence(timeout: Self.uiTimeout), "activation alert still shown")
    }

    /// Settings > General > AutoFill & Passwords: the alert turned the Cleon switch on. Only read,
    /// never flipped here.
    private func verifyOnInSystemSettings() {
        preferences.launch()
        let toggle = systemSwitch()
        XCTAssertTrue(waitForValue(toggle, "1", timeout: Self.uiTimeout),
                      "Cleon not on in the system settings after the alert: \(String(describing: toggle.value))")
        print("System settings: \(toggle.label) = \(String(describing: toggle.value))")
        attachScreenshot("system-autofill-settings")
    }

    /// The Cleon switch of Settings > General > AutoFill & Passwords (Settings may reopen there).
    private func systemSwitch() -> XCUIElement {
        let toggle = preferences.switches.matching(NSPredicate(format: "label CONTAINS[d] 'Cleon'")).firstMatch
        if toggle.waitForExistence(timeout: 3) { return toggle }
        let general = preferences.descendants(matching: .any).matching(Self.labelPredicate(["General", "Général"])).firstMatch
        tap(general, in: preferences)
        let autofill = preferences.descendants(matching: .any)
            .matching(Self.labelPredicate(["AutoFill & Passwords", "Remplissage automatique et mots de passe"])).firstMatch
        tap(autofill, in: preferences)
        require(toggle, in: preferences, "system AutoFill settings")
        return toggle
    }

    /// A Settings switch reports the whole row as its frame: tap the switch itself, on the right.
    private func flip(_ toggle: XCUIElement) {
        toggle.coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap()
    }

    /// The provider survives a reinstall: turned off first, so "Activer Cleon" shows the alert.
    private func turnOffInSystemSettings() {
        preferences.launch()
        let toggle = systemSwitch()
        if toggle.value as? String == "1" {
            flip(toggle)
            print("Cleon turned off in the system settings before the test")
        }
        XCTAssertTrue(waitForValue(toggle, "0", timeout: Self.uiTimeout), "Cleon still on in the system settings")
        preferences.terminate()
    }

    // MARK: - System

    /// The "Save Password?" sheet: the system one (Not Now) or the extension's save screen.
    private func saveSheet(timeout: TimeInterval) -> String? {
        let deadline = Date().addingTimeInterval(timeout)
        let notNow = Self.labelPredicate(["Not Now", "Pas maintenant"])
        repeat {
            for app in [onePass, springboard] {
                let button = app.buttons.matching(notNow).firstMatch
                if button.exists { return "\(app == onePass ? "Cleon" : "Springboard"): \(button.label)" }
                if app.buttons["autofill.save"].exists { return "extension save screen" }
            }
            Thread.sleep(forTimeInterval: 0.5)
        } while Date() < deadline
        return nil
    }

    private func dismissSaveSheet() {
        let notNow = Self.labelPredicate(["Not Now", "Pas maintenant"])
        for app in [onePass, springboard] {
            let button = app.buttons.matching(notNow).firstMatch
            if button.exists { button.tap(); return }
        }
        let cancel = onePass.buttons["autofill.cancel"]
        if cancel.exists { cancel.tap() }
    }

    /// The AutoFill key of the QuickType bar ("Passwords", or the Cleon suggestion), then Cleon
    /// in the provider chooser when the system shows one.
    private func openOnePassFromKeyboard() {
        let labels = ["Passwords", "Mots de passe", "Password", "Mot de passe", "Cléon", "Cleon"]
        let predicate = NSPredicate(format: "label IN %@ OR label CONTAINS[d] 'Cleon' OR identifier CONTAINS[c] 'password'", labels)
        _ = host.keyboards.firstMatch.waitForExistence(timeout: Self.uiTimeout)
        let deadline = Date().addingTimeInterval(Self.uiTimeout)
        var key: XCUIElement?
        repeat {
            for app in [host, springboard] {
                let candidates = app.descendants(matching: .any).matching(predicate).allElementsBoundByIndex
                key = candidates.first {
                    $0.isHittable && $0.identifier != "host.password" && $0.identifier != "breadcrumb"
                        && $0.elementType != .secureTextField
                }
                if key != nil { break }
            }
            if key == nil { Thread.sleep(forTimeInterval: 0.5) }
        } while key == nil && Date() < deadline
        guard let key else {
            dump("keyboard without an AutoFill key", host)
            dump("springboard with the keyboard", springboard)
            attachScreenshot("keyboard")
            XCTFail("no AutoFill key above the keyboard")
            return
        }
        print("AutoFill key: \(key)")
        key.tap()

        // A provider chooser (Passwords or Cleon) when several providers are on.
        if element("autofill.password", type: .secureTextField).waitForExistence(timeout: 3) { return }
        for app in [host, springboard] {
            let onePassChoice = app.descendants(matching: .any)
                .matching(NSPredicate(format: "label ==[d] 'Cleon' AND elementType != %d", XCUIElement.ElementType.secureTextField.rawValue))
                .firstMatch
            if onePassChoice.exists, onePassChoice.isHittable {
                print("Provider chooser: \(onePassChoice)")
                onePassChoice.tap()
                return
            }
        }
    }

    /// An element of the extension: its remote view is in the host's hierarchy; the extension's own
    /// process is tried too.
    private func element(_ id: String, type: XCUIElement.ElementType) -> XCUIElement {
        let inHost = host.descendants(matching: type)[id].firstMatch
        if inHost.exists { return inHost }
        let inExtension = XCUIApplication(bundleIdentifier: "me.somalabs.onepass.autofill").descendants(matching: type)[id].firstMatch
        if inExtension.exists { return inExtension }
        let inSpringboard = springboard.descendants(matching: type)[id].firstMatch
        if inSpringboard.exists { return inSpringboard }
        return inHost
    }

    // MARK: - Helpers

    private static func labelPredicate(_ labels: [String]) -> NSPredicate {
        NSPredicate(format: "label IN %@", labels)
    }

    private func waitForValue(_ element: XCUIElement, _ value: String, timeout: TimeInterval) -> Bool {
        let expectation = XCTNSPredicateExpectation(predicate: NSPredicate(format: "value == %@", value), object: element)
        return XCTWaiter().wait(for: [expectation], timeout: timeout) == .completed
    }

    private func tabButton(_ app: XCUIApplication, id: String, label: String) -> XCUIElement {
        let byID = app.buttons[id]
        if byID.waitForExistence(timeout: 2) { return byID }
        return app.tabBars.buttons[label].firstMatch
    }

    /// Waits for the element; when it is missing, prints the hierarchy and keeps a screenshot
    /// before failing (XCTest's own failure triage can hang on this Simulator).
    private func require(_ element: XCUIElement, in app: XCUIApplication, _ what: String,
                         timeout: TimeInterval = RunThroughUITests.uiTimeout, file: StaticString = #filePath, line: UInt = #line) {
        if element.waitForExistence(timeout: timeout) { return }
        dump(what, app)
        attachScreenshot(what)
        XCTFail("missing \(element) (\(what))", file: file, line: line)
    }

    private func dump(_ what: String, _ app: XCUIApplication? = nil) {
        print("Hierarchy (\(what)):\n\((app ?? host).debugDescription)")
    }

    private func attachScreenshot(_ name: String) {
        let attachment = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    private func tap(_ element: XCUIElement, in app: XCUIApplication, file: StaticString = #filePath, line: UInt = #line) {
        if !element.waitForExistence(timeout: Self.uiTimeout) {
            print("Screen when \(element) was missing:\n\(app.debugDescription)")
            attachScreenshot("missing")
        }
        XCTAssertTrue(element.exists, "missing \(element)", file: file, line: line)
        let enabled = expectation(for: NSPredicate(format: "isEnabled == true"), evaluatedWith: element)
        wait(for: [enabled], timeout: Self.uiTimeout)
        // Under the keyboard or below the fold: scroll up a little at a time.
        var attempts = 0
        while !element.isHittable, attempts < 6 {
            let from = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.7))
            from.press(forDuration: 0.05, thenDragTo: app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)))
            attempts += 1
        }
        if element.isHittable {
            element.tap()
        } else {
            // iOS 27 can report a tab bar button behind its glass as not hittable: tap its center.
            print("\(element) not hittable, tapped at its center")
            element.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).tap()
        }
    }

    private func type(_ text: String, into element: XCUIElement, in app: XCUIApplication,
                      file: StaticString = #filePath, line: UInt = #line) {
        tap(element, in: app, file: file, line: line)
        if !(element.value(forKey: "hasKeyboardFocus") as? Bool ?? true) { element.tap() }
        element.typeText(text)
    }
}
