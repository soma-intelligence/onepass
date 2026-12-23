import XCTest

/// The personalized onboarding (v2) from the first screen to Accueil, on the demo store
/// (`-OnePassDemoData YES -OnePassDemoOnboarding YES`: temporary store, in-memory keychain, the
/// fictional export on the import step). It creates the vault with the real Argon2id and runs the
/// real Watchtower on the imported items.
///
/// `TEST_RUNNER_ONBOARDING_SHOTS_DIR=<folder>` on the xcodebuild line also writes one PNG per
/// screen there. Fictional data only (`exemple.fr`, Camille Durand).
@MainActor
final class OnboardingV2UITests: XCTestCase {
    private static let password = "ruisseau-tapis-orage-comète"
    private static let kdfTimeout: TimeInterval = 120
    private static let uiTimeout: TimeInterval = 15
    private static let launch = [
        "-OnePassDemoData", "YES", "-OnePassDemoOnboarding", "YES",
        "-AppleLanguages", "(fr)", "-AppleLocale", "fr_FR",
    ]

    private var shotIndex = 0

    override func setUp() async throws {
        continueAfterFailure = false
    }

    func testPersonalizedOnboardingToHome() throws {
        let app = XCUIApplication()
        app.launchArguments += Self.launch
        app.launch()
        let primary = app.buttons["onboarding.primary"]

        // Bienvenue: "Créer un coffre".
        let create = app.buttons["onboarding.create"]
        XCTAssertTrue(create.waitForExistence(timeout: Self.uiTimeout))
        sleep(3)
        shot("welcome")
        tap(create)

        // Prénom.
        let name = app.textFields["onboarding.v2.name"]
        XCTAssertTrue(name.waitForExistence(timeout: Self.uiTimeout))
        type("Camille", into: name)
        shot("name")
        tap(primary)

        // The three questions.
        choose(app, ["remember", "codes"], shot: "q-goals")
        choose(app, ["mac"], shot: "q-devices")
        choose(app, ["couple"], shot: "q-people")

        // Import: the demo export, counted before any vault exists.
        tap(app.buttons["onboarding.v2.source.demo"])
        shot("import-sources")
        tap(primary)
        let count = app.staticTexts["onboarding.v2.import.count"].firstMatch
        XCTAssertTrue(count.waitForExistence(timeout: Self.uiTimeout))
        shot("import-count")
        XCTAssertEqual(count.label, "24 éléments")
        tap(primary)

        // Mot de passe maître, then the vault (Argon2id) with the import inside.
        XCTAssertTrue(app.secureTextFields["onboarding.password"].waitForExistence(timeout: Self.uiTimeout))
        type(Self.password + "\n", into: app.secureTextFields["onboarding.password"])
        app.secureTextFields["onboarding.confirm"].typeText(Self.password)
        shot("password")
        tap(primary)
        let created = app.descendants(matching: .any)["onboarding.v2.vault.created"]
        XCTAssertTrue(created.waitForExistence(timeout: Self.kdfTimeout), "vault not created")
        sleep(1)
        shot("vault-ready")
        turnOnBiometrics(app)
        tap(primary)

        // Secret Key and Emergency Kit. No copy in iCloud Keychain here: it cannot wait.
        let kitStored = app.buttons["onboarding.kitStored"]
        XCTAssertTrue(kitStored.waitForExistence(timeout: Self.uiTimeout), "no Emergency Kit step")
        XCTAssertFalse(app.buttons["onboarding.skip"].exists, "the only copy of the key can be skipped")
        shot("secret-key")
        tap(kitStored)
        tap(primary)

        // Étapes: the real Watchtower on the import, then what to do.
        XCTAssertTrue(app.staticTexts["onboarding.v2.plan.title"].waitForExistence(timeout: Self.uiTimeout))
        XCTAssertTrue(primary.waitForEnabled(timeout: 60), "Watchtower never finished")
        XCTAssertTrue(app.descendants(matching: .any)["onboarding.v2.plan.reused"].firstMatch.waitForExistence(timeout: Self.uiTimeout),
                      "no step for the reused passwords of the demo export")
        shot("steps")
        tap(primary)

        // The letter: a page of text, its two buttons already there.
        XCTAssertTrue(app.descendants(matching: .any)["onboarding.v2.letter"].firstMatch.waitForExistence(timeout: Self.uiTimeout))
        XCTAssertTrue(app.descendants(matching: .any)["onboarding.v2.letter.reply"].firstMatch.exists, "no way to reply")
        shot("letter")
        XCTAssertEqual(primary.label, "Ouvrir Cléon")
        tap(primary)

        // Accueil with the plan card.
        let plan = app.descendants(matching: .any)["rx.home.plan"]
        XCTAssertTrue(plan.waitForExistence(timeout: 30), "no plan card on Accueil")
        sleep(2)
        shot("home")
        if !plan.isHittable { app.swipeUp() }
        sleep(1)
        shot("home-plan")
    }

    /// The questions can be left in one tap, from any of them: no plan is shown at the end, and
    /// "back" from the import returns to the question.
    func testQuestionsCanBeSkipped() throws {
        let app = XCUIApplication()
        app.launchArguments += Self.launch
        app.launch()
        tap(app.buttons["onboarding.create"])
        let name = app.textFields["onboarding.v2.name"]
        XCTAssertTrue(name.waitForExistence(timeout: Self.uiTimeout))
        type("Camille", into: name)
        tap(app.buttons["onboarding.primary"])
        let option = app.buttons["onboarding.v2.option.remember"]
        XCTAssertTrue(option.waitForExistence(timeout: Self.uiTimeout))
        shot("skip-questions")
        tap(app.buttons["onboarding.skip"])
        let demo = app.buttons["onboarding.v2.source.demo"]
        XCTAssertTrue(demo.waitForExistence(timeout: Self.uiTimeout), "the questions did not end")
        tap(app.buttons["onboarding.back"])
        XCTAssertTrue(option.waitForExistence(timeout: Self.uiTimeout), "back did not return to the question")
    }

    /// The key has a copy in iCloud Keychain: the Emergency Kit step still shows, and "Plus tard"
    /// opens the app without the kit.
    func testEmergencyKitStepCanWaitWithTheKeyInICloud() throws {
        let app = XCUIApplication()
        app.launchArguments += Self.launch + ["-OnePassDemoICloudKey", "YES"]
        app.launch()
        let primary = app.buttons["onboarding.primary"]
        let skip = app.buttons["onboarding.skip"]
        tap(app.buttons["onboarding.create"])
        type("Camille", into: app.textFields["onboarding.v2.name"])
        tap(primary)
        XCTAssertTrue(app.buttons["onboarding.v2.option.remember"].waitForExistence(timeout: Self.uiTimeout))
        tap(skip)
        XCTAssertTrue(app.buttons["onboarding.v2.source.demo"].waitForExistence(timeout: Self.uiTimeout))
        tap(skip)
        type(Self.password + "\n", into: app.secureTextFields["onboarding.password"])
        app.secureTextFields["onboarding.confirm"].typeText(Self.password)
        tap(primary)
        let created = app.descendants(matching: .any)["onboarding.v2.vault.created"]
        XCTAssertTrue(created.waitForExistence(timeout: Self.kdfTimeout), "vault not created")
        shot("icloud-vault-ready")
        tap(primary)

        XCTAssertTrue(app.buttons["onboarding.kitStored"].waitForExistence(timeout: Self.uiTimeout), "no Emergency Kit step")
        XCTAssertFalse(primary.isEnabled, "the kit counts as stored before the person says so")
        XCTAssertEqual(skip.label, "Plus tard")
        shot("icloud-secret-key")
        tap(skip)
        XCTAssertTrue(skip.waitForNonExistence(timeout: Self.uiTimeout), "Plus tard did not leave the onboarding")
        XCTAssertFalse(primary.exists, "still in the onboarding")
        sleep(2)
        shot("icloud-home")
    }

    /// "Nouveautés" says once that Cléon no longer locks by itself, with the setting right there, also
    /// when the version number did not move.
    func testAutoLockNoticeAfterAnUpdate() throws {
        let app = XCUIApplication()
        app.launchArguments += [
            "-OnePassDemoData", "YES", "-OnePassDemoBiometrics", "NO", "-OnePassAutoLockNoticeSeen", "NO",
            "-OnePassWhatsNewLastSeenVersion", "0.3.0", "-AppleLanguages", "(fr)", "-AppleLocale", "fr_FR",
        ]
        app.launch()
        let delay = app.descendants(matching: .any)["whatsNew.autoLock"].firstMatch
        XCTAssertTrue(delay.waitForExistence(timeout: Self.kdfTimeout), "no auto-lock notice")
        sleep(1)
        shot("auto-lock-notice")
        delay.tap()
        let hour = app.buttons["1 heure"].firstMatch
        XCTAssertTrue(hour.waitForExistence(timeout: Self.uiTimeout), "the menu has no delays")
        hour.tap()
        XCTAssertTrue(app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS '1 heure' OR value CONTAINS '1 heure'"))
            .firstMatch.waitForExistence(timeout: Self.uiTimeout), "the delay did not change")
        XCTAssertTrue(delay.exists, "the row left once a delay was picked")
        shot("auto-lock-picked")
        app.buttons["whatsNew.done"].tap()
        XCTAssertTrue(delay.waitForNonExistence(timeout: Self.uiTimeout), "the sheet did not close")
    }

    /// One tap on an option and one on Continue, with nothing between them: each step advances.
    func testContinueRightAfterAChoice() throws {
        let app = XCUIApplication()
        app.launchArguments += Self.launch
        app.launch()
        tap(app.buttons["onboarding.create"])
        let name = app.textFields["onboarding.v2.name"]
        XCTAssertTrue(name.waitForExistence(timeout: Self.uiTimeout))
        type("Camille", into: name)
        tap(app.buttons["onboarding.primary"])
        let steps = ["remember", "mac", "couple"]
        for (index, option) in steps.enumerated() {
            let choice = app.buttons["onboarding.v2.option.\(option)"]
            XCTAssertTrue(choice.waitForExistence(timeout: Self.uiTimeout), "\(option) not shown")
            sleep(1)
            let first = center(of: choice, in: app), second = center(of: app.buttons["onboarding.primary"], in: app)
            first.tap()
            second.tap()
            let next = index + 1 < steps.count
                ? app.buttons["onboarding.v2.option.\(steps[index + 1])"] : app.buttons["onboarding.v2.source.demo"]
            XCTAssertTrue(next.waitForExistence(timeout: 5), "Continue ignored right after \(option)")
        }
    }

    // MARK: - Helpers

    /// "Activer" on the Face ID row answers: on, or an error that says why. Never nothing.
    private func turnOnBiometrics(_ app: XCUIApplication) {
        let turnOn = app.buttons["onboarding.enableBiometrics"]
        guard turnOn.waitForExistence(timeout: 2) else { return }
        turnOn.tap()
        let on = app.descendants(matching: .any)["onboarding.enableBiometrics.on"]
        let error = app.descendants(matching: .any)["onboarding.error"]
        let answered = XCTNSPredicateExpectation(
            predicate: NSPredicate { _, _ in on.exists || error.exists }, object: nil)
        XCTAssertEqual(XCTWaiter().wait(for: [answered], timeout: 20), .completed, "Face ID row without an answer")
        shot("vault-ready-face-id")
    }

    private func center(of element: XCUIElement, in app: XCUIApplication) -> XCUICoordinate {
        let frame = element.frame
        return app.coordinate(withNormalizedOffset: .zero).withOffset(CGVector(dx: frame.midX, dy: frame.midY))
    }

    private func choose(_ app: XCUIApplication, _ options: [String], shot name: String) {
        for option in options { tap(app.buttons["onboarding.v2.option.\(option)"]) }
        shot(name)
        tap(app.buttons["onboarding.primary"])
    }

    private func shot(_ name: String) {
        shotIndex += 1
        let label = String(format: "%02d-%@", shotIndex, name)
        let screenshot = XCUIScreen.main.screenshot()
        let attachment = XCTAttachment(screenshot: screenshot)
        attachment.name = label
        attachment.lifetime = .keepAlways
        add(attachment)
        if let folder = ProcessInfo.processInfo.environment["ONBOARDING_SHOTS_DIR"], !folder.isEmpty {
            let url = URL(fileURLWithPath: folder).appendingPathComponent(label + ".png")
            try? screenshot.pngRepresentation.write(to: url)
        }
    }

    private func tap(_ element: XCUIElement, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertTrue(element.waitForExistence(timeout: Self.uiTimeout), "missing \(element)", file: file, line: line)
        XCTAssertTrue(element.waitForEnabled(timeout: Self.uiTimeout), "disabled \(element)", file: file, line: line)
        var attempts = 0
        while !element.isHittable, attempts < 6 {
            let app = XCUIApplication()
            let from = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.7))
            from.press(forDuration: 0.05, thenDragTo: app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.45)))
            attempts += 1
        }
        element.tap()
    }

    private func type(_ text: String, into element: XCUIElement, file: StaticString = #filePath, line: UInt = #line) {
        tap(element, file: file, line: line)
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
