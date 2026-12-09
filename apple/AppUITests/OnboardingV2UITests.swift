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

        // Bienvenue: the self-filling card, "Commencer".
        XCTAssertTrue(primary.waitForExistence(timeout: Self.uiTimeout))
        sleep(3)
        shot("welcome")
        tap(primary)

        // Prénom.
        let name = app.textFields["onboarding.v2.name"]
        XCTAssertTrue(name.waitForExistence(timeout: Self.uiTimeout))
        type("Camille", into: name)
        shot("name")
        tap(primary)

        // The four questions and the reuse habit.
        choose(app, ["apple", "manager"], shot: "q-sources")
        choose(app, ["remember", "exposed"], shot: "q-goals")
        choose(app, ["never"], shot: "q-reuse")
        choose(app, ["mac"], shot: "q-devices")
        choose(app, ["couple"], shot: "q-people")

        // Import: the demo export, counted before any vault exists.
        tap(app.buttons["onboarding.v2.source.demo"])
        shot("import-sources")
        tap(primary)
        XCTAssertTrue(app.staticTexts["onboarding.v2.import.count"].waitForExistence(timeout: Self.uiTimeout))
        sleep(3)
        shot("import-count")
        XCTAssertTrue(primary.label.contains("24"), "Protéger button: \(primary.label)")
        tap(primary)

        // Mot de passe maître, then the vault (Argon2id) with the import inside.
        XCTAssertTrue(app.descendants(matching: .any)["onboarding.v2.password.count"].waitForExistence(timeout: Self.uiTimeout))
        type(Self.password + "\n", into: app.secureTextFields["onboarding.password"])
        app.secureTextFields["onboarding.confirm"].typeText(Self.password)
        shot("password")
        tap(primary)
        let created = app.descendants(matching: .any)["onboarding.v2.vault.created"]
        XCTAssertTrue(created.waitForExistence(timeout: Self.kdfTimeout), "vault not created")
        sleep(1)
        shot("vault-ready")
        tap(primary)

        // Secret Key and Emergency Kit, when the key is not in iCloud Keychain.
        let kitStored = app.buttons["onboarding.kitStored"]
        if kitStored.waitForExistence(timeout: 4) {
            shot("secret-key")
            tap(kitStored)
            tap(primary)
        }

        // Wow: the real Watchtower on the import.
        let headline = app.staticTexts["onboarding.v2.wow.headline"]
        XCTAssertTrue(headline.waitForExistence(timeout: Self.uiTimeout))
        sleep(2)
        shot("wow-scan")
        XCTAssertTrue(primary.waitForEnabled(timeout: 60), "Watchtower never finished")
        sleep(3)
        shot("wow")
        tap(primary)

        // Ton plan.
        XCTAssertTrue(app.staticTexts["onboarding.v2.plan.title"].waitForExistence(timeout: Self.uiTimeout))
        sleep(3)
        shot("plan")
        tap(primary)

        // Mon engagement: hold 1.6 s.
        let hold = app.descendants(matching: .any)["onboarding.v2.commit.hold"]
        XCTAssertTrue(hold.waitForExistence(timeout: Self.uiTimeout))
        sleep(1)
        shot("commit")
        hold.press(forDuration: 2.0)
        shot("commit-signed")

        // The letter: the envelope, then the writing (tap to finish), then the signature.
        let envelope = app.buttons["onboarding.v2.letter.envelope"]
        XCTAssertTrue(envelope.waitForExistence(timeout: Self.uiTimeout))
        sleep(1)
        shot("letter-envelope")
        envelope.tap()
        sleep(4)
        shot("letter-writing")
        let reply = app.descendants(matching: .any)["onboarding.v2.letter.reply"]
        if !reply.waitForExistence(timeout: 25) {
            app.descendants(matching: .any)["onboarding.v2.letter"].tap()
        }
        XCTAssertTrue(reply.waitForExistence(timeout: Self.uiTimeout), "letter never signed")
        sleep(1)
        shot("letter-signed")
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

    // MARK: - Helpers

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
