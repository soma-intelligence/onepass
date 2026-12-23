import DesignBridgeUITesting
import XCTest

/// The RX look ("Nouveau design") on the DesignBridge rules, on the demo account (Debug
/// `-OnePassDemoData`, fictional values only): a copy and an error each show a toast, the last
/// row of every page clears the tab bar, no screen shows the same action twice, and the
/// accessibility audit passes. With `DB_SCREENSHOT_DIR` set on the runner, it also writes the
/// captures `dbdiff` compares with the Penpot boards (home, watchtower, settings, password).
@MainActor
final class RXBridgeUITests: DBUITestCase {
    /// The demo account uses a real Argon2id: seeding takes a while on a busy Mac.
    private static let seedTimeout: TimeInterval = 600
    private static let uiTimeout: TimeInterval = 15

    /// English, so the captures read like the Penpot boards. `DB_THEME` picks the appearance.
    override var launchConfiguration: DBLaunchConfiguration {
        configurationOverride ?? .fromEnvironment(defaults: DBLaunchConfiguration(locale: "en_US"))
    }

    /// The bench also runs the pages in French (`DB_LOCALE`).
    private var french: Bool { launchConfiguration.locale?.hasPrefix("fr") == true }

    private static let demo = [
        "-OnePassDemoData", "YES", "-OnePassRX", "YES", "-OnePassDemoBiometrics", "NO",
        "-OnePassDemoCrypto", "NO",
    ]

    /// Launches the demo account in the RX look with `extra` arguments, then waits for `ready`.
    @discardableResult
    private func launch(_ extra: [String] = [], ready: String) -> XCUIElement {
        var config = launchConfiguration
        config.extraArguments += Self.demo + extra
        launchApp(config)
        let marker = element(ready)
        XCTAssertTrue(marker.waitForExistence(timeout: Self.seedTimeout), "\(ready) not shown")
        return marker
    }

    private func element(_ id: String) -> XCUIElement {
        app.descendants(matching: .any)[id].firstMatch
    }

    /// The capture name of a screen, the same as the Penpot export it pairs with in `dbdiff`
    /// (`iphone-home-light@3x.png`).
    private func captureName(_ screen: String) -> String {
        "iphone-\(screen)-\(launchConfiguration.theme == .dark ? "dark" : "light")"
    }

    // MARK: Toasts

    /// A visible field action confirms the copy inline as well as explaining clipboard expiry.
    func testCopyShowsToast() {
        launch(["-OnePassDemoItem", "Forge Atlas"], ready: "item.title")
        let copy = app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'field.copy.'")).firstMatch
        XCTAssertTrue(copy.waitForExistence(timeout: Self.uiTimeout), "no copy button on the item")
        XCTAssertTrue(copy.wait(for: \.isHittable, toEqual: true, timeout: Self.uiTimeout))
        copy.tap()
        // The inline check lasts 1.4s; the first waitForExistence poll alone takes a second.
        XCTAssertTrue(element("field.copied").exists)
        assertToast(french ? "Copié" : "Copied", disappearsWithin: 10)
    }

    /// A broken invitation link shows the error toast (the same words as the classic look).
    func testErrorShowsToast() throws {
        launch(ready: "rx.home.score")
        let link = try XCTUnwrap(URL(string: "onepass://org/join?invite=not-a-real-invite"))
        // `XCUIApplication.open` launches the app again: the link waits for the vault to open.
        openLink(link)
        XCTAssertTrue(element("rx.home.score").waitForExistence(timeout: Self.seedTimeout))
        assertToast(french ? "n'est pas valide" : "isn't valid", timeout: 8)
    }

    // MARK: Last row and duplicate actions

    /// The large status opens Watchtower; the three actions are reachable without scrolling.
    func testHomeStatusOpensWatchtower() {
        let status = launch(ready: "rx.home.score")
        for id in ["rx.home.newItem", "rx.home.generate", "rx.home.scan"] {
            XCTAssertTrue(element(id).wait(for: \.isHittable, toEqual: true, timeout: Self.uiTimeout), "\(id) not reachable")
        }
        status.tap()
        XCTAssertTrue(element("rx.watchtower.stat.weak").waitForExistence(timeout: Self.uiTimeout))
        app.navigationBars.buttons.firstMatch.tap()
        XCTAssertTrue(element("rx.home.scan").wait(for: \.isHittable, toEqual: true, timeout: Self.uiTimeout))
    }

    func testHome() throws {
        launch(ready: "rx.home.score")
        XCTAssertFalse(element("rx.home.share").exists)
        assertNoDuplicateActions()
        saveScreenshot(named: captureName("home"))
        assertLastRowReachable()
    }

    func testWatchtower() throws {
        launch(["-OnePassDemoTab", "watchtower"], ready: "rx.watchtower.stat.weak")
        assertNoDuplicateActions()
        saveScreenshot(named: captureName("watchtower"))
        assertLastRowReachable()
    }

    func testSettings() throws {
        launch(["-OnePassDemoSettings", "YES"], ready: "settings.general")
        assertNoDuplicateActions()
        saveScreenshot(named: captureName("settings"))
        // Réglages covers the whole screen: the tab bar behind it is still in the element tree.
        assertLastRowReachable(overTabBar: true)
    }

    func testItem() throws {
        launch(["-OnePassDemoItem", "Forge Atlas"], ready: "item.title")
        // The back button and the tab are both "Items": the system's navigation, not two actions.
        assertNoDuplicateActions(ignoring: ["Items"])
        saveScreenshot(named: captureName("password"))
        assertLastRowReachable()
    }

    func testLoginActionsFitAboveTheTabBar() throws {
        launch(["-OnePassDemoItem", "Forge Atlas"], ready: "item.title")
        let addFile = app.navigationBars.buttons["item.attachment.add"].firstMatch
        XCTAssertTrue(addFile.wait(for: \.isHittable, toEqual: true, timeout: Self.uiTimeout),
                      "A login without files should expose Add a File in the toolbar")
        let copies = app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'field.copy.'"))
            .allElementsBoundByIndex.filter(\.isHittable)
        XCTAssertGreaterThanOrEqual(copies.count, 3, "Username, password and verification code are immediately usable")
        let column = try XCTUnwrap(copies.first).frame.midX
        for button in copies {
            XCTAssertEqual(button.frame.midX, column, accuracy: 1, "Copy should stay in one column")
        }
        XCTAssertFalse(app.tabBars.firstMatch.exists)
        app.navigationBars.buttons.firstMatch.tap()
        XCTAssertTrue(app.tabBars.firstMatch.waitForExistence(timeout: Self.uiTimeout))
    }

    /// Leaving an item for another tab, then tapping Home twice: the second tap goes to its root.
    func testTappingTheHomeTabAgainReturnsToItsRoot() throws {
        launch(ready: "rx.home.score")
        let seeAll = element("rx.home.seeAll")
        for _ in 0..<6 where !seeAll.isHittable { app.swipeUp() }
        seeAll.tap()
        XCTAssertTrue(element("rx.recents.page").waitForExistence(timeout: Self.uiTimeout))
        element("tab.watchtower").tap()
        XCTAssertTrue(element("rx.watchtower.stat.weak").waitForExistence(timeout: Self.uiTimeout))
        element("tab.home").tap()
        XCTAssertTrue(element("rx.recents.page").waitForExistence(timeout: Self.uiTimeout), "the tab lost its place")
        element("tab.home").tap()
        XCTAssertTrue(element("rx.home.score").waitForExistence(timeout: Self.uiTimeout))
        XCTAssertFalse(element("rx.recents.page").exists, "still on the pushed page")
    }

    /// An item opened from the favorites is in Home's Recents once closed.
    func testAnItemJustViewedStaysInRecents() throws {
        launch(ready: "rx.home.score")
        let favorite = app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'rx.home.favorite.'")).firstMatch
        for _ in 0..<6 where !favorite.isHittable { app.swipeUp() }
        let title = String(favorite.identifier.dropFirst("rx.home.favorite.".count))
        favorite.tap()
        XCTAssertTrue(element("item.title").wait(for: \.isHittable, toEqual: true, timeout: Self.uiTimeout))
        settle()
        app.navigationBars.buttons.firstMatch.tap()
        let recents = element("home.recents")
        XCTAssertTrue(recents.waitForExistence(timeout: Self.uiTimeout))
        let row = recents.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@", title)).firstMatch
        XCTAssertTrue(row.waitForExistence(timeout: Self.uiTimeout), "\(title) is not in Recents")
    }

    // MARK: Accessibility

    func testHomeAccessibilityAudit() throws {
        launch(ready: "rx.home.score")
        settle()
        try assertAccessibilityAudit(XCUIAccessibilityAuditType.all.subtracting(.contrast))
        try assertContrastAboveTabBar()
    }

    func testItemAccessibilityAudit() throws {
        launch(["-OnePassDemoItem", "Forge Atlas"], ready: "item.title")
        settle()
        try assertAccessibilityAudit()
    }

    // MARK: Private

    /// Opens `url` in the app, accepting the system's "Open in Cléon?" prompt when it shows.
    private func openLink(_ url: URL) {
        app.open(url)
        let open = XCUIApplication(bundleIdentifier: "com.apple.springboard").buttons["Open"]
        if open.waitForExistence(timeout: 3) { open.tap() }
    }

    /// The contrast audit, less what rests under the glass of the tab bar or off the screen, such as
    /// the favorites past the fourth: the audit measures it through the glass or not drawn at all,
    /// and it scrolls into view. An issue without an element cannot be placed: it is accepted only
    /// beside one of those.
    private func assertContrastAboveTabBar(file: StaticString = #filePath, line: UInt = #line) throws {
        let glass = app.tabBars.firstMatch.frame
        let window = app.windows.firstMatch.frame
        var under: [String] = []
        var unplaced = 0
        var found: [String] = []
        try app.performAccessibilityAudit(for: .contrast) { issue in
            guard let element = issue.element else {
                unplaced += 1
                return true
            }
            let frame = element.frame
            let name = "\(element.identifier) \"\(element.label)\" \(frame)"
            if frame.maxY > glass.minY || !window.contains(frame) { under.append(name) } else { found.append(name) }
            return true
        }
        if under.isEmpty, unplaced > 0 { found.append("\(unplaced) without an element") }
        if !under.isEmpty {
            let attachment = XCTAttachment(string: under.joined(separator: "\n"))
            attachment.name = "Contrast under the tab bar or off the screen"
            attachment.lifetime = .keepAlways
            add(attachment)
        }
        XCTAssertTrue(found.isEmpty, "Contrast failed: " + found.joined(separator: ", "), file: file, line: line)
    }

    /// Lets transitions and the hero fade settle, so the audit measures the resting screen.
    private func settle() {
        RunLoop.current.run(until: Date().addingTimeInterval(2))
    }

    /// Accepted audit issues of the RX screens, each with its reason.
    override var auditAllowlist: [DBAuditAllowance] {
        [
            DBAuditAllowance(.dynamicType, label: "CD",
                             reason: "account initials inside a fixed avatar disc; the name next to it scales"),
            DBAuditAllowance(.dynamicType, label: french ? "1 à risque" : "1 at Risk",
                             reason: "the Home status starts at 56 pt and stops at 72, before it pushes the cards off screen"),
            DBAuditAllowance(.sufficientElementDescription, identifier: "item.url.open.0",
                             reason: "the website address is the content of the row"),
            DBAuditAllowance(.contrast, identifier: "item.notes",
                             reason: "at rest the Forge Atlas notes card sits under the tab bar glass; it scrolls clear of it"),
            DBAuditAllowance(.contrast, label: "Notes",
                             reason: "the notes card's title, under the tab bar glass at rest; it scrolls clear of it"),
        ]
    }

    /// Scrolls to the end of the page, then checks its lowest button is hittable and above the
    /// tab bar (UX-SAFE-02).
    private func assertLastRowReachable(overTabBar: Bool = false, file: StaticString = #filePath, line: UInt = #line) {
        let scroller = app.scrollViews.firstMatch
        for _ in 0..<8 { scroller.exists ? scroller.swipeUp() : app.swipeUp() }
        let window = app.windows.firstMatch.frame
        let buttons = scroller.exists ? scroller.buttons.allElementsBoundByIndex : app.buttons.allElementsBoundByIndex
        let last = buttons
            .filter { $0.exists && window.intersects($0.frame) && !$0.frame.isEmpty }
            .max { $0.frame.maxY < $1.frame.maxY }
        guard let last else {
            XCTFail("no button on the page", file: file, line: line)
            return
        }
        if overTabBar {
            XCTAssertTrue(last.isHittable, "\(last.identifier) stays out of reach at the end of the page", file: file, line: line)
            return
        }
        assertReachable(lastElement: last, in: scroller.exists ? scroller : nil, maxSwipes: 2, file: file, line: line)
    }
}
