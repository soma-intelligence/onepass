import CoreLocation
import XCTest

/// The item menu on iPhone (OP-73): short, "Plus" for the rare actions, no technical copy; and
/// "Ajouter un lieu" on a Wi-Fi item, saved without opening the editor.
/// Demonstration data only (Debug `-OnePassDemoData`, fictional values, a temporary database).
@MainActor
final class ItemMenuUITests: XCTestCase {
    private static let timeout: TimeInterval = 90

    override func setUp() {
        continueAfterFailure = false
    }

    func testMenuIsShortAndHasNoTechnicalCopy() throws {
        let app = try launchWifi()
        let any = app.descendants(matching: .any)
        any["item.menu"].firstMatch.tap()

        XCTAssertTrue(any["item.trash"].firstMatch.waitForExistence(timeout: 5), "menu did not open")
        XCTAssertTrue(any["item.favorite"].firstMatch.exists)
        XCTAssertTrue(any["item.archive"].firstMatch.exists)
        XCTAssertFalse(any["item.duplicate"].firstMatch.exists, "Dupliquer belongs in Plus")
        assertNoTechnicalCopy(any)
        capture("menu")

        // iOS drops the identifiers inside a submenu: its entries are found by name.
        any["item.menu.more"].firstMatch.tap()
        XCTAssertTrue(app.buttons["Dupliquer…"].firstMatch.waitForExistence(timeout: 5), "no Dupliquer in Plus")
        XCTAssertTrue(app.buttons["Fiche d'urgence…"].firstMatch.exists, "no Fiche d'urgence in Plus")
        for name in ["Copier le lien privé", "Copier l'identifiant de l'élément", "Copier en JSON"] {
            XCTAssertFalse(app.buttons[name].firstMatch.exists, "\(name) is for the Mac's Développeur setting only")
        }
        capture("menu-more")
    }

    func testAddPlaceFromTheDetail() throws {
        XCUIDevice.shared.location = XCUILocation(location: CLLocation(latitude: 48.8584, longitude: 2.2945))
        let app = try launchWifi()
        let any = app.descendants(matching: .any)
        let add = any["item.addPlace"].firstMatch
        app.swipeUp()
        XCTAssertTrue(add.isHittable, "no Ajouter un lieu on the Wi-Fi item")
        capture("wifi-before")
        add.tap()

        let current = any["location.search.current"].firstMatch
        XCTAssertTrue(current.waitForExistence(timeout: 5), "place search did not open")
        current.tap()
        // "Allow While Using App" is the second button of the system's question, when it is asked.
        let alert = XCUIApplication(bundleIdentifier: "com.apple.springboard").alerts.firstMatch
        if alert.waitForExistence(timeout: 5) { alert.buttons.element(boundBy: 1).tap() }

        XCTAssertTrue(any["item.locations"].firstMatch.waitForExistence(timeout: 15), "place not saved")
        XCTAssertTrue(add.waitForNonExistence(timeout: 5), "button still there with a place")
        XCTAssertTrue(any["item.edit"].firstMatch.exists, "the editor opened")
        // The map tiles.
        _ = any["none"].firstMatch.waitForExistence(timeout: 3)
        capture("wifi-after")
    }

    private func launchWifi() throws -> XCUIApplication {
        guard UIDevice.current.userInterfaceIdiom == .phone else {
            throw XCTSkip("Runs on an iPhone simulator.")
        }
        let app = XCUIApplication()
        app.launchArguments += [
            "-OnePassDemoData", "YES", "-OnePassDemoBiometrics", "NO", "-OnePassDemoItem", "Wi-Fi Maison",
            "-AppleLanguages", "(fr)", "-AppleLocale", "fr_FR",
        ]
        app.launch()
        XCTAssertTrue(
            app.descendants(matching: .any)["item.menu"].firstMatch.waitForExistence(timeout: Self.timeout),
            "Wi-Fi item did not open")
        return app
    }

    private func assertNoTechnicalCopy(_ any: XCUIElementQuery) {
        for id in ["item.copyLink", "item.copyID", "item.copyJSON"] {
            XCTAssertFalse(any[id].firstMatch.exists, "\(id) is for the Mac's Développeur setting only")
        }
    }

    private func capture(_ name: String) {
        let shot = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        shot.name = name
        shot.lifetime = .keepAlways
        add(shot)
    }
}
