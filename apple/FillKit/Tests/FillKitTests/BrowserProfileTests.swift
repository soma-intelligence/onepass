import Foundation
import Testing

@testable import FillKit

@Suite struct BrowserProfileTests {
    private let chrome = "com.google.Chrome"
    private let edge = "com.microsoft.edgemac"
    private let safari = "com.apple.Safari"

    private func name(_ bundle: String, _ title: String?, _ buttons: [ToolbarButton] = []) -> String? {
        BrowserProfile.name(bundleID: bundle, windowTitle: title, buttons: buttons)
    }

    // MARK: Window titles

    @Test func chromeTitles() {
        #expect(name(chrome, "Inbox (3) - ana@example.com - Gmail - Google Chrome - Ana (Work)") == "Ana (Work)")
        #expect(name(chrome, "Boîte de réception - Gmail - Google Chrome - Ana (Personnel)") == "Ana (Personnel)")
        #expect(name(chrome, "Nouvel onglet - Google Chrome - Travail") == "Travail")
        #expect(name("com.google.Chrome.canary", "New Tab - Google Chrome Canary - Test") == "Test")
        // A name with a dash is kept whole.
        #expect(name(chrome, "New Tab - Google Chrome - Client - Acme") == "Client - Acme")
        // Some languages use another dash.
        #expect(name(chrome, "Nouvel onglet \u{2013} Google Chrome \u{2013} Travail") == "Travail")
    }

    @Test func oneProfileGivesNone() {
        #expect(name(chrome, "Inbox - Gmail - Google Chrome") == nil)
        #expect(name(chrome, "Google Chrome") == nil)
        #expect(name(chrome, "Inbox - Gmail") == nil)
        #expect(name(chrome, "") == nil)
        #expect(name(chrome, nil) == nil)
    }

    @Test func aPageTitleNeverNamesTheProfile() {
        // Single profile: the browser's name comes last, whatever the page wrote before it.
        #expect(name(chrome, "Set up profiles - Google Chrome - Work - Google Chrome") == nil)
        #expect(name(chrome, "Help - Google Chrome - Bank - Google Chrome - Home") == "Home")
    }

    @Test func privateAndGuestWindowsGiveNone() {
        #expect(name(chrome, "New Tab - Google Chrome (Incognito)") == nil)
        #expect(name(chrome, "Nouvel onglet - Google Chrome (Navigation privée)") == nil)
        #expect(name(chrome, "Help - Google Chrome - Google Chrome (Guest)") == nil)
        #expect(name(chrome, "New Tab - Google Chrome (Incognito)", [ToolbarButton(label: "Work profile")]) == nil)
    }

    @Test func otherChromiumTitles() {
        #expect(name("com.brave.Browser", "Example - Brave - Work") == "Work")
        #expect(name("com.brave.Browser", "Example - Brave") == nil)
        #expect(name("com.vivaldi.Vivaldi", "Page d'accueil - Vivaldi - Perso") == "Perso")
        #expect(name("org.chromium.Chromium", "Example - Chromium - Dev") == "Dev")
    }

    @Test func edgeTitles() {
        #expect(name(edge, "Accueil - Microsoft Edge - Travail") == "Travail")
        // Edge's own name carries a zero width space.
        #expect(name(edge, "New tab - Work - Microsoft\u{200B} Edge") == "Work")
        #expect(name(edge, "Nouvel onglet - Profil 1 - Microsoft\u{200B} Edge") == "Profil 1")
        #expect(name(edge, "GitHub and 3 more pages - Personal - Microsoft Edge") == "Personal")
        // The site's name, not a profile's.
        #expect(name(edge, "Breaking news - CNN - Microsoft Edge") == nil)
        #expect(name(edge, "Work - Microsoft Edge") == nil)
        #expect(name(edge, "New tab - [InPrivate] - Microsoft Edge") == nil)
    }

    @Test func arcTitleSaysNothing() {
        #expect(name("company.thebrowser.Browser", "GitHub - Arc - Work") == nil)
        #expect(name("company.thebrowser.Browser", "GitHub") == nil)
    }

    @Test func otherAppsAndBrowsersGiveNone() {
        #expect(name("org.mozilla.firefox", "Example \u{2014} Mozilla Firefox") == nil)
        #expect(name("com.example.app", "Example - Google Chrome - Work") == nil)
    }

    @Test func namesTheAppRefusesGiveNone() {
        #expect(name(chrome, "Tab - Google Chrome - " + String(repeating: "a", count: 65)) == nil)
        #expect(name(chrome, "Tab - Google Chrome - Wo\u{7}rk") == nil)
    }

    // MARK: Profile button

    @Test func safariProfileButton() {
        #expect(name(safari, "Apple", [ToolbarButton(identifier: "ProfileButton", title: "Work")]) == "Work")
        #expect(name(safari, "Apple", [ToolbarButton(label: "Travail, profil")]) == "Travail")
        #expect(name(safari, "Apple", [ToolbarButton(label: "Profil : Travail")]) == "Travail")
        #expect(name(safari, "Apple", [ToolbarButton(label: "Profile: Work")]) == "Work")
        #expect(name(safari, "Apple", [ToolbarButton(title: "Work Profile")]) == "Work")
        #expect(name(safari, "Apple", [ToolbarButton(help: "Profil Études")]) == "Études")
    }

    @Test func otherButtonsGiveNone() {
        #expect(name(safari, "Work \u{2014} Apple", []) == nil)
        #expect(
            name(safari, "Apple", [
                ToolbarButton(identifier: "BackButton", label: "Back"), ToolbarButton(label: "Afficher la barre latérale"),
                ToolbarButton(title: "Work"),
            ]) == nil)
        #expect(name(safari, "Apple", [ToolbarButton(identifier: "ProfileButton", label: "Profiles")]) == nil)
        #expect(name(safari, "Apple", [ToolbarButton(identifier: "ProfileButton", title: "Private")]) == nil)
        // Two profiles named: a doubt.
        #expect(name(safari, "Apple", [ToolbarButton(label: "Work profile"), ToolbarButton(label: "Home profile")]) == nil)
    }

    @Test func buttonServesAChromiumWindowWithNoProfileInItsTitle() {
        #expect(name(chrome, "Inbox - Gmail", [ToolbarButton(label: "Work profile")]) == "Work")
        #expect(name(chrome, "Tab - Google Chrome - Home", [ToolbarButton(label: "Work profile")]) == "Home")
    }

    // MARK: Opaque id

    @Test func opaqueID() {
        let salt = Data(repeating: 7, count: BrowserProfile.saltLength)
        let id = BrowserProfile.opaqueID(salt: salt, bundleID: chrome, name: "Work")
        #expect(id == BrowserProfile.opaqueID(salt: salt, bundleID: "COM.google.chrome", name: "Work"))
        #expect(id.count <= 64)
        #expect(id.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber) })
        #expect(!id.contains("Work"))
        #expect(id != BrowserProfile.opaqueID(salt: salt, bundleID: chrome, name: "Home"))
        #expect(id != BrowserProfile.opaqueID(salt: salt, bundleID: edge, name: "Work"))
        #expect(id != BrowserProfile.opaqueID(salt: Data(repeating: 8, count: 32), bundleID: chrome, name: "Work"))
    }

    // MARK: Families and engines

    @Test func families() {
        #expect(BrowserFamily(bundleID: "com.google.Chrome.beta") == .chrome)
        #expect(BrowserFamily(bundleID: "com.apple.SafariTechnologyPreview") == .safari)
        #expect(BrowserFamily(bundleID: "company.thebrowser.Browser") == .arc)
        #expect(BrowserFamily(bundleID: "com.kagi.kagimacOS") == .other)
        #expect(BrowserFamily(bundleID: "com.tinyspeck.slackmacgap") == nil)
        #expect(BrowserFamily(bundleID: nil) == nil)
    }

    @Test func enhancedUserInterfaceIsForChromiumOnly() {
        #expect(AppEngine.of(bundleID: "com.apple.mail", frameworks: []).treeRequests == ["AXManualAccessibility"])
        let slack = AppEngine.of(
            bundleID: "com.tinyspeck.slackmacgap", frameworks: ["Electron Framework.framework", "Slack Helper.app"])
        #expect(slack == .electron)
        #expect(slack.treeRequests == ["AXManualAccessibility"])
        for app in [
            AppEngine.of(bundleID: chrome, frameworks: []),
            AppEngine.of(bundleID: "com.example.cef", frameworks: ["Chromium Embedded Framework.framework"]),
        ] { #expect(app.treeRequests == ["AXManualAccessibility", "AXEnhancedUserInterface"]) }
        #expect(AppEngine.of(bundleID: safari, frameworks: []) == .native)
    }
}
