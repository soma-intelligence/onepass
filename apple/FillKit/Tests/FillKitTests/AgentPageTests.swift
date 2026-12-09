import Foundation
import Testing

@testable import FillKit

@Suite struct AgentPageTests {
    static let claude = AgentAllowList.claudeTeamID
    let allow = AgentAllowList(extra: [])
    let noBrowser: (String) -> Bool = { _ in false }

    func input(
        bundle: String = "com.anthropic.claudefordesktop", team: String? = AgentPageTests.claude,
        area: WebAreaSnapshot? = WebAreaSnapshot(url: "https://github.com/login", title: "Sign in", containsFocus: true),
        requested: String = "https://github.com/session"
    ) -> AgentProbeInput {
        AgentProbeInput(frontBundleID: bundle, frontTeamID: team, webArea: area, requestedURL: requested)
    }

    @Test func probeOkForClaudeOnSameSite() {
        #expect(agentProbe(input(), allow: allow, isExtensionBrowser: noBrowser)
            == .ok(origin: "https://github.com", title: "Sign in"))
    }

    @Test func probeRefusesUnfocusedWebArea() {
        let area = WebAreaSnapshot(url: "https://github.com/login", title: "t", containsFocus: false)
        #expect(agentProbe(input(area: area), allow: allow, isExtensionBrowser: noBrowser) == .fail("tab_mismatch"))
    }

    @Test func probeRefusesWrongTeamEvenWithClaudeBundleID() {
        #expect(agentProbe(input(team: "EVIL123456"), allow: allow, isExtensionBrowser: noBrowser)
            == .fail("app_not_allowed"))
        #expect(agentProbe(input(team: nil), allow: allow, isExtensionBrowser: noBrowser) == .fail("app_not_allowed"))
    }

    @Test func probeRefusesExtensionBrowser() {
        let extra = AgentAllowList(extra: [AllowedApp(bundleID: "com.google.Chrome", teamID: "EQHXZ8M8AV")])
        let v = agentProbe(
            input(bundle: "com.google.Chrome", team: "EQHXZ8M8AV"), allow: extra,
            isExtensionBrowser: { KnownBrowsers.contains($0) })
        #expect(v == .fail("app_not_allowed"))
        #expect(agentProbe(input(bundle: "com.google.Chrome", team: "EQHXZ8M8AV"), allow: allow,
            isExtensionBrowser: { KnownBrowsers.contains($0) }) == .fail("app_not_allowed"))
    }

    @Test func extraAllowedAppPasses() {
        let extra = AgentAllowList(extra: [AllowedApp(bundleID: "com.example.agent", teamID: "ABCDE12345")])
        #expect(extra.allows(bundleID: "com.example.agent", teamID: "ABCDE12345"))
        #expect(!extra.allows(bundleID: "com.example.agent", teamID: "OTHER"))
    }

    @Test func probeWithoutURLIsNoPageURL() {
        #expect(agentProbe(input(area: nil), allow: allow, isExtensionBrowser: noBrowser) == .fail("no_page_url"))
        let area = WebAreaSnapshot(url: nil, title: "t", containsFocus: true)
        #expect(agentProbe(input(area: area), allow: allow, isExtensionBrowser: noBrowser) == .fail("no_page_url"))
    }

    @Test func probeDataURLIsTabMismatch() {
        let area = WebAreaSnapshot(url: "data:text/html,hi", title: "t", containsFocus: true)
        #expect(agentProbe(input(area: area), allow: allow, isExtensionBrowser: noBrowser) == .fail("tab_mismatch"))
    }

    @Test func probeHTTPIsTabMismatch() {
        let area = WebAreaSnapshot(url: "http://github.com/login", title: "t", containsFocus: true)
        #expect(agentProbe(input(area: area), allow: allow, isExtensionBrowser: noBrowser) == .fail("tab_mismatch"))
        #expect(agentProbe(input(requested: "http://github.com/x"), allow: allow, isExtensionBrowser: noBrowser)
            == .fail("tab_mismatch"))
    }

    @Test func probeOtherSiteIsTabMismatch() {
        #expect(agentProbe(input(requested: "https://evil.example/x"), allow: allow, isExtensionBrowser: noBrowser)
            == .fail("tab_mismatch"))
        #expect(agentProbe(input(requested: "https://github.com.evil.example/x"), allow: allow,
            isExtensionBrowser: noBrowser) == .fail("tab_mismatch"))
    }

    @Test func pageChangedStopsFill() {
        #expect(!pageStillSame(original: "https://github.com", now: "https://evil.example/x"))
        #expect(!pageStillSame(original: "https://github.com", now: nil))
        #expect(!pageStillSame(original: "https://github.com", now: "http://github.com"))
        #expect(pageStillSame(original: "https://github.com", now: "https://GitHub.com/session?a=1"))
    }

    @Test func passwordByDOMTypeOnPlainTextField() {
        let f = FieldSnapshot(role: "AXTextField", domInputType: "password", bundleID: "x")
        #expect(FieldClassifier.kind(f, above: nil) == .password)
        let t = FieldSnapshot(role: "AXTextField", domInputType: "text", bundleID: "x")
        #expect(FieldClassifier.kind(t, above: nil) == .other)
    }
}

@Suite struct AgentFrameAndSignerTests {
    @Test func sameOriginFrameMayBeFilled() {
        #expect(nestedWebAreaMayBeFilled(pageURL: "https://github.com/login", frameURL: "https://github.com/frame"))
        #expect(nestedWebAreaMayBeFilled(pageURL: "https://GitHub.com:443/login", frameURL: "https://github.com/x"))
    }

    @Test func crossSiteOrOtherOriginFrameIsSkipped() {
        #expect(!nestedWebAreaMayBeFilled(pageURL: "https://github.com/login", frameURL: "https://ads.example/x"))
        #expect(!nestedWebAreaMayBeFilled(pageURL: "https://github.com/login", frameURL: "https://gist.github.com/x"))
        #expect(!nestedWebAreaMayBeFilled(pageURL: "https://github.com/login", frameURL: "https://github.com:8443/x"))
        #expect(!nestedWebAreaMayBeFilled(pageURL: "https://github.com/login", frameURL: "http://github.com/x"))
    }

    @Test func blankDataOrMissingFrameIsSkipped() {
        for frame in ["about:blank", "data:text/html,<input type=password>", "", "javascript:void(0)"] {
            #expect(!nestedWebAreaMayBeFilled(pageURL: "https://github.com/login", frameURL: frame), "\(frame)")
        }
        #expect(!nestedWebAreaMayBeFilled(pageURL: "https://github.com/login", frameURL: nil))
        #expect(!nestedWebAreaMayBeFilled(pageURL: nil, frameURL: "https://github.com/x"))
    }

    @Test func requirementPinsAppleAnchorIdentifierAndTeam() {
        #expect(codeRequirement(identifier: "com.anthropic.claudefordesktop", teamID: "Q6L2SF6YDW")
            == "anchor apple generic and identifier \"com.anthropic.claudefordesktop\" and certificate leaf[subject.OU] = \"Q6L2SF6YDW\"")
    }

    @Test func requirementRefusesValuesThatEscapeQuotes() {
        #expect(codeRequirement(identifier: "a\" or anchor trusted", teamID: "Q6L2SF6YDW") == nil)
        #expect(codeRequirement(identifier: "com.x", teamID: "Q6\"") == nil)
        #expect(codeRequirement(identifier: "", teamID: "Q6L2SF6YDW") == nil)
        #expect(codeRequirement(identifier: "com.x", teamID: "") == nil)
    }

    @Test func entryIsFoundByIdentifierIgnoringCase() {
        let allow = AgentAllowList(extra: [AllowedApp(bundleID: "com.example.Agent", teamID: "ABCDE12345")])
        #expect(allow.entry(forIdentifier: "COM.EXAMPLE.AGENT")?.teamID == "ABCDE12345")
        #expect(allow.entry(forIdentifier: AgentAllowList.claudeBundleID)?.teamID == AgentAllowList.claudeTeamID)
        #expect(allow.entry(forIdentifier: "com.other") == nil)
    }
}

@Suite struct AllowedAppListTests {
    @Test func allowListModelKeepsClaudeAndNeedsSignature() throws {
        var list = AllowedAppList()
        #expect(list.all.map(\.bundleID) == ["com.anthropic.claudefordesktop"])

        // No readable signing team: refused, nothing added.
        #expect(throws: AllowedAppList.AddError.noSignature) { try list.add(bundleID: "com.example.Notes", teamID: nil) }
        #expect(throws: AllowedAppList.AddError.noSignature) { try list.add(bundleID: "com.example.Notes", teamID: "  ") }
        #expect(throws: AllowedAppList.AddError.noBundleID) { try list.add(bundleID: "", teamID: "ABCDE12345") }
        #expect(list.extra.isEmpty)

        // Claude is first, listed once, and cannot be removed.
        #expect(throws: AllowedAppList.AddError.alreadyListed) {
            try list.add(bundleID: "COM.Anthropic.ClaudeForDesktop", teamID: "ABCDE12345")
        }
        let removedClaude = list.remove(bundleID: "com.anthropic.claudefordesktop")
        #expect(!removedClaude)
        #expect(list.all.first == AllowedAppList.claude)

        try list.add(bundleID: "com.example.Notes", teamID: "ABCDE12345")
        #expect(throws: AllowedAppList.AddError.alreadyListed) {
            try list.add(bundleID: "com.example.notes", teamID: "ABCDE12345")
        }
        #expect(list.all.map(\.bundleID) == ["com.anthropic.claudefordesktop", "com.example.Notes"])

        // The JSON the helper reads: the added apps only, and the helper's allow list accepts them.
        let json = list.encoded()
        #expect(String(decoding: json, as: UTF8.self) == #"[{"bundleID":"com.example.Notes","teamID":"ABCDE12345"}]"#)
        #expect(AllowedAppList.decoding(json) == list)
        let extra = try JSONDecoder().decode([AllowedApp].self, from: json)
        let allow = AgentAllowList(extra: extra)
        #expect(allow.allows(bundleID: "com.example.Notes", teamID: "ABCDE12345"))
        #expect(!allow.allows(bundleID: "com.example.Notes", teamID: "OTHER12345"))
        #expect(allow.allows(bundleID: AgentAllowList.claudeBundleID, teamID: AgentAllowList.claudeTeamID))

        // Removing an added app works; garbage or a missing value adds nothing.
        let removedNotes = list.remove(bundleID: "com.example.Notes")
        #expect(removedNotes)
        #expect(list.extra.isEmpty)
        let garbage = AllowedAppList.decoding(Data("nope".utf8))
        let missing = AllowedAppList.decoding(nil)
        #expect(garbage.extra.isEmpty)
        #expect(missing.extra.isEmpty)
    }
}
