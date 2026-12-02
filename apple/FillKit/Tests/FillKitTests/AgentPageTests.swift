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
