import Foundation
import Testing

@testable import FillKit

/// An app that is no browser and shows a web page: what it may be offered.
@Suite struct WebAccessTests {
    private let slack = AllowedApp(bundleID: "com.example.chat", teamID: "ABCDE12345")
    private let google = URL(string: "https://accounts.google.com/signin")!

    private func signed(_ app: AllowedApp) -> CodeSigner {
        CodeSigner(identifier: app.bundleID, team: app.teamID)
    }

    private func field(_ url: URL?, bundleID: String = "com.example.chat", inWebArea: Bool = true) -> FieldSnapshot {
        FieldSnapshot(role: "AXTextField", bundleID: bundleID, windowTitle: "Google", url: url, inWebArea: inWebArea)
    }

    @Test func asksOnceThenFollowsTheAnswer() throws {
        var answers = WebAppAnswers()
        let ask = WebAccess.ask(host: "accounts.google.com", app: slack)
        #expect(TargetResolver.access(for: field(google), signer: signed(slack), answers: answers) == ask)
        try answers.set(true, for: slack)
        #expect(TargetResolver.access(for: field(google), signer: signed(slack), answers: answers) == .page(google))
        try answers.set(false, for: slack)
        #expect(TargetResolver.access(for: field(google), signer: signed(slack), answers: answers) == .ownLoginsOnly)
        answers.forget(bundleID: "COM.example.chat")
        #expect(TargetResolver.access(for: field(google), signer: signed(slack), answers: answers) == ask)
    }

    @Test func unsignedAppsGetNoQuestionAndNoApproval() throws {
        var answers = WebAppAnswers()
        #expect(TargetResolver.access(for: field(google), signer: nil, answers: answers) == .ownLoginsOnly)
        let adHoc = AllowedApp(bundleID: "com.example.chat", teamID: "")
        #expect(TargetResolver.access(for: field(google), signer: signed(adHoc), answers: answers) == .ownLoginsOnly)
        #expect(throws: AllowedAppList.AddError.noSignature) { try answers.set(true, for: adHoc) }
        #expect(answers == WebAppAnswers())
        // A list edited by hand never approves an app with no team.
        let edited = WebAppAnswers.decoding(Data(#"{"approved":[{"bundleID":"com.example.chat","teamID":""}],"refused":[]}"#.utf8))
        #expect(edited.answer(for: adHoc) == nil)
        #expect(TargetResolver.access(for: field(google), signer: signed(adHoc), answers: edited) == .ownLoginsOnly)
    }

    @Test func approvalIsPinnedToTheTeam() throws {
        var answers = WebAppAnswers()
        try answers.set(true, for: slack)
        let impostor = AllowedApp(bundleID: slack.bundleID, teamID: "ZZZZZ99999")
        #expect(
            TargetResolver.access(for: field(google), signer: signed(impostor), answers: answers)
                == .ask(host: "accounts.google.com", app: impostor))
        // The signature names another app than the process says it is.
        let other = AllowedApp(bundleID: "com.example.other", teamID: slack.teamID)
        #expect(TargetResolver.access(for: field(google), signer: signed(other), answers: answers) == .ownLoginsOnly)
    }

    @Test func onlyAnHTTPSPageInTheWebAreaCounts() throws {
        var answers = WebAppAnswers()
        try answers.set(true, for: slack)
        func access(_ url: String?, inWebArea: Bool = true) -> WebAccess {
            TargetResolver.access(
                for: field(url.flatMap(URL.init(string:)), inWebArea: inWebArea), signer: signed(slack), answers: answers)
        }
        // The window's document is the app's word alone.
        #expect(access("https://accounts.google.com", inWebArea: false) == .app)
        #expect(access("file:///Applications/Chat.app/index.html") == .app)
        #expect(access("app://chat/login") == .app)
        #expect(access(nil, inWebArea: false) == .app)
        #expect(access("http://accounts.google.com") == .ownLoginsOnly)
        #expect(access("https://user:x@accounts.google.com") == .ownLoginsOnly)
    }

    /// The title of a page is the page's word: one that came from anywhere gets no login by its title.
    @Test func aPageWithoutAWebAddressGuessesNothing() {
        func access(_ url: String?, bundleID: String = "com.example.chat") -> WebAccess {
            TargetResolver.access(
                for: field(url.flatMap(URL.init(string:)), bundleID: bundleID), signer: nil, answers: WebAppAnswers())
        }
        for url in [
            nil, "about:blank", "data:text/html,x", "blob:https://a.test/1", "file:///Users/a/Downloads/invoice.html",
            "file:///Applications/../Users/a/Downloads/invoice.html",
        ] {
            #expect(access(url) == .ownLoginsOnly, "\(url ?? "no address")")
            #expect(access(url, bundleID: "com.google.Chrome") == .ownLoginsOnly, "\(url ?? "no address")")
        }
        #expect(access("file:///Applications/Chat.app/index.html", bundleID: "com.apple.Safari") == .ownLoginsOnly)
    }

    @Test func aBrowserSignedByItsMakerNeedsNoApproval() {
        func access(_ id: String, _ signer: CodeSigner?) -> WebAccess {
            TargetResolver.access(for: field(google, bundleID: id), signer: signer, answers: WebAppAnswers())
        }
        let safari = access("com.apple.Safari", CodeSigner(identifier: "com.apple.Safari", isApple: true))
        #expect(safari == .page(google))
        #expect(TargetResolver.target(for: field(google, bundleID: "com.apple.Safari"), access: safari) == .url(google))
        #expect(
            access("com.google.Chrome.beta", CodeSigner(identifier: "com.google.Chrome.beta", team: "EQHXZ8M8AV"))
                == .page(google))
    }

    /// An app that takes a browser's bundle id gets neither the page's logins nor a question.
    @Test func anAppUnderABrowsersNameGetsNothing() throws {
        var answers = WebAppAnswers()
        let impostor = AllowedApp(bundleID: "com.google.Chrome", teamID: "ZZZZZ99999")
        try answers.set(true, for: impostor)
        let signers: [CodeSigner?] = [
            nil, CodeSigner(), signed(impostor), CodeSigner(identifier: "com.google.Chrome", isApple: true),
            // The right team, another app of that team.
            CodeSigner(identifier: "com.google.drivefs", team: "EQHXZ8M8AV"),
        ]
        for signer in signers {
            #expect(
                TargetResolver.access(for: field(google, bundleID: "com.google.Chrome"), signer: signer, answers: answers)
                    == .ownLoginsOnly)
        }
        // Not Apple's: a team, or nothing, under Safari's id.
        for signer in [CodeSigner(identifier: "com.apple.Safari", team: "ZZZZZ99999"), CodeSigner(identifier: "com.apple.Safari")] {
            #expect(
                TargetResolver.access(for: field(google, bundleID: "com.apple.Safari"), signer: signer, answers: answers)
                    == .ownLoginsOnly)
        }
    }

    /// Browsers whose team is not known are asked about once, then pinned to the team seen.
    @Test func aBrowserOfAnUnknownMakerIsAskedAbout() throws {
        let zen = AllowedApp(bundleID: "app.zen-browser.zen", teamID: "ABCDE12345")
        var answers = WebAppAnswers()
        let page = field(google, bundleID: zen.bundleID)
        #expect(
            TargetResolver.access(for: page, signer: signed(zen), answers: answers)
                == .ask(host: "accounts.google.com", app: zen))
        try answers.set(true, for: zen)
        #expect(TargetResolver.access(for: page, signer: signed(zen), answers: answers) == .page(google))
        #expect(TargetResolver.access(for: page, signer: nil, answers: answers) == .ownLoginsOnly)
    }

    /// Every browser of the list has a maker, but those that are asked about.
    @Test func makersCoverTheList() {
        let asked = KnownBrowsers.bundleIDs.filter { KnownBrowsers.maker(of: $0) == nil }
        #expect(asked == ["org.chromium.Chromium", "com.vivaldi.Vivaldi", "app.zen-browser.zen"])
        #expect(KnownBrowsers.maker(of: "com.google.Chromecast") == nil)
    }

    @Test func targetFollowsTheAccess() {
        let app = FillTarget.app(bundleID: "com.example.chat", windowTitle: "Google")
        #expect(TargetResolver.target(for: field(google), access: .page(google)) == .url(google))
        #expect(TargetResolver.target(for: field(google), access: .ask(host: "a", app: slack)) == app)
        #expect(TargetResolver.target(for: field(google), access: .ownLoginsOnly) == app)
        // Next to a page the app has no right to, a title is no reason to offer a login.
        #expect(!WebAccess.ask(host: "a", app: slack).mayGuessByTitle)
        #expect(!WebAccess.ownLoginsOnly.mayGuessByTitle)
        #expect(WebAccess.app.mayGuessByTitle)
    }

    @Test func sameTarget() {
        let page = FillTarget.url(google)
        #expect(TargetResolver.isSame(page, .url(URL(string: "https://ACCOUNTS.google.com:443/v3/challenge/pwd")!)))
        #expect(!TargetResolver.isSame(page, .url(URL(string: "https://accounts.google.com.evil.example/signin")!)))
        #expect(!TargetResolver.isSame(page, .url(URL(string: "http://accounts.google.com/signin")!)))
        #expect(!TargetResolver.isSame(page, .url(URL(string: "https://accounts.google.com:8443/signin")!)))
        #expect(!TargetResolver.isSame(page, .app(bundleID: "com.example.chat", windowTitle: nil)))
        #expect(TargetResolver.isSame(.app(bundleID: "com.a.b", windowTitle: "1"), .app(bundleID: "COM.a.b", windowTitle: "2")))
        #expect(!TargetResolver.isSame(.app(bundleID: "com.a.b", windowTitle: nil), .app(bundleID: "com.a.c", windowTitle: nil)))
    }

    @Test func answersSurviveStorage() throws {
        var answers = WebAppAnswers()
        try answers.set(true, for: slack)
        try answers.set(false, for: AllowedApp(bundleID: "com.example.other", teamID: "ABCDE12345"))
        // Claude is built in for the agents, not here: its answer is kept as any other.
        try answers.set(true, for: AllowedAppList.claude)
        let read = WebAppAnswers.decoding(answers.encoded())
        #expect(read == answers)
        #expect(read.answer(for: AllowedAppList.claude) == true)
        #expect(read.approved.all.count == 2)
        #expect(WebAppAnswers.decoding(nil) == WebAppAnswers())
        #expect(WebAppAnswers.decoding(Data("[]".utf8)) == WebAppAnswers())
        // Agents keep their own list, with Claude first.
        #expect(AllowedAppList().all == [AllowedAppList.claude])
    }
}
