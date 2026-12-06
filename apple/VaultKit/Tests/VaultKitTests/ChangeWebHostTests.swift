#if canImport(WebKit)
import Foundation
import Testing
import WebKit

@testable import VaultKit

/// The driver in a real WKWebView, with the shipped page agent, against lab site 1 (classic sign-in
/// then change form with `autocomplete`), served in-process on `cleon-lab://`. The forms use GET so
/// the scheme handler reads them from the URL. Synthetic data only.
@MainActor
@Suite(.serialized) struct ChangeWebHostTests {
    static let username = "camille@exemple.fr"
    static let oldPassword = "Ancien-mot-de-passe-1"

    /// Lab site 1, the same pages as `extension/lab/sites/change-password/server.ts`.
    final class Site: NSObject, WKURLSchemeHandler {
        var password = ChangeWebHostTests.oldPassword
        var signedIn = false

        func webView(_ webView: WKWebView, start task: any WKURLSchemeTask) {
            guard let url = task.request.url else { return }
            let query = Dictionary(
                (URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []).map {
                    ($0.name, $0.value ?? "")
                }, uniquingKeysWith: { a, _ in a })
            let body: String
            switch url.path {
            case "/.well-known/change-password":
                body = signedIn ? Self.change() : Self.login()
            case "/login":
                if query["email"] == ChangeWebHostTests.username && query["password"] == password {
                    signedIn = true
                    body = Self.change()
                } else {
                    body = Self.login(error: "Incorrect email or password.")
                }
            case "/account/password":
                let next = query["new"] ?? ""
                if !signedIn || query["current"] != password {
                    body = Self.change(error: "Your current password is incorrect.")
                } else if next != query["confirm"] || next.count < 8 {
                    body = Self.change(error: "The new passwords do not match.")
                } else {
                    password = next
                    body = Self.page("Done", "<h1>Your password has been changed.</h1>")
                }
            default:
                body = Self.page("Home", "<h1>Welcome</h1>")
            }
            let data = Data(body.utf8)
            task.didReceive(
                URLResponse(url: url, mimeType: "text/html", expectedContentLength: data.count, textEncodingName: "utf-8"))
            task.didReceive(data)
            task.didFinish()
        }

        func webView(_ webView: WKWebView, stop task: any WKURLSchemeTask) {}

        static func page(_ title: String, _ body: String) -> String {
            "<!doctype html><html><head><meta charset=utf-8><title>\(title)</title></head><body>\(body)</body></html>"
        }

        static func login(error: String = "") -> String {
            page(
                "Sign in",
                """
                <h1>Sign in</h1>\(error.isEmpty ? "" : "<p class=\"error\" role=\"alert\">\(error)</p>")
                <form method="get" action="/login">
                <label>Email <input type="email" name="email" autocomplete="username"></label>
                <label>Password <input type="password" name="password" autocomplete="current-password"></label>
                <button type="submit">Sign in</button></form>
                """)
        }

        static func change(error: String = "") -> String {
            page(
                "Change password",
                """
                <h1>Change your password</h1>\(error.isEmpty ? "" : "<p class=\"error\" role=\"alert\">\(error)</p>")
                <form method="get" action="/account/password">
                <label>Current password <input type="password" name="current" autocomplete="current-password"></label>
                <label>New password <input type="password" name="new" autocomplete="new-password"></label>
                <label>Confirm new password <input type="password" name="confirm" autocomplete="new-password"></label>
                <button type="submit">Change password</button></form>
                """)
        }
    }

    @Test func changesTheLabSite1Password() async throws {
        let source = try #require(ChangeWebHost.agentSource())
        let mission = try #require(
            ChangeMission(itemURL: "cleon-lab://site1.test/login", itemID: "item", scheme: "cleon-lab"))
        let site = Site()
        var current = Self.oldPassword
        var history: [String] = []
        var pending = false
        let vault = ChangeWebHost.Vault(
            save: { next in
                history.append(current)
                current = next
                pending = true
            },
            rollback: {
                current = history.removeLast()
                pending = false
            },
            confirm: { pending = false },
            otp: { nil },
            newPassword: { attempt in attempt == 1 ? "Nouveau-mot-de-passe-2026" : "Nouveau2026court" })
        let host = ChangeWebHost(
            mission: mission, username: Self.username, current: Self.oldPassword, vault: vault,
            agentSource: source, schemeHandlers: ["cleon-lab": site])
        host.webView.frame = CGRect(x: 0, y: 0, width: 800, height: 600)

        let outcome = await ChangeDriver.run(host)

        #expect(outcome == .changed)
        #expect(site.password == "Nouveau-mot-de-passe-2026")
        #expect(current == site.password)
        #expect(history == [Self.oldPassword])
        #expect(!pending)
    }
}
#endif
