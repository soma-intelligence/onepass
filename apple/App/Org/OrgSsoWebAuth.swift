import AuthenticationServices
import SwiftUI
import VaultKit

/// The system web sheet for an organisation's SSO sign-in (Business E5a). Ephemeral: the IdP's
/// cookies stay out of Safari, so each sign-in asks the member who they are.
@MainActor
enum OrgSsoWebAuth {
    /// Opens `url` and returns the callback URL on `OrgSso.callbackScheme`.
    static func authenticate(_ url: URL) async throws -> URL {
        let anchor = Anchor()
        return try await withCheckedThrowingContinuation { continuation in
            let session = ASWebAuthenticationSession(
                url: url, callback: .customScheme(OrgSso.callbackScheme)
            ) { callback, error in
                _ = anchor  // the session holds its provider weakly
                if let callback {
                    continuation.resume(returning: callback)
                } else {
                    continuation.resume(throwing: error ?? OrgSso.Failure.cancelled)
                }
            }
            session.prefersEphemeralWebBrowserSession = true
            session.presentationContextProvider = anchor
            if !session.start() { continuation.resume(throwing: OrgSso.Failure.cancelled) }
        }
    }

    /// `authenticate` as the `@Sendable` closure `OrgSession` takes.
    static let sheet: @Sendable (URL) async throws -> URL = { url in try await authenticate(url) }

    private final class Anchor: NSObject, ASWebAuthenticationPresentationContextProviding {
        func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
            MainActor.assumeIsolated {
                #if os(macOS)
                NSApplication.shared.keyWindow ?? NSApplication.shared.windows.first ?? ASPresentationAnchor()
                #else
                UIApplication.shared.connectedScenes
                    .compactMap { $0 as? UIWindowScene }
                    .flatMap(\.windows)
                    .first { $0.isKeyWindow } ?? ASPresentationAnchor()
                #endif
            }
        }
    }
}
