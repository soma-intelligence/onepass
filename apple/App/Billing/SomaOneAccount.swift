import AuthenticationServices
import CryptoKit
import Foundation
import GlanceKit
import Observation
import os
import VaultKit

/// Soma One bought in another Soma Labs app (News, Flight, Health): a Sign in with Apple session
/// with the entitlements server, used for billing only. It is never linked to a vault, a mailbox
/// account or an organisation, and asks Apple for no name and no email.
///
/// Inert while `SomaOne.serverLive` is false or the public key is not set: `available` is false,
/// nothing is sent, and Soma One bought in Cléon itself still counts through `CleonStore`.
@MainActor @Observable
final class SomaOneAccount {
    /// Whether a Soma One bought in another app counts now (a verified, fresh server answer).
    private(set) var grantsSomaOne = false
    private(set) var signedIn = false
    private(set) var working = false
    private(set) var lastError: Failure?

    enum Failure: Sendable { case signIn, server }

    @ObservationIgnored private let client: SomaOneClient?
    @ObservationIgnored private let cache: SomaOneCache?
    @ObservationIgnored private let sessions: KeychainSomaOneSessionStore
    @ObservationIgnored private let log = Logger(subsystem: "me.somalabs.onepass", category: "somaone")
    @ObservationIgnored private var appleSignIn: AppleSignInRequest?

    init(defaults: UserDefaults = UserDefaults(suiteName: AppGroup.identifier) ?? .standard) {
        sessions = KeychainSomaOneSessionStore(
            keychain: SystemKeychain(service: "me.somalabs.onepass.somaone", accessGroup: nil))
        if SomaOne.serverLive, let key = SomaOne.publicKey {
            client = SomaOneClient(
                baseURL: SomaOne.baseURL, publicKey: key, transport: URLSessionTransport(), sessions: sessions)
            cache = SomaOneCache(defaults: defaults, publicKey: key)
        } else {
            client = nil
            cache = nil
        }
        // From the cache at once: a Soma One member must not read as free before the server answers.
        recompute()
    }

    /// Whether this build talks to the entitlements server at all.
    var available: Bool { client != nil }

    /// The token StoreKit purchases carry so App Store notifications find the person. Nil when
    /// signed out or when the server is off.
    var appAccountToken: UUID? { client == nil ? nil : sessions.load()?.appAccountToken }

    /// Asks the server again (launch, app in front). Keeps the cached answer when unreachable.
    func refresh() async {
        guard let client, sessions.load() != nil else { return recompute() }
        do {
            let answer = try await client.entitlements()
            try cache?.write(compact: answer.compact)
        } catch {
            log.error("entitlements_refresh_failed error=\(String(describing: error), privacy: .public)")
            if case SomaOneClient.Failure.unauthorized = error { cache?.clear() }
        }
        recompute()
    }

    /// Sends a verified StoreKit transaction (its JWS) right after a purchase or a restore.
    func forward(jws: String) async {
        guard let client, sessions.load() != nil else { return }
        do {
            let answer = try await client.postTransaction(jws: jws)
            try cache?.write(compact: answer.compact)
        } catch {
            log.error("transaction_forward_failed error=\(String(describing: error), privacy: .public)")
        }
        recompute()
    }

    /// Sign in with Apple, asked only from the paywall or "Restore", never at launch.
    func signIn() async {
        guard let client, !working else { return }
        working = true
        lastError = nil
        defer { working = false }
        let nonce = Self.randomNonce()
        let request = AppleSignInRequest(hashedNonce: Self.sha256Hex(nonce))
        appleSignIn = request
        defer { appleSignIn = nil }
        do {
            let identityToken = try await request.perform()
            _ = try await client.startSession(identityToken: identityToken, nonce: nonce)
            await refresh()
        } catch {
            log.error("sign_in_failed error=\(String(describing: error), privacy: .public)")
            lastError = .signIn
        }
        recompute()
    }

    /// Forgets the session and the cached answer. Purchases stay with Apple.
    func signOut() async {
        await client?.signOut()
        cache?.clear()
        recompute()
    }

    /// Marks the server account deleted (App Review), then signs out.
    func deleteAccount() async {
        guard let client else { return }
        do {
            try await client.deleteAccount()
        } catch {
            log.error("delete_account_failed error=\(String(describing: error), privacy: .public)")
            lastError = .server
        }
        cache?.clear()
        recompute()
    }

    private func recompute() {
        guard let cache, let session = sessions.load() else {
            signedIn = false
            grantsSomaOne = false
            return
        }
        signedIn = true
        grantsSomaOne = cache.grantsSomaOne(now: .now, account: session.appAccountToken.uuidString)
    }

    static func randomNonce() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    static func sha256Hex(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}

/// One Sign in with Apple request, bridged to async. No scope: billing needs no name and no email.
@MainActor
private final class AppleSignInRequest: NSObject, ASAuthorizationControllerDelegate {
    enum Failure: Error { case noToken }

    private let hashedNonce: String
    private var continuation: CheckedContinuation<String, Error>?
    private var controller: ASAuthorizationController?

    init(hashedNonce: String) { self.hashedNonce = hashedNonce }

    func perform() async throws -> String {
        let request = ASAuthorizationAppleIDProvider().createRequest()
        request.requestedScopes = []
        request.nonce = hashedNonce
        let controller = ASAuthorizationController(authorizationRequests: [request])
        controller.delegate = self
        self.controller = controller
        return try await withCheckedThrowingContinuation { continuation in
            self.continuation = continuation
            controller.performRequests()
        }
    }

    nonisolated func authorizationController(
        controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        let credential = authorization.credential as? ASAuthorizationAppleIDCredential
        let token = credential?.identityToken.flatMap { String(data: $0, encoding: .utf8) }
        MainActor.assumeIsolated {
            if let token { continuation?.resume(returning: token) } else { continuation?.resume(throwing: Failure.noToken) }
            continuation = nil
        }
    }

    nonisolated func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
        MainActor.assumeIsolated {
            continuation?.resume(throwing: error)
            continuation = nil
        }
    }
}
