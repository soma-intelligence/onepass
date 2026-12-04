import Foundation

/// What a hardware key answered for one gate slot (OP-17): its credential, the salt it was asked for
/// and its 32-byte PRF output. Handed to one `VaultSession` gate call, then dropped.
public struct HardwareKeyAssertion: Sendable {
    public let credentialID: Data
    public let label: String
    public let salt: Data
    public let prfOutput: Data

    public init(credentialID: Data, label: String, salt: Data, prfOutput: Data) {
        self.credentialID = credentialID
        self.label = label
        self.salt = salt
        self.prfOutput = prfOutput
    }
}

/// Why a hardware key could not answer.
public enum HardwareKeyError: Error, Equatable, Sendable {
    /// This system has no security key PRF (before iOS / macOS 26.4, watchOS, visionOS).
    case unsupported
    /// The key does not implement `hmac-secret` (PRF): it cannot gate a vault.
    case noPRF
    /// The user cancelled, or the key was not presented in time.
    case cancelled
    /// Any other failure of the system sheet.
    case failed
}

/// The relying party of the gate credentials (spec ruling R12). Needs the associated domain
/// `webcredentials:somalabs.me` on the app.
public let hardwareKeyRelyingParty = "somalabs.me"

/// The PRF output as bytes, or `nil` when it is not exactly 32 bytes long.
func prfBytes(_ raw: Data?) -> Data? {
    guard let raw, raw.count == 32 else { return nil }
    return raw
}

#if os(iOS) || os(macOS)
import AuthenticationServices
import CryptoKit

/// Asks a FIDO2 security key (YubiKey...) for its PRF output, over NFC or USB on iPhone, USB on Mac,
/// through the system sheet. Needs iOS / macOS 26.4.
@MainActor
public final class HardwareKeyPRF: NSObject {
    private var continuation: CheckedContinuation<ASAuthorization, Error>?
    private let anchor: ASPresentationAnchor?

    public init(anchor: ASPresentationAnchor? = nil) {
        self.anchor = anchor
    }

    /// Whether this system can ask a security key for a PRF output.
    public static var isSupported: Bool {
        if #available(iOS 26.4, macOS 26.4, *) { return true }
        return false
    }

    /// Registers a new credential on the key presented, then asks it for `PRF(salt)`.
    /// Two touches (or NFC taps) when the key does not answer the PRF at registration.
    public func enroll(label: String, salt: Data, userName: String) async throws -> HardwareKeyAssertion {
        guard #available(iOS 26.4, macOS 26.4, *) else { throw HardwareKeyError.unsupported }
        let provider = ASAuthorizationSecurityKeyPublicKeyCredentialProvider(
            relyingPartyIdentifier: hardwareKeyRelyingParty)
        let request = provider.createCredentialRegistrationRequest(
            challenge: Self.challenge(), displayName: label, name: userName, userID: Self.challenge())
        request.credentialParameters = [
            ASAuthorizationPublicKeyCredentialParameters(algorithm: .ES256)
        ]
        request.residentKeyPreference = .discouraged
        request.userVerificationPreference = .preferred
        request.prf = .inputValues(.saltInput1(salt))
        let auth = try await perform(request)
        guard let reg = auth.credential as? ASAuthorizationSecurityKeyPublicKeyCredentialRegistration
        else { throw HardwareKeyError.failed }
        if let prf = reg.prf, !prf.isSupported { throw HardwareKeyError.noPRF }
        if let first = reg.prf?.first, let out = prfBytes(first.withUnsafeBytes { Data($0) }) {
            return HardwareKeyAssertion(
                credentialID: reg.credentialID, label: label, salt: salt, prfOutput: out)
        }
        return try await assert(credentialID: reg.credentialID, label: label, salt: salt)
    }

    /// Asks the key holding `credentialID` for `PRF(salt)`.
    public func assert(credentialID: Data, label: String, salt: Data) async throws -> HardwareKeyAssertion {
        guard #available(iOS 26.4, macOS 26.4, *) else { throw HardwareKeyError.unsupported }
        let provider = ASAuthorizationSecurityKeyPublicKeyCredentialProvider(
            relyingPartyIdentifier: hardwareKeyRelyingParty)
        let request = provider.createCredentialAssertionRequest(challenge: Self.challenge())
        request.allowedCredentials = [
            ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor(
                credentialID: credentialID,
                transports: ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor.Transport.allSupported)
        ]
        request.userVerificationPreference = .preferred
        request.prf = .inputValues(.saltInput1(salt))
        let auth = try await perform(request)
        guard let assertion = auth.credential as? ASAuthorizationSecurityKeyPublicKeyCredentialAssertion
        else { throw HardwareKeyError.failed }
        guard let first = assertion.prf?.first, let out = prfBytes(first.withUnsafeBytes { Data($0) })
        else { throw HardwareKeyError.noPRF }
        return HardwareKeyAssertion(
            credentialID: assertion.credentialID, label: label, salt: salt, prfOutput: out)
    }

    /// The challenge is not checked by anyone (no server): random, so no two requests look alike.
    private static func challenge() -> Data {
        Data(SymmetricKey(size: .bits256).withUnsafeBytes { Array($0) })
    }

    private func perform(_ request: ASAuthorizationRequest) async throws -> ASAuthorization {
        try await withCheckedThrowingContinuation { cont in
            continuation = cont
            let controller = ASAuthorizationController(authorizationRequests: [request])
            controller.delegate = self
            controller.presentationContextProvider = self
            controller.performRequests()
        }
    }
}

extension HardwareKeyPRF: ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
    public nonisolated func authorizationController(
        controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        nonisolated(unsafe) let auth = authorization
        MainActor.assumeIsolated {
            continuation?.resume(returning: auth)
            continuation = nil
        }
    }

    public nonisolated func authorizationController(
        controller: ASAuthorizationController, didCompleteWithError error: Error
    ) {
        let mapped: HardwareKeyError =
            (error as? ASAuthorizationError)?.code == .canceled ? .cancelled : .failed
        MainActor.assumeIsolated {
            continuation?.resume(throwing: mapped)
            continuation = nil
        }
    }

    public nonisolated func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        MainActor.assumeIsolated { anchor ?? ASPresentationAnchor() }
    }
}
#endif
