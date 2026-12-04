import Foundation
import OnePassCore

/// The privacy suite (spec 2026-12-04-privacy-suite-design.md): the core prepares, signs and
/// analyzes; `PrivacyServiceClient` talks to the service. Nothing leaves the device until the
/// person picks an address or a broker.
extension VaultSession {
    /// The distinct addresses of the visible vaults, for the breach check picker.
    public func privacyEmails() async throws -> [FfiVaultEmail] {
        try await read { try $0.privacyEmails() }
    }

    /// A signer for `PrivacyServiceClient`, bound to this session's privacy key.
    nonisolated public func privacySigner() -> PrivacyServiceClient.Signer {
        { [weak self] method, target, body, created in
            guard let self else { throw VaultError.passwordRequired }
            return try await self.read {
                try $0.privacySignRequest(method: method, target: target, body: body, created: created)
            }
        }
    }

    /// Findings of a breach check answer, matched against the live Logins.
    public func privacyBreachReport(_ answer: Data) async throws -> FfiBreachCheck {
        try await read { try $0.privacyBreachReport(answer: answer) }
    }

    /// Signs a mandate over the text shown, its dates, the sealed profile and the brokers.
    public func privacySignMandate(
        text: String, starts: String, ends: String, sealedProfile: Data, brokerIDs: [String]
    ) async throws -> Data {
        try await read {
            try $0.privacySignMandate(
                text: text, starts: starts, ends: ends, sealedProfile: sealedProfile, brokerIds: brokerIDs)
        }
    }

    /// The tracked requests.
    public func privacyRequests() async throws -> [FfiPrivacyRequest] {
        try await read { try $0.privacyRequests() }
    }

    /// Adds or replaces a request; returns the tracker.
    @discardableResult
    public func savePrivacyRequest(_ request: FfiPrivacyRequest) async throws -> [FfiPrivacyRequest] {
        try await write { try $0.savePrivacyRequest(request: request) }
    }

    /// Removes a request; returns the tracker.
    @discardableResult
    public func deletePrivacyRequest(id: String) async throws -> [FfiPrivacyRequest] {
        try await write { try $0.deletePrivacyRequest(id: id) }
    }

    /// Sites with an account that received personal data (fills made with the extension).
    public func oversharingReport() async throws -> [FfiSharedSite] {
        try await read { try $0.oversharingReport() }
    }

    @discardableResult
    public func forgetSharedSite(_ site: String) async throws -> Bool {
        try await read { try $0.forgetSharedSite(site: site) }
    }

    public func dismissSharedRole(site: String, role: String) async throws {
        try await read { try $0.dismissSharedRole(site: site, role: role) }
    }

    /// A new request id: 32 lowercase hex characters.
    nonisolated public static func newPrivacyRequestID() -> String {
        UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
    }
}
