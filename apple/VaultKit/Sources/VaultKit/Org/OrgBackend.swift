import Foundation
import OnePassCore

/// The org calls `OrgSession` makes, one per `OrgClient` method. `keys` are this device's keys
/// (`DeviceKeySource`); they sign in the core and never leave this process.
public protocol OrgBackend: Sendable {
    func state() async throws -> FfiOrgState?
    func pin(source: FfiPinSource, expected: Data?, now: Int64) async throws -> FfiOrgState
    func refresh() async throws -> FfiOrgState
    func markVerified() async throws -> FfiOrgState
    func joinRequests() async throws -> [FfiJoinRequest]
    /// `credentialSeed`: the member's own org mailbox credential, kept in the keychain before the post
    /// (R35); the request names its key.
    func postJoinRequest(
        session: Session, keys: DeviceKeyPair, invite: FfiOrgInvite, displayName: String, credentialSeed: Data,
        now: Int64
    ) async throws -> FfiJoinPosted
    /// Revokes the credential this backend's client holds (a member drops the link's, R27).
    func revokeOwnCredential() async throws
    func declineJoinRequest(accountID: String) async throws
    /// Brings `accountID`'s server access in line with the roster again (the retry after an edit whose
    /// outcome said `serverAccessUpdated == false`, R38 (e)). True when a credential was granted.
    func updateMemberAccess(accountID: String) async throws -> Bool
    func summarize(session: Session, keys: DeviceKeyPair, edit: FfiRosterEdit) async throws -> FfiEditSummary
    func edit(session: Session, keys: DeviceKeyPair, edit: FfiRosterEdit, now: Int64) async throws -> FfiEditOutcome
    func createInvite(
        session: Session, keys: DeviceKeyPair, label: String, domain: String?, roles: [FfiOrgRole], now: Int64
    ) async throws -> FfiInviteLink
    func ownerKeysAvailable(session: Session, keys: DeviceKeyPair) async throws -> Bool
    func setOwners(session: Session, keys: DeviceKeyPair, owners: [String], now: Int64) async throws -> FfiOrgState
    /// The org's Secret Key copy policy (members keep a copy in iCloud Keychain), signed into the
    /// org lineage by its sole owner.
    func setSecretKeyCopyPolicy(session: Session, keys: DeviceKeyPair, allow: Bool, now: Int64) async throws
        -> FfiOrgState

    // MARK: SSO (Business E5a). SSO proves membership; none of these calls touches a vault key.

    /// Reads the org's signed SSO configuration from the server and accepts it after the stored one.
    func refreshSso() async throws -> FfiSsoConfig?
    /// Signs `settings` as the next SSO configuration and sends it with the gate's copy (Owner, Admin).
    func publishSso(session: Session, keys: DeviceKeyPair, settings: FfiSsoSettings, now: Int64) async throws
        -> FfiSsoConfig
    /// Verifies `accountID`'s join proof with `jwks`, the IdP key set this app fetched itself.
    func verifyJoinSso(accountID: String, jwks: Data) async throws -> FfiSsoIdentity
    func joinSsoIdentity(accountID: String) async throws -> FfiSsoIdentity?
    /// The OIDC nonce of the join request this device last posted.
    func joinSsoNonce() async -> String?
    func attachJoinSsoProof(idToken: String) async throws
    func ssoSessionRequest() async throws -> FfiSsoSessionRequest
    /// Opens this credential's SSO session; returns its end (seconds since the epoch).
    func openSsoSession(idToken: String, challenge: Data) async throws -> Int64
    /// Gates every member's credential as the configuration says; how many the server missed.
    func applySsoGates() async throws -> UInt32
}

/// Fakes and demos without SSO: no configuration, nothing to verify.
extension OrgBackend {
    public func refreshSso() async throws -> FfiSsoConfig? { nil }
    public func publishSso(session: Session, keys: DeviceKeyPair, settings: FfiSsoSettings, now: Int64) async throws
        -> FfiSsoConfig
    {
        throw OnePassError.NotFound
    }
    public func verifyJoinSso(accountID: String, jwks: Data) async throws -> FfiSsoIdentity {
        throw OnePassError.NotFound
    }
    public func joinSsoIdentity(accountID: String) async throws -> FfiSsoIdentity? { nil }
    public func joinSsoNonce() async -> String? { nil }
    public func attachJoinSsoProof(idToken: String) async throws { throw OnePassError.NotFound }
    public func ssoSessionRequest() async throws -> FfiSsoSessionRequest { throw OnePassError.NotFound }
    public func openSsoSession(idToken: String, challenge: Data) async throws -> Int64 { throw OnePassError.NotFound }
    public func applySsoGates() async throws -> UInt32 { 0 }
}

/// `OrgBackend` over the FFI's `OrgClient`, each call on the core thread (it blocks on the network).
public struct FfiOrgBackend: OrgBackend {
    private let client: OrgClient

    public init(client: OrgClient) { self.client = client }

    public func state() async throws -> FfiOrgState? {
        try await CoreThread.run { [client] in try client.state() }
    }

    public func pin(source: FfiPinSource, expected: Data?, now: Int64) async throws -> FfiOrgState {
        try await CoreThread.run { [client] in try client.pin(source: source, expectedFingerprint: expected, now: now) }
    }

    public func refresh() async throws -> FfiOrgState {
        try await CoreThread.run { [client] in try client.refresh() }
    }

    public func markVerified() async throws -> FfiOrgState {
        try await CoreThread.run { [client] in try client.markVerified() }
    }

    public func joinRequests() async throws -> [FfiJoinRequest] {
        try await CoreThread.run { [client] in try client.joinRequests() }
    }

    public func postJoinRequest(
        session: Session, keys: DeviceKeyPair, invite: FfiOrgInvite, displayName: String, credentialSeed: Data,
        now: Int64
    ) async throws -> FfiJoinPosted {
        try await CoreThread.run { [client] in
            try client.postJoinRequest(
                session: session, classical: keys.classical, pq: keys.pq, invite: invite, displayName: displayName,
                credentialSeed: credentialSeed, now: now)
        }
    }

    public func revokeOwnCredential() async throws {
        try await CoreThread.run { [client] in try client.revokeOwnCredential() }
    }

    /// A one-use `managed` token for the creator's own account mailbox (R32, manager credential only).
    public func mintMemberToken() async throws -> Data {
        try await CoreThread.run { [client] in try client.mintMemberToken() }
    }

    public func declineJoinRequest(accountID: String) async throws {
        try await CoreThread.run { [client] in try client.declineJoinRequest(accountId: accountID) }
    }

    public func updateMemberAccess(accountID: String) async throws -> Bool {
        try await CoreThread.run { [client] in try client.updateMemberAccess(accountId: accountID) }
    }

    public func summarize(session: Session, keys: DeviceKeyPair, edit: FfiRosterEdit) async throws -> FfiEditSummary {
        try await CoreThread.run { [client] in
            try client.summarize(session: session, classical: keys.classical, pq: keys.pq, edit: edit)
        }
    }

    public func edit(
        session: Session, keys: DeviceKeyPair, edit: FfiRosterEdit, now: Int64
    ) async throws -> FfiEditOutcome {
        try await CoreThread.run { [client] in
            try client.editRoster(session: session, classical: keys.classical, pq: keys.pq, edit: edit, now: now)
        }
    }

    public func createInvite(
        session: Session, keys: DeviceKeyPair, label: String, domain: String?, roles: [FfiOrgRole], now: Int64
    ) async throws -> FfiInviteLink {
        try await CoreThread.run { [client] in
            try client.createInvite(
                session: session, classical: keys.classical, pq: keys.pq, label: label, domain: domain, roles: roles,
                now: now)
        }
    }

    public func ownerKeysAvailable(session: Session, keys: DeviceKeyPair) async throws -> Bool {
        try await CoreThread.run { [client] in
            try client.ownerKeysetAvailable(session: session, classical: keys.classical, pq: keys.pq)
        }
    }

    public func setOwners(
        session: Session, keys: DeviceKeyPair, owners: [String], now: Int64
    ) async throws -> FfiOrgState {
        try await CoreThread.run { [client] in
            try client.setOwners(session: session, classical: keys.classical, pq: keys.pq, owners: owners, now: now)
        }
    }

    public func refreshSso() async throws -> FfiSsoConfig? {
        try await CoreThread.run { [client] in try client.refreshSso() }
    }

    public func publishSso(
        session: Session, keys: DeviceKeyPair, settings: FfiSsoSettings, now: Int64
    ) async throws -> FfiSsoConfig {
        try await CoreThread.run { [client] in
            try client.publishSso(session: session, classical: keys.classical, pq: keys.pq, settings: settings, now: now)
        }
    }

    public func verifyJoinSso(accountID: String, jwks: Data) async throws -> FfiSsoIdentity {
        try await CoreThread.run { [client] in try client.verifyJoinSso(accountId: accountID, jwks: jwks) }
    }

    public func joinSsoIdentity(accountID: String) async throws -> FfiSsoIdentity? {
        try await CoreThread.run { [client] in try client.joinSsoIdentity(accountId: accountID) }
    }

    public func joinSsoNonce() async -> String? {
        (try? await CoreThread.run { [client] in client.joinSsoNonce() }) ?? nil
    }

    public func attachJoinSsoProof(idToken: String) async throws {
        try await CoreThread.run { [client] in try client.attachJoinSsoProof(idToken: idToken) }
    }

    public func ssoSessionRequest() async throws -> FfiSsoSessionRequest {
        try await CoreThread.run { [client] in try client.ssoSessionRequest() }
    }

    public func openSsoSession(idToken: String, challenge: Data) async throws -> Int64 {
        try await CoreThread.run { [client] in try client.openSsoSession(idToken: idToken, challenge: challenge) }
    }

    public func applySsoGates() async throws -> UInt32 {
        try await CoreThread.run { [client] in try client.applySsoGates() }
    }

    public func setSecretKeyCopyPolicy(
        session: Session, keys: DeviceKeyPair, allow: Bool, now: Int64
    ) async throws -> FfiOrgState {
        try await CoreThread.run { [client] in
            try client.setSecretKeyCopyPolicy(
                session: session, classical: keys.classical, pq: keys.pq, allow: allow, now: now)
        }
    }
}
