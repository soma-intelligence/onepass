import Foundation
import Observation
import VaultKit

/// Where the person lives, for the broker list and the law of the letters (spec 5.3).
enum PrivacyResidence: String, CaseIterable, Identifiable, Sendable {
    case eu, uk, california, otherUS

    var id: String { rawValue }

    var region: FfiBrokerRegion {
        switch self {
        case .eu: .eu
        case .uk: .uk
        case .california, .otherUS: .us
        }
    }

    /// `deadlines::Law::id`.
    var law: String {
        switch self {
        case .eu, .uk: "gdpr"
        case .california: "ccpa"
        case .otherUS: "us_state"
        }
    }

    /// The mandate profile's residency.
    var residency: String {
        switch self {
        case .eu: "eu"
        case .uk: "uk"
        case .california, .otherUS: "us"
        }
    }

    var title: String {
        switch self {
        case .eu: String(localized: "privacy.residence.eu")
        case .uk: String(localized: "privacy.residence.uk")
        case .california: String(localized: "privacy.residence.california")
        case .otherUS: String(localized: "privacy.residence.otherUS")
        }
    }

    /// The first letter's template: GDPR in the app's language (French or English), CCPA in
    /// English for US businesses (spec 6.1).
    func template(french: Bool) -> String {
        switch self {
        case .eu, .uk: french ? "gdpr_fr" : "gdpr_en"
        case .california, .otherUS: "ccpa_en"
        }
    }
}

/// The state of the Privacy page: the service's offer, the vault's addresses and their breach
/// results, the broker list, the tracker and the over-sharing view. Everything is read when the
/// page opens; nothing is sent until the person acts.
@MainActor
@Observable
final class PrivacyModel {
    enum Availability: Equatable {
        case loading
        case available(PrivacyServiceConfig)
        /// No Cleon server, or a server without the privacy function or HIBP.
        case unavailable
    }

    let session: VaultSession
    let brokerStore: BrokerPackStore
    let reminders: any PrivacyReminderCenter

    var availability: Availability = .loading
    var emails: [FfiVaultEmail] = []
    /// Breach results by address, for this page's lifetime only.
    var results: [String: FfiBreachCheck] = [:]
    var residence: PrivacyResidence = .eu
    var brokers: [FfiBroker] = []
    var requests: [FfiPrivacyRequest] = []
    var oversharing: [FfiSharedSite] = []
    var errorText: String?

    init(session: VaultSession, brokerStore: BrokerPackStore, reminders: any PrivacyReminderCenter) {
        self.session = session
        self.brokerStore = brokerStore
        self.reminders = reminders
    }

    static var french: Bool {
        Locale.current.language.languageCode?.identifier == "fr"
    }

    var client: PrivacyServiceClient? {
        guard let mailbox = MailboxEndpoints.hosted() else { return nil }
        return PrivacyServiceClient(base: PrivacyServiceClient.endpoint(mailbox: mailbox), signer: session.privacySigner())
    }

    var config: PrivacyServiceConfig? {
        if case .available(let c) = availability { return c }
        return nil
    }

    func load() async {
        emails = (try? await session.privacyEmails()) ?? []
        requests = (try? await session.privacyRequests()) ?? []
        oversharing = (try? await session.oversharingReport()) ?? []
        await loadBrokers()
        if let client, let c = try? await client.config() {
            availability = c.hibp || c.agent ? .available(c) : .unavailable
        } else {
            availability = .unavailable
        }
    }

    func loadBrokers() async {
        brokers = await brokerStore.brokers(region: residence.region)
    }

    // MARK: Email breach check

    func sendCode(_ email: String) async throws(PrivacyServiceError) {
        guard let client else { throw .notConfigured }
        try await client.sendCode(email: email)
    }

    func verifyAndCheck(_ email: String, code: String) async throws(PrivacyServiceError) {
        guard let client else { throw .notConfigured }
        try await client.verify(email: email, code: code)
        try await check(email)
    }

    /// Checks a verified address (the server answers from its 24 h cache).
    func check(_ email: String) async throws(PrivacyServiceError) {
        guard let client else { throw .notConfigured }
        let answer = try await client.check(email: email)
        do {
            results[email] = try await session.privacyBreachReport(answer)
        } catch {
            throw .unavailable(retryAfter: nil)
        }
    }

    func forget(_ email: String) async {
        try? await client?.remove(email: email)
        results[email] = nil
    }

    // MARK: Tracker

    func save(_ request: FfiPrivacyRequest) async {
        do {
            requests = try await session.savePrivacyRequest(request)
            await PrivacyReminders.sync(requests, center: reminders, now: Date(), calendar: .current)
        } catch {
            errorText = String(localized: "privacy.error.save")
        }
    }

    func setStatus(_ request: FfiPrivacyRequest, _ status: FfiPrivacyStatus) async {
        var r = request
        r.status = status
        r.statusAt = Int64(Date().timeIntervalSince1970)
        await save(r)
    }

    func delete(_ request: FfiPrivacyRequest) async {
        do {
            requests = try await session.deletePrivacyRequest(id: request.id)
            reminders.remove(ids: PrivacyReminders.ids(for: request.id))
        } catch {
            errorText = String(localized: "privacy.error.save")
        }
    }

    /// The next deadline of a sent request, and whether the reply is overdue.
    func nextDeadline(_ request: FfiPrivacyRequest) -> (due: String, overdue: Bool)? {
        guard let sentAt = request.sentAt, PrivacyReminders.isOpenStatus(request.status) else { return nil }
        let sent = Self.dayText(Date(timeIntervalSince1970: TimeInterval(sentAt)))
        guard let list = try? privacyDeadlines(law: request.law, sent: sent) else { return nil }
        let today = Self.dayText(Date())
        // A late reply stays the date to show, even when a later limit is still ahead.
        if let reply = list.first(where: { $0.kind == "reply_due" }), reply.due < today { return (reply.due, true) }
        if let next = list.first(where: { $0.due >= today }) { return (next.due, false) }
        return (list.last?.due ?? sent, true)
    }

    static func dayText(_ date: Date) -> String {
        let c = Calendar.current.dateComponents([.year, .month, .day], from: date)
        return String(format: "%04d-%02d-%02d", c.year ?? 0, c.month ?? 0, c.day ?? 0)
    }

    // MARK: Over-sharing

    func forgetSite(_ site: String) async {
        _ = try? await session.forgetSharedSite(site)
        oversharing = (try? await session.oversharingReport()) ?? oversharing
    }

    func dismiss(site: String, role: String) async {
        try? await session.dismissSharedRole(site: site, role: role)
        oversharing = (try? await session.oversharingReport()) ?? oversharing
    }

    // MARK: Managed mode

    /// Creates a mandate for the brokers of the region that take email, then tracks each one.
    func createMandate(
        fullName: String, email: String, identifiers: [String], city: String, region: String, country: String
    ) async throws(PrivacyServiceError) -> String {
        guard let client, let config, config.agent, let sealKey = config.sealKey else { throw .disabled }
        let french = Self.french
        let starts = Self.dayText(Date())
        let endDate = Calendar.current.date(byAdding: .day, value: 364, to: Date()) ?? Date()
        let ends = Self.dayText(endDate)
        let selected = brokers.filter { $0.email != nil }
        let text = PrivacyMandateText.render(
            french: french, fullName: fullName, place: [city, region, country].filter { !$0.isEmpty }.joined(separator: ", "),
            email: email, targets: selected.map(\.name), starts: starts, ends: ends)
        let profile: [String: Any] = [
            "full_name": fullName, "email": email, "identifiers": identifiers, "city": city, "region": region,
            "country": country, "residency": residence.residency, "mandate_text": text,
        ]
        guard let json = try? JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys]),
            let sealed = try? privacySealProfile(agentKey: sealKey, profileJson: String(decoding: json, as: UTF8.self))
        else { throw .badRequest }
        let ids = selected.map(\.id)
        let signature: Data
        do {
            signature = try await session.privacySignMandate(
                text: text, starts: starts, ends: ends, sealedProfile: sealed, brokerIDs: ids)
        } catch {
            throw .badSignature
        }
        let language = french && residence.region != .us ? "fr" : "en"
        let id = try await client.createMandate(
            email: email, mandateVersion: config.mandateVersion, textSHA256: PrivacyMandateText.sha256(text),
            starts: starts, ends: ends, signature: signature, sealedProfile: sealed,
            brokers: selected.map {
                PrivacyMandateBroker(id: $0.id, name: $0.name, email: $0.email, law: residence.law, language: language)
            },
            appVersion: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "")
        let now = Int64(Date().timeIntervalSince1970)
        for broker in selected {
            await save(FfiPrivacyRequest(
                id: VaultSession.newPrivacyRequestID(), targetId: broker.id, targetName: broker.name, law: residence.law,
                channel: .email, to: broker.email ?? "", template: "", mode: .managed, sentAt: nil, status: .draft,
                statusAt: now, followUps: 0, managedRef: id, note: ""))
        }
        return id
    }

    /// Mirrors the service's statuses into the tracker (mode managed).
    func refreshManaged() async {
        guard let client else { return }
        let mandates = Set(requests.compactMap { $0.mode == .managed ? $0.managedRef : nil })
        for mandate in mandates {
            guard let status = try? await client.mandate(id: mandate) else { continue }
            for remote in status.requests {
                guard var local = requests.first(where: { $0.managedRef == mandate && $0.targetId == remote.brokerId })
                else { continue }
                let mapped = Self.status(remote.status, revoked: status.revoked)
                if mapped != local.status || local.sentAt != remote.sentAt {
                    local.status = mapped
                    local.sentAt = remote.sentAt
                    local.followUps = UInt32(max(0, remote.followUps))
                    local.statusAt = remote.updatedAt
                    await save(local)
                }
            }
        }
    }

    static func status(_ remote: String, revoked: Bool) -> FfiPrivacyStatus {
        switch remote {
        case "sent", "follow_up_sent": .sent
        case "needs_confirmation", "needs_action": .needsConfirmation
        case "completed": .completed
        case "refused": .refused
        case "cancelled": .closed
        default: revoked ? .closed : .draft
        }
    }

    func revoke(_ mandateID: String) async throws(PrivacyServiceError) {
        guard let client else { throw .notConfigured }
        try await client.revoke(mandateID: mandateID)
        await refreshManaged()
    }
}

extension PrivacyReminders {
    static func isOpenStatus(_ status: FfiPrivacyStatus) -> Bool {
        switch status {
        case .sent, .acknowledged, .needsConfirmation: true
        case .draft, .completed, .refused, .closed: false
        }
    }
}
