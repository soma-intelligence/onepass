import Foundation
import OnePassCore
import os

/// The Mac side of "Mes agents" on the iPhone (agent identity spec 4): the phone's signed orders
/// (suspend, revoke, close a mission, stop every agent) are applied here at once, and the signed roster of this
/// Mac's agents goes to each phone approver.
///
/// Orders arrive through the Mac's one mailbox, at notice priority, opened by
/// `RemoteUnlocker.openAgentOrder` (the phone's signature, the approver list, expiry, replay), so
/// they open while the vault is locked too. With a session (full or agents-only) an order is
/// applied on the spot; locked, it waits in `pending` and the gate refuses the agents it names
/// (every agent after a stop), until the next session applies it.
///
/// The mailbox reads CloudKit only while a consumer is registered, so this reads in short rounds:
/// at launch, at each unlock, on a push, and every `checkInterval` (the fallback).
@MainActor
final class AgentControl {
    /// One order kept while locked (no secret: the kind, the phone and a code identity).
    struct PendingOrder: Codable, Equatable, Sendable {
        var kind: String
        var from: String
        var clientId: String?
        /// The mission a kept "close_mission" names.
        var missionId: String?

        init?(_ notice: FfiNotice) {
            switch notice.kind {
            case .revokeAgent: kind = "revoke"
            case .suspendAgent: kind = "suspend"
            case .closeMission: kind = "close_mission"
            case .stopAllAgents: kind = "stop_all"
            case .lock, .forgetUnlock: return nil
            }
            from = notice.from
            clientId = notice.clientId
            missionId = notice.missionId
        }

        var notice: FfiNotice? {
            let kind: FfiNoticeKind
            switch self.kind {
            case "revoke": kind = .revokeAgent
            case "suspend": kind = .suspendAgent
            case "close_mission": kind = .closeMission
            case "stop_all": kind = .stopAllAgents
            default: return nil
            }
            return FfiNotice(kind: kind, from: from, clientId: clientId, missionId: missionId)
        }
    }

    /// How long one round reads the mailbox (tests shorten it).
    var roundLength: Duration = .seconds(8)
    /// The fallback round while the app runs (a push usually comes first).
    static let checkInterval: Duration = .seconds(300)
    /// A roster unchanged is sent again after this long (the phone shows its date).
    static let rosterRefresh: TimeInterval = 6 * 3600

    static let pendingKey = "onepass.agents.pendingOrders"
    static let rosterRecordsKey = "onepass.agents.rosterRecords"
    static let rosterSentKey = "onepass.agents.rosterSentAt"

    private let vault: VaultSession
    private let hosts: DeveloperHosts
    private let channel: any RemoteChannel
    private let approverKeys: ApproverKeyStore
    private let defaults: UserDefaults
    private let mailbox: (String) -> RemoteMailbox
    private let now: @Sendable () -> Date
    private var round: Task<Void, Never>?
    private var ticker: Task<Void, Never>?
    private var lastRosterAt: Date?
    /// Called after an order was applied or kept (the settings read the agents again).
    var changed: (() -> Void)?
    private static let log = Logger(subsystem: "me.somalabs.onepass", category: "remote")

    init(
        vault: VaultSession, hosts: DeveloperHosts, channel: any RemoteChannel, approverKeys: ApproverKeyStore,
        defaults: UserDefaults = .standard, now: @escaping @Sendable () -> Date = { Date() },
        mailbox: @escaping (String) -> RemoteMailbox
    ) {
        self.vault = vault
        self.hosts = hosts
        self.channel = channel
        self.approverKeys = approverKeys
        self.defaults = defaults
        self.now = now
        self.mailbox = mailbox
    }

    // MARK: - Orders

    /// The orders opened while locked, oldest first.
    var pending: [PendingOrder] {
        guard let data = defaults.data(forKey: Self.pendingKey),
            let list = try? JSONDecoder().decode([PendingOrder].self, from: data)
        else { return [] }
        return list
    }

    private func setPending(_ list: [PendingOrder]) {
        if list.isEmpty {
            defaults.removeObject(forKey: Self.pendingKey)
        } else if let data = try? JSONEncoder().encode(list) {
            defaults.set(data, forKey: Self.pendingKey)
        }
    }

    /// The gate refuses this agent: an order waits for it (or a stop for every agent). A mission
    /// to close does not: the kept orders apply before any server of a session starts.
    func blocks(_ clientId: String) -> Bool {
        pending.contains { $0.kind == "stop_all" || ($0.clientId == clientId && $0.kind != "close_mission") }
    }

    /// Starts the fallback rounds and runs one now.
    func start() {
        guard ticker == nil else { return }
        let interval = Self.checkInterval
        ticker = Task { [weak self] in
            while !Task.isCancelled {
                await self?.check()
                do { try await Task.sleep(for: interval) } catch { return }
            }
        }
    }

    func stop() {
        ticker?.cancel()
        ticker = nil
        round?.cancel()
        round = nil
    }

    /// One round: the mailbox is read for `roundLength`, each order is applied or kept. A round
    /// already running is joined.
    func check() async {
        if let round {
            await round.value
            return
        }
        let task = Task { [weak self] in _ = await self?.readRound() }
        round = task
        await task.value
        round = nil
    }

    private func readRound() async {
        let approverKeys = self.approverKeys
        let path = vault.dbPath
        // No approval keys: no phone can address this Mac. The unlocker reads this Mac's id from
        // the store, locked or not.
        guard let keys = await Task.detached(operation: { try? approverKeys.load() }).value,
            let unlocker = try? await CoreThread.run({ try RemoteUnlocker(dbPath: path, macKeys: keys) })
        else { return }
        let box = mailbox(unlocker.deviceId())
        let id = await box.register(.notice) { [weak self] message in
            let blob = message.blob
            guard let notice = try? await CoreThread.run({ try unlocker.openAgentOrder(blob: blob) }) else {
                return false
            }
            await self?.received(notice)
            return true
        }
        try? await Task.sleep(for: roundLength)
        await box.unregister(id)
    }

    /// An order the core opened: applied on the session there is, else kept for the next one.
    func received(_ notice: FfiNotice) async {
        guard let order = PendingOrder(notice) else { return }
        if let session = vault.coreSession ?? vault.agentSession {
            await apply([order], on: session)
            await sendRosters(force: true)
        } else {
            setPending(pending + [order])
            Self.log.notice("agent order kept until the next unlock")
        }
        changed?()
    }

    /// The kept orders go to `session` (an unlock, or an agents-only window before its servers
    /// start). An order that fails stays kept.
    func applyPending(on session: Session) async {
        let list = pending
        guard !list.isEmpty else { return }
        let failed = await apply(list, on: session)
        setPending(failed)
        changed?()
    }

    @discardableResult
    private func apply(_ orders: [PendingOrder], on session: Session) async -> [PendingOrder] {
        let dir = hosts.dataDirectory
        var failed: [PendingOrder] = []
        for order in orders {
            guard let notice = order.notice else { continue }
            do {
                _ = try await CoreThread.run { try session.applyAgentOrder(dataDirPath: dir, notice: notice) }
            } catch {
                Self.log.error("agent order not applied")
                failed.append(order)
            }
        }
        return failed
    }

    // MARK: - Roster

    /// After an unlock: the kept orders apply, then the phones get the roster.
    func sessionUnlocked() async {
        if let core = vault.coreSession { await applyPending(on: core) }
        await sendRosters(force: false)
        await check()
    }

    /// The signed roster of this Mac's agents to each phone approver. The record sent before to a
    /// phone is erased, so one roster per phone waits in CloudKit. Unlocked vault only.
    func sendRosters(force: Bool) async {
        guard vault.state == .unlocked, let core = vault.coreSession else { return }
        let current = now()
        if !force, let last = lastRosterAt ?? defaults.object(forKey: Self.rosterSentKey) as? Date {
            let gap = current.timeIntervalSince(last)
            if gap >= 0, gap < Self.rosterRefresh { return }
        }
        let approverKeys = self.approverKeys
        guard let keys = await Task.detached(operation: { try? approverKeys.load() }).value,
            let me = core.thisDeviceId(),
            let list = try? await CoreThread.run({ try core.approvers() }),
            list.contains(where: { $0.deviceId == me && $0.role == .mac })
        else { return }
        let phones = list.filter { $0.role == .phone }.map(\.deviceId)
        guard !phones.isEmpty else { return }
        let dir = hosts.dataDirectory
        var records = defaults.dictionary(forKey: Self.rosterRecordsKey) as? [String: String] ?? [:]
        for phone in phones {
            do {
                let sealed = try await CoreThread.run {
                    try core.sealAgentRoster(keys: keys, dataDirPath: dir, phone: phone)
                }
                let id = "roster-" + RemoteApprover.hex(sealed.requestId)
                try await channel.post(RemoteMessage(
                    id: id, to: sealed.to, blob: sealed.blob,
                    expiresAt: Date(timeIntervalSince1970: TimeInterval(sealed.expiresAt))))
                if let old = records[phone], old != id { await channel.delete(old) }
                records[phone] = id
            } catch {
                Self.log.error("agent roster not sent")
            }
        }
        // Phones no longer listed: their last roster goes.
        for (phone, old) in records where !phones.contains(phone) {
            await channel.delete(old)
            records.removeValue(forKey: phone)
        }
        defaults.set(records, forKey: Self.rosterRecordsKey)
        lastRosterAt = current
        defaults.set(current, forKey: Self.rosterSentKey)
    }
}
