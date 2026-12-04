import OnePassCore
import SwiftUI
import UserNotifications
import VaultKit

extension AppModel {
    /// The owner's side of the temporary share links (OP-40), for the open account. `nil` while
    /// the feature is off (`LinkShareFeature.isEnabled`), with no account or no hosted server.
    func linkShares() -> LinkShareCenter? {
        guard LinkShareFeature.isEnabled else { return nil }
        if let linkShareCenter { return linkShareCenter }
        guard let account = session.linkShareAccountID,
              let store = try? LinkShareStore.forAccount(account)
        else { return nil }
        let center = LinkShareCenter(client: CoreLinkShareClient(), store: store) { opened in
            Self.postLinkOpened(opened)
        }
        linkShareCenter = center
        return center
    }

    /// "Lien ouvert": the item title and the count, never a value.
    private static func postLinkOpened(_ opened: LinkShareOpened) {
        let content = UNMutableNotificationContent()
        content.title = String(localized: "linkShare.opened.title")
        content.body = String(localized: "linkShare.opened.body \(opened.title) \(opened.opens) \(opened.maxOpens)")
        content.threadIdentifier = "link-share"
        let request = UNNotificationRequest(
            identifier: "link-share.\(opened.id).\(opened.opens)", content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request) { _ in }
    }
}

/// "Partager par lien" (OP-40): the fields to include, how long and how many opens. The link is
/// shown once; the device keeps only what it needs to count opens and revoke.
struct LinkShareSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let item: FfiItem

    @State private var chosen: Set<String> = []
    @State private var expiry: FfiLinkExpiry = .oneDay
    @State private var maxOpens = 1
    @State private var busy = false
    @State private var link: String?
    @State private var errorMessage: String?

    private var candidates: [FfiField] { EmergencyFields.candidates(of: item) }

    var body: some View {
        NavigationStack {
            Form {
                if let link {
                    Section {
                        Text(verbatim: link)
                            .font(.footnote.monospaced())
                            .textSelection(.enabled)
                        ShareLink(item: link) { Label("linkShare.send", systemImage: "square.and.arrow.up") }
                    } footer: {
                        Text("linkShare.created.footer")
                    }
                } else {
                    Section {
                        ForEach(candidates, id: \.id) { field in
                            Toggle(isOn: Binding(
                                get: { chosen.contains(field.id) },
                                set: { if $0 { chosen.insert(field.id) } else { chosen.remove(field.id) } }
                            )) { Text(verbatim: field.label) }
                        }
                    } header: {
                        Text("linkShare.fields")
                    }
                    Section {
                        Picker("linkShare.expiry", selection: $expiry) {
                            Text("linkShare.expiry.hour").tag(FfiLinkExpiry.oneHour)
                            Text("linkShare.expiry.day").tag(FfiLinkExpiry.oneDay)
                            Text("linkShare.expiry.week").tag(FfiLinkExpiry.sevenDays)
                            Text("linkShare.expiry.month").tag(FfiLinkExpiry.thirtyDays)
                        }
                        Picker("linkShare.opens", selection: $maxOpens) {
                            ForEach([1, 3, 5, 10], id: \.self) { Text(verbatim: "\($0)").tag($0) }
                        }
                    } footer: {
                        Text("linkShare.warning")
                    }
                }
                if let errorMessage {
                    Section { Text(verbatim: errorMessage).foregroundStyle(.red) }
                }
                if let center = model.linkShareCenter, !center.registry.shares.isEmpty {
                    Section {
                        NavigationLink {
                            ActiveLinksView(center: center)
                        } label: {
                            Label("linkShare.active.title", systemImage: "link")
                        }
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle(Text("linkShare.title"))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(link == nil ? "common.cancel" : "common.done") { dismiss() }
                }
                if link == nil {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("linkShare.create") { create() }
                            .disabled(chosen.isEmpty || busy)
                    }
                }
            }
        }
        .paywallHost()
    }

    private func create() {
        guard model.unlock(.shareLink) else { return }
        guard let center = model.linkShares(), let server = MailboxEndpoints.hosted() else { return }
        busy = true
        let ids = candidates.map(\.id).filter(chosen.contains)
        Task {
            defer { busy = false }
            do {
                link = try await center.create(
                    session: model.session, item: item, fieldIDs: ids, expiry: expiry, maxOpens: maxOpens,
                    server: server)
            } catch {
                errorMessage = VaultError(error).localizedMessage
            }
        }
    }
}

/// "Liens actifs": every link this device made, its count and expiry, revoke in one gesture.
struct ActiveLinksView: View {
    let center: LinkShareCenter
    @State private var errorMessage: String?

    var body: some View {
        List {
            if center.registry.shares.isEmpty {
                Text("linkShare.active.empty").foregroundStyle(.secondary)
            }
            ForEach(center.registry.shares) { share in
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: share.title)
                    Text("linkShare.active.row \(share.opens) \(share.maxOpens) \(share.expiresAt.formatted(date: .abbreviated, time: .shortened))")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    if !share.isLive(at: .now) {
                        Text(stateText(share.state)).font(.footnote).foregroundStyle(.secondary)
                    }
                }
                .swipeActions {
                    if share.isLive(at: .now) {
                        Button("linkShare.revoke", role: .destructive) { revoke(share.id) }
                    }
                }
                .contextMenu {
                    if share.isLive(at: .now) {
                        Button("linkShare.revoke", systemImage: "xmark.circle", role: .destructive) { revoke(share.id) }
                    }
                }
            }
            if let errorMessage {
                Text(verbatim: errorMessage).foregroundStyle(.red)
            }
        }
        .navigationTitle(Text("linkShare.active.title"))
        .refreshable { await center.refresh() }
        .task { await center.refresh() }
    }

    private func stateText(_ state: LinkShareState) -> LocalizedStringKey {
        switch state {
        case .active, .expired: "linkShare.state.expired"
        case .usedUp: "linkShare.state.usedUp"
        case .revoked: "linkShare.state.revoked"
        }
    }

    private func revoke(_ id: String) {
        Task {
            do {
                try await center.revoke(id)
            } catch {
                errorMessage = VaultError(error).localizedMessage
            }
        }
    }
}
