import DesignKit
import SwiftUI
import VaultKit

/// The Cléon privacy suite (spec 2026-12-04-privacy-suite-design.md): the vault's addresses in
/// public breaches, data brokers and the letters to them, the tracked requests, the managed
/// service and the over-sharing view. Opened from Watchtower, behind Cleon Pro.
struct PrivacyPage: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    @State private var privacy: PrivacyModel?
    @State private var verifying: String?
    @State private var letter: PrivacyLetterTarget?
    @State private var mandating = false
    @State private var brokerSearch = ""
    @State private var showsAllBrokers = false

    static let hibpURL = URL(string: "https://haveibeenpwned.com")!
    static let dropURL = URL(string: "https://consumer.drop.privacy.ca.gov")!

    var body: some View {
        NavigationStack {
            Group {
                if let privacy {
                    content(privacy)
                } else {
                    ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .navigationTitle(Text("privacy.title"))
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("privacy.done") { dismiss() }
                        .accessibilityIdentifier("privacy.done")
                }
            }
        }
        .task {
            if privacy == nil {
                let store = BrokerPackStore(
                    baseline: Bundle.main.url(forResource: BrokerPackStore.bundledName, withExtension: "json"))
                let m = PrivacyModel(session: model.session, brokerStore: store, reminders: SystemPrivacyReminderCenter())
                privacy = m
                await m.load()
                await m.refreshManaged()
            }
        }
        .paywallHost()
        #if os(macOS)
        .frame(minWidth: 560, minHeight: 640)
        #endif
        .accessibilityIdentifier("page.privacy")
    }

    @ViewBuilder
    private func content(_ privacy: PrivacyModel) -> some View {
        @Bindable var privacy = privacy
        Form {
            breachSection(privacy)
            brokerSection(privacy)
            if !privacy.requests.isEmpty { requestSection(privacy) }
            if privacy.config?.agent == true { managedSection(privacy) }
            oversharingSection(privacy)
        }
        .formStyle(.grouped)
        .sheet(item: Binding(get: { verifying.map(PrivacyEmailTarget.init) }, set: { verifying = $0?.email })) { target in
            PrivacyEmailSheet(privacy: privacy, email: target.email)
        }
        .sheet(item: $letter) { target in
            PrivacyLetterSheet(privacy: privacy, target: target)
        }
        .sheet(isPresented: $mandating) {
            PrivacyMandateSheet(privacy: privacy)
        }
        .alert(
            Text(verbatim: privacy.errorText ?? ""),
            isPresented: Binding(get: { privacy.errorText != nil }, set: { if !$0 { privacy.errorText = nil } })
        ) {
            Button("privacy.ok", role: .cancel) {}
        }
    }

    // MARK: Breaches

    @ViewBuilder
    private func breachSection(_ privacy: PrivacyModel) -> some View {
        Section {
            switch privacy.availability {
            case .loading:
                ProgressView()
            case .unavailable:
                Text("privacy.breach.unavailable").foregroundStyle(.secondaryInk)
            case .available(let config) where !config.hibp:
                Text("privacy.breach.unavailable").foregroundStyle(.secondaryInk)
            case .available:
                if privacy.emails.isEmpty {
                    Text("privacy.breach.noEmails").foregroundStyle(.secondaryInk)
                }
                ForEach(privacy.emails, id: \.address) { email in
                    emailRow(privacy, email)
                }
            }
        } header: {
            SettingsHeader("privacy.breach.header")
        } footer: {
            VStack(alignment: .leading, spacing: Theme.Space.s) {
                SettingsFootnote("privacy.breach.footer")
                Link(destination: Self.hibpURL) { Text("privacy.breach.attribution") }
                    .accessibilityIdentifier("privacy.breach.attribution")
            }
        }
    }

    private func emailRow(_ privacy: PrivacyModel, _ email: FfiVaultEmail) -> some View {
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            HStack {
                VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                    Text(verbatim: email.address)
                    Text("privacy.breach.items \(Int(email.items))").font(.footnote).foregroundStyle(.secondaryInk)
                }
                Spacer()
                Button {
                    guard model.unlock(.privacySuite) else { return }
                    verifying = email.address
                } label: {
                    Text(privacy.results[email.address] == nil ? "privacy.breach.check" : "privacy.breach.recheck")
                }
                .accessibilityIdentifier("privacy.breach.check")
            }
            if let result = privacy.results[email.address] {
                PrivacyBreachSummary(result: result)
            }
        }
    }

    // MARK: Brokers

    @ViewBuilder
    private func brokerSection(_ privacy: PrivacyModel) -> some View {
        @Bindable var privacy = privacy
        Section {
            Picker(selection: $privacy.residence) {
                ForEach(PrivacyResidence.allCases) { Text($0.title).tag($0) }
            } label: {
                Text("privacy.brokers.residence")
            }
            .onChange(of: privacy.residence) { Task { await privacy.loadBrokers() } }
            if privacy.residence == .california {
                Text("privacy.drop.body")
                Button {
                    openURL(Self.dropURL)
                } label: {
                    Label("privacy.drop.open", systemImage: "arrow.up.right.square")
                }
                .accessibilityIdentifier("privacy.drop.open")
            }
            TextField(ink: "privacy.brokers.search", text: $brokerSearch)
            let shown = filteredBrokers(privacy)
            ForEach(showsAllBrokers ? shown : Array(shown.prefix(25)), id: \.id) { broker in
                Button {
                    guard model.unlock(.privacySuite) else { return }
                    letter = .broker(broker, privacy.residence)
                } label: {
                    brokerRow(broker)
                }
                .buttonStyle(.plain)
            }
            if !showsAllBrokers && shown.count > 25 {
                Button("privacy.brokers.showAll \(shown.count)") { showsAllBrokers = true }
            }
        } header: {
            SettingsHeader("privacy.brokers.header")
        } footer: {
            SettingsFootnote("privacy.brokers.footer")
        }
    }

    private func filteredBrokers(_ privacy: PrivacyModel) -> [FfiBroker] {
        let q = brokerSearch.trimmingCharacters(in: .whitespaces).lowercased()
        guard !q.isEmpty else { return privacy.brokers }
        return privacy.brokers.filter { $0.name.lowercased().contains(q) || ($0.domain ?? "").contains(q) }
    }

    private func brokerRow(_ broker: FfiBroker) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                Text(verbatim: broker.name)
                Text(Self.categoryTitle(broker.category)).font(.footnote).foregroundStyle(.secondaryInk)
            }
            Spacer()
            Image(systemName: "chevron.forward")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.secondaryInk)
                .accessibilityHidden(true)
        }
        .contentShape(Rectangle())
    }

    static func categoryTitle(_ c: FfiBrokerCategory) -> String {
        switch c {
        case .peopleSearch: String(localized: "privacy.brokers.category.peopleSearch")
        case .marketing: String(localized: "privacy.brokers.category.marketing")
        case .risk: String(localized: "privacy.brokers.category.risk")
        case .other: String(localized: "privacy.brokers.category.other")
        }
    }

    // MARK: Requests

    private func requestSection(_ privacy: PrivacyModel) -> some View {
        Section {
            ForEach(privacy.requests, id: \.id) { request in
                VStack(alignment: .leading, spacing: Theme.Space.xs) {
                    HStack {
                        Text(verbatim: request.targetName)
                        Spacer()
                        Text(Self.statusTitle(request.status)).font(.footnote).foregroundStyle(.secondaryInk)
                    }
                    if let next = privacy.nextDeadline(request) {
                        Group {
                            if next.overdue {
                                StateNote(Text("privacy.requests.overdue \(Self.readable(next.due))"), tone: .warning)
                            } else {
                                Text("privacy.requests.due \(Self.readable(next.due))").foregroundStyle(.secondaryInk)
                            }
                        }
                        .font(.footnote)
                    }
                }
                .contextMenu { requestMenu(privacy, request) }
                .swipeActions { Button("privacy.requests.delete", role: .destructive) { Task { await privacy.delete(request) } } }
            }
        } header: {
            SettingsHeader("privacy.requests.header")
        }
    }

    /// A day of the core ("2026-12-21") as the person writes dates.
    private static func readable(_ day: String) -> String {
        guard let date = try? Date(day, strategy: .iso8601.year().month().day()) else { return day }
        var style = Date.FormatStyle(date: .long, time: .omitted)
        style.timeZone = .gmt
        return date.formatted(style)
    }

    @ViewBuilder
    private func requestMenu(_ privacy: PrivacyModel, _ request: FfiPrivacyRequest) -> some View {
        if request.mode == .selfSent, PrivacyReminders.isOpenStatus(request.status), !request.template.isEmpty {
            Button("privacy.requests.followUp") { letter = .followUp(request) }
        }
        Button("privacy.requests.markCompleted") { Task { await privacy.setStatus(request, .completed) } }
        Button("privacy.requests.markRefused") { Task { await privacy.setStatus(request, .refused) } }
        Button("privacy.requests.markClosed") { Task { await privacy.setStatus(request, .closed) } }
        Button("privacy.requests.delete", role: .destructive) { Task { await privacy.delete(request) } }
    }

    static func statusTitle(_ s: FfiPrivacyStatus) -> String {
        switch s {
        case .draft: String(localized: "privacy.status.draft")
        case .sent: String(localized: "privacy.status.sent")
        case .acknowledged: String(localized: "privacy.status.acknowledged")
        case .needsConfirmation: String(localized: "privacy.status.needsConfirmation")
        case .completed: String(localized: "privacy.status.completed")
        case .refused: String(localized: "privacy.status.refused")
        case .closed: String(localized: "privacy.status.closed")
        }
    }

    // MARK: Managed

    private func managedSection(_ privacy: PrivacyModel) -> some View {
        let mandates = Array(Set(privacy.requests.compactMap { $0.mode == .managed ? $0.managedRef : nil })).sorted()
        return Section {
            Button("privacy.managed.start") {
                guard model.unlock(.privacySuite) else { return }
                mandating = true
            }
            .accessibilityIdentifier("privacy.managed.start")
            ForEach(mandates, id: \.self) { id in
                Button("privacy.managed.revoke", role: .destructive) {
                    Task {
                        do {
                            try await privacy.revoke(id)
                        } catch {
                            privacy.errorText = String(localized: "privacy.managed.revokeFailed")
                        }
                    }
                }
            }
        } footer: {
            SettingsFootnote("privacy.managed.footer")
        }
    }

    // MARK: Over-sharing

    private func oversharingSection(_ privacy: PrivacyModel) -> some View {
        Section {
            if privacy.oversharing.isEmpty {
                Text("privacy.oversharing.empty").foregroundStyle(.secondaryInk)
            }
            ForEach(privacy.oversharing, id: \.site) { site in
                VStack(alignment: .leading, spacing: Theme.Space.s) {
                    HStack {
                        Text(verbatim: site.site)
                        Spacer()
                        if site.flagged > 0 {
                            StateNote(Text("privacy.oversharing.flagged \(Int(site.flagged))"), tone: .warning)
                                .font(.footnote)
                        }
                    }
                    PrivacyRoleChips(roles: site.roles) { role in
                        Task { await privacy.dismiss(site: site.site, role: role) }
                    }
                }
                .contextMenu {
                    Button("privacy.oversharing.write") {
                        guard model.unlock(.privacySuite) else { return }
                        letter = .site(site.site, privacy.residence)
                    }
                    Button("privacy.oversharing.forget", role: .destructive) {
                        Task { await privacy.forgetSite(site.site) }
                    }
                }
            }
        } header: {
            SettingsHeader("privacy.oversharing.header")
        } footer: {
            SettingsFootnote("privacy.oversharing.footer")
        }
    }
}

private struct PrivacyEmailTarget: Identifiable {
    let email: String
    var id: String { email }
}

/// The breach findings of one address, in neutral words.
struct PrivacyBreachSummary: View {
    let result: FfiBreachCheck

    var body: some View {
        switch result {
        case .pending:
            Text("privacy.breach.pending").font(.footnote).foregroundStyle(.secondaryInk)
        case .checked(_, let findings) where findings.isEmpty:
            Text("privacy.breach.none").font(.footnote).foregroundStyle(.secondaryInk)
        case .checked(_, let findings):
            VStack(alignment: .leading, spacing: Theme.Space.s) {
                ForEach(findings, id: \.name) { f in
                    VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                        Text("privacy.breach.appeared \(f.title)")
                        Text(verbatim: f.dataClasses.joined(separator: ", ")).foregroundStyle(.secondaryInk)
                        if f.changePassword && !f.items.isEmpty {
                            StateNote(Text("privacy.breach.changePassword"), tone: .warning)
                        }
                    }
                }
                Text("privacy.breach.sensitiveNote").foregroundStyle(.secondaryInk)
            }
            .font(.footnote)
        }
    }
}

/// The personal data a site received; a flagged chip can be dismissed.
struct PrivacyRoleChips: View {
    let roles: [FfiSharedRole]
    let dismiss: (String) -> Void

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: Theme.Space.s) { chips }
            VStack(alignment: .leading, spacing: Theme.Space.s) { chips }
        }
    }

    @ViewBuilder private var chips: some View {
        ForEach(roles, id: \.role) { role in
            HStack(spacing: Theme.Space.xs) {
                Text(PrivacyRoleChips.title(role.role))
                if role.flagged {
                    Button {
                        dismiss(role.role)
                    } label: {
                        // The touch target is wider than the chip.
                        Image(systemName: "xmark.circle.fill")
                            .contentShape(Rectangle().inset(by: Platform.isMac ? -8 : -14))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(Text("privacy.oversharing.dismiss"))
                }
            }
            .font(.footnote)
            .padding(.horizontal, Theme.Space.s)
            .padding(.vertical, Theme.Space.xs)
            .background(
                Capsule().fill(
                    role.flagged ? Theme.RX.Palette.warning.color.opacity(0.18) : Color.secondary.opacity(0.12)))
        }
    }

    /// A readable name of a fill role; the raw name when no label exists.
    static func title(_ role: String) -> String {
        switch role {
        case "given_name", "family_name", "full_name", "additional_name", "honorific_prefix", "birth_name":
            String(localized: "privacy.role.name")
        case "email": String(localized: "privacy.role.email")
        case "tel": String(localized: "privacy.role.phone")
        case "address_line1", "address_line2", "city", "postal_code", "region", "country":
            String(localized: "privacy.role.address")
        case "bday", "birth_place", "birth_country": String(localized: "privacy.role.birth")
        case "passport_number", "passport_issue_date", "passport_expiry", "passport_issuing_country":
            String(localized: "privacy.role.passport")
        case "license_number", "license_issue_date", "license_expiry", "license_issuing_country":
            String(localized: "privacy.role.license")
        case "cc_number", "cc_exp", "cc_exp_month", "cc_exp_year", "cc_name": String(localized: "privacy.role.card")
        case "nationality": String(localized: "privacy.role.nationality")
        case "sex": String(localized: "privacy.role.sex")
        default: role.replacingOccurrences(of: "_", with: " ")
        }
    }
}
