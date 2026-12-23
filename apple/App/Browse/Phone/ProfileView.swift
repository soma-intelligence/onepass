#if os(macOS)
import AppKit
#endif
import DesignKit
import SwiftUI
import VaultKit

/// Accueil > Profil (iPhone, iPad), the Profil page of the sidebar (Mac): whose account it is (photo,
/// name, ID to copy, work domains, sync), Sécurité (spec 2026-11-14-profile-account-security), then two
/// cards. Identité shows the main identity (name, address on
/// one line, phone, email); Carte de paiement the main card (holder, number as its first and last four
/// digits, expiry). Each card edits its item, or changes which item is the main one ("Automatique"
/// falls back to the first). Without an identity or a card, the card offers to add one. The fields
/// are read through the item loading path; an item behind a reprompt or the Travel Mode guard shows
/// its title only, its fields stay in its detail. Nothing is changed on the page itself: each row of
/// Compte and Sécurité opens the screen that does it.
struct ProfileView: View {
    @Environment(AppModel.self) private var model
    #if os(iOS)
    @Environment(\.pushPhoneRoute) private var push
    @Environment(\.openPhoneTab) private var openPhoneTab
    /// On a tab stack of the iPhone; on the iPad split view (and the unfolded iPhone) an item opens
    /// as on the Mac.
    @Environment(\.inPhoneTabs) private var inPhoneTabs
    /// Set when the Profil is a sheet (unfolded iPhone): "Fermer", and Réglages open once it is closed.
    @Environment(\.closeProfileSheet) private var closeProfileSheet
    #elseif os(macOS)
    @Environment(\.openSettings) private var openSettingsWindow
    #endif
    @State private var changingPassword = false
    @Environment(\.horizontalSizeClass) private var sizeClass
    @State private var identity: FfiItem?
    @State private var card: FfiItem?
    @State private var picking: ProfileKind?
    /// The ID row says "copié" a moment after a tap (the toast can be under a sheet).
    @State private var idCopied = false
    /// RX look: the round avatar, RX cards on one 16/24 grid.
    @AppStorage(RXDesign.storageKey, store: AppModel.browseDefaults) private var rxDesign = RXDesign.launchDefault

    private var session: VaultSession { model.session }

    /// The widest the cards get (Watchtower's readable width).
    private static let readableWidth: CGFloat = 640

    private var sideMargin: CGFloat {
        #if os(macOS)
        // As the other Mac pages: the frosted frame takes its own inset.
        Theme.RX.Space.xl + MacGlass.inset
        #else
        rxDesign ? Theme.RX.Space.gutter : Theme.Space.gutter(regularWidth: sizeClass == .regular)
        #endif
    }

    var body: some View {
        let mainIdentity = session.mainIdentity
        let mainCard = session.mainCard
        let _ = model.settingsRevision
        ScrollView {
            VStack(alignment: .leading, spacing: rxDesign ? Theme.RX.Space.xl : Theme.Space.l) {
                header
                accountCard
                securityCard
                identityCard(mainIdentity)
                paymentCard(mainCard)
            }
            // Mac and iPad: the cards keep a readable width, centred, instead of spanning the window.
            .frame(maxWidth: Self.readableWidth)
            .frame(maxWidth: .infinity)
            .padding(.horizontal, sideMargin)
            .padding(.bottom, Theme.Space.xl)
            .environment(\.rxCards, rxDesign)
        }
        #if os(iOS)
        .background {
            if !rxDesign { PhoneBackground() }
        }
        .rxPlainPage(rxDesign)
        .navigationBarTitleDisplayMode(.inline)
        #else
        .background { Theme.page.ignoresSafeArea() }
        #endif
        .navigationTitle("Profil")
        #if os(iOS)
        .toolbar {
            if let closeProfileSheet {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Fermer") { closeProfileSheet {} }
                        .accessibilityIdentifier("profile.close")
                        .tint(.primary)
                }
            }
        }
        #endif
        .task(id: LoadKey(identity: mainIdentity?.id, card: mainCard?.id, revision: session.summariesRevision)) {
            identity = await load(mainIdentity)
            card = await load(mainCard)
        }
        .sheet(item: $picking) { kind in
            ProfilePicker(kind: kind)
        }
        .sheet(isPresented: $changingPassword) { ChangePasswordSheet() }
        .task { model.watchtower.refreshIfNeeded(session) }
    }

    private struct LoadKey: Equatable {
        let identity: String?
        let card: String?
        let revision: Int
    }

    /// The item behind a summary, nil when it cannot be read or is behind extra protection.
    private func load(_ summary: FfiItemSummary?) async -> FfiItem? {
        guard let summary, session.state == .unlocked else { return nil }
        guard let item = try? await session.storedItem(vaultID: summary.vaultId, itemID: summary.id) else { return nil }
        if item.reprompt || (item.travelGuard && session.isTravelling) { return nil }
        return item
    }

    // MARK: - Header

    private var header: some View {
        VStack(spacing: Theme.Space.s) {
            if rxDesign {
                RXAvatar(initials: model.initials, photo: model.profileImage, size: 88, ring: false)
                    .padding(.bottom, Theme.RX.Space.xs)
            } else {
                AccountBadgeAvatar(
                    initials: model.initials, photo: model.profileImage, color: model.accountTint,
                    badge: model.accountBadge, size: 72)
                    .accessibilityHidden(true)
            }
            let name = model.settings.displayName
            if !name.isEmpty {
                Text(verbatim: name)
                    .font(.title2.weight(.bold))
                    .multilineTextAlignment(.center)
            }
            if let label = model.activeProfile?.label, !label.isEmpty, label != name {
                Text(verbatim: label)
                    .font(.subheadline)
                    .foregroundStyle(.secondaryInk)
            }
            // Only the exception: a personal device is the normal state.
            if model.settings.deviceMode == .shared {
                Text("Appareil partagé")
                    .font(.subheadline)
                    .foregroundStyle(.secondaryInk)
                    .accessibilityIdentifier("profile.deviceBadge")
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.top, rxDesign ? Theme.RX.Space.xl : Theme.Space.l)
    }

    // MARK: - Compte

    /// The kind of account when it is not a personal one, its ID, its work domains and its sync.
    private var accountCard: some View {
        let profile = model.activeProfile
        let kind = profile.flatMap { $0.kind == .personal ? nil : ProfileFacts.kindLabel($0.kind) }
        let domains = profile?.workDomains.joined(separator: ", ") ?? ""
        return ProfileCard(title: "profile.account.title", canChange: false, onChange: {}) {
            ProfileRow(label: "profile.account.kind", value: kind)
            if let full = profile?.accountID, let short = ProfileFacts.shortID(full) {
                ProfileCopyRow(label: "profile.account.id", value: short, copied: idCopied, id: "profile.account.id") {
                    session.copy(full, concealed: false)
                    model.showToast(String(localized: "profile.account.idCopied"))
                    idCopied = true
                    Task {
                        try? await Task.sleep(for: Motion.copiedHold)
                        idCopied = false
                    }
                }
            }
            ProfileRow(label: "profile.account.workDomains", value: domains)
            TimelineView(.periodic(from: .now, by: 60)) { context in
                ProfileNavRow(
                    label: "profile.account.sync", value: ProfileFacts.syncLine(model.syncStatus, now: context.date),
                    id: "profile.account.sync"
                ) {
                    openSettings(.sync)
                }
            }
        }
        .accessibilityIdentifier("profile.account")
    }

    // MARK: - Sécurité

    private var securityCard: some View {
        ProfileCard(title: "profile.security.title", canChange: false, onChange: {}) {
            ProfileNavRow(label: "profile.security.watchtower", value: watchtowerText, id: "profile.security.watchtower") {
                #if os(iOS)
                if inPhoneTabs { openPhoneTab(.watchtower); return }
                #endif
                model.page = .watchtower
            }
            ProfileNavRow(label: "profile.security.unlock", value: unlockText, id: "profile.security.unlock") {
                openSettings(.security)
            }
            ProfileNavRow(
                label: "profile.security.device",
                value: model.settings.deviceMode == .shared
                    ? String(localized: "profile.security.device.shared") : String(localized: "profile.security.device.personal"),
                id: "profile.security.device"
            ) {
                openSettings(.security, focus: SecuritySettings.deviceModeAnchor)
            }
            ProfileNavRow(label: "profile.security.password", id: "profile.security.password") {
                changingPassword = true
            }
            ProfileNavRow(
                label: "profile.security.passkeys", value: session.counts().passkeys.formatted(),
                id: "profile.security.passkeys"
            ) {
                #if os(iOS)
                if inPhoneTabs { push(.list(.passkeys)); return }
                #endif
                model.showItems(.passkeys)
            }
        }
        .accessibilityIdentifier("profile.security")
    }

    /// How many problems Watchtower found. Nothing when all is well: the row alone leads there.
    private var watchtowerText: String? {
        let failed = if case .failed = model.watchtower.phase { true } else { false }
        switch ProfileFacts.watchtowerStatus(model.watchtower.report, failed: failed, among: ProfileFacts.problemChecks) {
        case .analyzing: return String(localized: "profile.security.analyzing")
        case .unavailable: return String(localized: "profile.security.unavailable")
        case .clear: return nil
        case .issues:
            let findings = ProfileFacts.topIssues(model.watchtower.report, among: ProfileFacts.problemChecks, limit: .max)
                .reduce(0) { $0 + Int($1.findings) }
            return String(localized: "profile.security.issues \(findings)")
        }
    }

    private var unlockText: String? {
        let biometry = model.settings.deviceMode.biometricsAllowed && session.canUseBiometrics
            ? OnboardingModel.biometryName : nil
        return ProfileFacts.unlockLine(biometry: biometry, delay: model.settings.autoLockDelay)
    }

    /// A Réglages page, scrolled to `focus` if given: the main window or the Settings window on the
    /// Mac, the settings sheet elsewhere (after the Profil sheet is closed, when it is one).
    private func openSettings(_ page: SettingsPage, focus: String? = nil) {
        model.settingsPageRequest = page
        model.settingsFocusRequest = focus
        #if os(macOS)
        if model.openSettingsInWindow(page) { return }
        NSApp.activate()
        openSettingsWindow()
        #elseif os(iOS)
        if let closeProfileSheet {
            closeProfileSheet { model.showSettings = true }
        } else {
            model.showSettings = true
        }
        #else
        model.showSettings = true
        #endif
    }

    // MARK: - Identité

    @ViewBuilder private func identityCard(_ summary: FfiItemSummary?) -> some View {
        ProfileCard(
            title: "profile.identity", canChange: summary != nil, onChange: { picking = .identity }
        ) {
            if let summary {
                let loaded = identity.flatMap { $0.id == summary.id ? $0 : nil }
                if let loaded {
                    // Not again when it is the account's name, above.
                    let name = Self.fullName(loaded) ?? summary.title
                    ProfileRow(label: "profile.name", value: name == model.settings.displayName ? nil : name)
                    ProfileRow(label: "profile.address", value: Self.address(loaded))
                    ProfileRow(label: "profile.phone", value: Self.phone(loaded))
                    ProfileRow(label: "profile.email", value: Self.text(loaded, "email"))
                } else {
                    ProfileRow(label: "profile.name", value: summary.title)
                }
                ProfileAction(title: "common.edit", spoken: "profile.editIdentity", id: "profile.identity.edit") {
                    edit(summary)
                }
            } else {
                ProfileAction(title: "profile.addIdentity", id: "profile.identity.add") {
                    model.perform(.newItem(.identity))
                }
            }
        }
        .accessibilityIdentifier("profile.identity")
    }

    // MARK: - Carte de paiement

    @ViewBuilder private func paymentCard(_ summary: FfiItemSummary?) -> some View {
        ProfileCard(
            title: "profile.paymentCard", canChange: summary != nil, onChange: { picking = .card }
        ) {
            if let summary {
                let loaded = card.flatMap { $0.id == summary.id ? $0 : nil }
                if let loaded {
                    ProfileRow(label: "profile.cardholder", value: Self.text(loaded, "cardholder"))
                    ProfileRow(label: "profile.cardNumber", value: Self.maskedNumber(loaded) ?? summary.cardMask, monospaced: true)
                    ProfileRow(label: "profile.expiry", value: Self.expiry(loaded), monospaced: true)
                } else {
                    ProfileRow(label: "profile.card", value: summary.title)
                    ProfileRow(label: "profile.cardNumber", value: summary.cardMask, monospaced: true)
                }
                ProfileAction(title: "common.edit", spoken: "profile.editCard", id: "profile.card.edit") {
                    edit(summary)
                }
            } else {
                ProfileAction(title: "profile.addCard", id: "profile.card.add") {
                    model.perform(.newItem(.creditCard))
                }
            }
        }
        .accessibilityIdentifier("profile.card")
    }

    /// The item's detail, opening straight in its editor (after its reprompt, if any): pushed on
    /// the iPhone tabs, revealed in the item list elsewhere (iPad, Mac).
    private func edit(_ summary: FfiItemSummary) {
        let ref = ItemRef(vaultID: summary.vaultId, itemID: summary.id)
        model.editOnOpen = ref
        #if os(iOS)
        if inPhoneTabs { push(.item(ref)); return }
        #endif
        model.perform(.reveal(ref))
    }

    // MARK: - Field reading (template ids of the core: identity and credit_card)

    private static func value(_ item: FfiItem, _ id: String) -> FfiFieldValue? {
        item.sections.lazy.flatMap(\.fields).first { $0.id == id }?.value
    }

    private static func text(_ item: FfiItem, _ id: String) -> String? {
        switch value(item, id) {
        case .text(let v), .email(let v), .phone(let v): v.isEmpty ? nil : v
        default: nil
        }
    }

    /// "Camille Anne Durand": first, middle and last names.
    private static func fullName(_ item: FfiItem) -> String? {
        let parts = ["first_name", "middle_name", "last_name"].compactMap { text(item, $0) }
        return parts.isEmpty ? nil : parts.joined(separator: " ")
    }

    /// The address on one line ("12 rue X, 75011 Paris, France").
    private static func address(_ item: FfiItem) -> String? {
        guard case .address(let a) = value(item, "address") else { return nil }
        let line = AddressEditor.lines(a).replacingOccurrences(of: "\n", with: ", ")
        return line.isEmpty ? nil : line
    }

    /// The mobile phone, else home, else work.
    private static func phone(_ item: FfiItem) -> String? {
        ["mobile_phone", "home_phone", "work_phone"].lazy.compactMap { text(item, $0) }.first
    }

    /// "4242 •••• 4242": the first and last four digits, never more of the number.
    private static func maskedNumber(_ item: FfiItem) -> String? {
        guard case .concealed(let number) = value(item, "number") else { return nil }
        let digits = number.filter { $0 != " " && $0 != "-" }
        guard digits.count >= 8, digits.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
        return "\(digits.prefix(4)) \u{2022}\u{2022}\u{2022}\u{2022} \(digits.suffix(4))"
    }

    private static func expiry(_ item: FfiItem) -> String? {
        guard case .monthYear(let year, let month) = value(item, "expiry") else { return nil }
        return FieldDates.monthYear(year: year, month: month)
    }
}

/// Which main item a picker chooses.
enum ProfileKind: String, Identifiable {
    case identity, card
    var id: String { rawValue }
}

/// A Profil card: the title, "Changer", then the rows.
private struct ProfileCard<Content: View>: View {
    let title: LocalizedStringKey
    let canChange: Bool
    let onChange: () -> Void
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: Theme.Space.m) {
                Text(title)
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: 4)
                if canChange {
                    Button("profile.change", action: onChange)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color.accentInk)
                        .frame(minHeight: 44)
                        .contentShape(.rect)
                        .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, Theme.Space.l)
            .padding(.top, Theme.Space.s)
            .frame(minHeight: 44)
            content
        }
        .padding(.bottom, Theme.Space.l)
        .phoneCard()
        // A container: the card's identifier never replaces its rows' own.
        .accessibilityElement(children: .contain)
    }
}

/// A label and its value; nothing when the value is empty.
private struct ProfileRow: View {
    let label: LocalizedStringKey
    let value: String?
    var monospaced = false

    var body: some View {
        if let value, !value.isEmpty {
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                Text(label)
                    .font(.footnote)
                    .foregroundStyle(.secondaryInk)
                Text(verbatim: value)
                    .font(monospaced ? .body.monospacedDigit() : .body)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, Theme.Space.l)
            .padding(.top, Theme.Space.s)
            .accessibilityElement(children: .combine)
            .privacySensitive()
        }
    }
}

/// A row copied on a tap: the label and value as `ProfileRow`, and the copy glyph, a check for a moment.
private struct ProfileCopyRow: View {
    let label: LocalizedStringKey
    let value: String
    let copied: Bool
    let id: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: Theme.Space.m) {
                VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                    Text(label)
                        .font(.footnote)
                        .foregroundStyle(.secondaryInk)
                    Text(verbatim: value)
                        .font(.body.monospaced())
                        .foregroundStyle(.primary)
                }
                Spacer(minLength: Theme.Space.s)
                Image(systemName: copied ? "checkmark" : "doc.on.doc")
                    .font(.body)
                    .foregroundStyle(.accentInk)
                    .accessibilityHidden(true)
            }
            .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
            .padding(.horizontal, Theme.Space.l)
            .padding(.top, Theme.Space.s)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(copied ? Text("profile.account.idCopied") : Text(label))
        .accessibilityValue(Text(verbatim: value))
        .accessibilityHint(Text("common.copy"))
        .accessibilityAddTraits(.isButton)
        .accessibilityIdentifier(id)
        .privacySensitive()
    }
}

/// A row that opens a screen: its name, what is set there, the chevron. The value goes under the name
/// when the text is large.
private struct ProfileNavRow: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    let label: LocalizedStringKey
    var value: String?
    let id: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: Theme.Space.m) {
                let layout = typeSize.isAccessibilitySize
                    ? AnyLayout(VStackLayout(alignment: .leading, spacing: Theme.Space.xxs))
                    : AnyLayout(HStackLayout(spacing: Theme.Space.m))
                layout {
                    Text(label)
                        .foregroundStyle(.primary)
                    if !typeSize.isAccessibilitySize { Spacer(minLength: 0) }
                    if let value {
                        Text(verbatim: value)
                            .foregroundStyle(.secondaryInk)
                            .multilineTextAlignment(typeSize.isAccessibilitySize ? .leading : .trailing)
                    }
                }
                .font(.body)
                .frame(maxWidth: .infinity, alignment: .leading)
                Image(systemName: "chevron.forward")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.tertiary)
                    .accessibilityHidden(true)
            }
            .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
            .padding(.horizontal, Theme.Space.l)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
        .accessibilityIdentifier(id)
    }
}

/// The card's action at its foot: "Modifier", "Ajouter une carte".
private struct ProfileAction: View {
    let title: LocalizedStringKey
    /// For VoiceOver, when two cards have a button of the same name.
    var spoken: LocalizedStringKey?
    let id: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.body.weight(.medium))
                .foregroundStyle(.accentInk)
                .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(Text(spoken ?? title))
        .padding(.horizontal, Theme.Space.l)
        .padding(.top, Theme.Space.s)
        .accessibilityIdentifier(id)
    }
}

/// "Changer": "Automatique" (the first identity or card) or one of the account's items of that type.
private struct ProfilePicker: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let kind: ProfileKind

    private var session: VaultSession { model.session }

    var body: some View {
        let type: FfiItemType = kind == .identity ? .identity : .creditCard
        let items = session.items(filter: .category(type), query: "", sort: .title).filter { $0.trashedAt == nil && !$0.archived }
        let current = kind == .identity ? session.mainIdentity?.id : session.mainCard?.id
        NavigationStack {
            List {
                Section {
                    Button {
                        choose(nil)
                    } label: {
                        VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                            Text("profile.automatic").foregroundStyle(.primary)
                            Text(kind == .identity ? "profile.automaticIdentityHint" : "profile.automaticCardHint")
                                .font(.caption)
                                .foregroundStyle(.secondaryInk)
                        }
                    }
                    .accessibilityIdentifier("profile.pick.automatic")
                }
                Section {
                    ForEach(items, id: \.id) { summary in
                        Button {
                            choose(summary)
                        } label: {
                            HStack {
                                ItemListRow(summary: summary, vaultName: nil)
                                if summary.id == current {
                                    Image(systemName: "checkmark")
                                        .font(.body.weight(.semibold))
                                        .foregroundStyle(Color.accentInk)
                                        .accessibilityLabel(Text("profile.selected"))
                                }
                            }
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            .navigationTitle(kind == .identity ? "profile.chooseIdentity" : "profile.chooseCard")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #else
            .frame(minWidth: 420, minHeight: 480)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Fermer") { dismiss() }
                        .tint(.primary)
                }
            }
        }
    }

    private func choose(_ summary: FfiItemSummary?) {
        let ref = summary.map { (vaultID: $0.vaultId, itemID: $0.id) }
        let kind = kind
        Task {
            do {
                if kind == .identity {
                    try await session.setMainIdentity(ref)
                } else {
                    try await session.setMainCard(ref)
                }
                dismiss()
            } catch {
                model.showToast(VaultError(error).localizedMessage, kind: .error)
            }
        }
    }
}
