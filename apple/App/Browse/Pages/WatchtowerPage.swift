import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

/// Watchtower page of the main window (Mac, iPad). Everything comes from the core's report
/// (`WatchtowerModel`); nothing is shown before it.
struct WatchtowerPage: View {
    @Environment(AppModel.self) private var model

    private var watchtower: WatchtowerModel { model.watchtower }

    var body: some View {
        ScrollView {
            RXMacWatchtowerContent()
                .frame(maxWidth: 960, alignment: .leading)
                .padding(.horizontal, Theme.Space.xxl)
                .padding(.vertical, Theme.Space.xl)
                .frame(maxWidth: .infinity)
        }
        .background { Theme.page.ignoresSafeArea() }
        .navigationTitle("Watchtower")
        .toolbar {
            #if os(macOS)
            ToolbarItem { refreshButton.buttonStyle(QuietIconButtonStyle()) }
                .sharedBackgroundVisibility(.hidden)
            #else
            ToolbarItem { refreshButton }
            #endif
        }
        .task(id: model.session.summariesRevision) {
            watchtower.refreshIfNeeded(model.session)
            _ = try? await model.session.seenByFormerMemberItems()
        }
        .onChange(of: watchtower.checkBreaches) { watchtower.refreshIfNeeded(model.session) }
        .onChange(of: watchtower.checkTransport) { watchtower.refreshIfNeeded(model.session) }
        .onChange(of: model.session.hiddenVaultIDs) { watchtower.refreshIfNeeded(model.session) }
        // Without it, the identifier replaces the one of every control inside.
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("page.watchtower")
    }

    private var refreshButton: some View {
        Button {
            watchtower.refresh(model.session)
        } label: {
            Label("browse.analyzeAgain", systemImage: "arrow.clockwise").labelStyle(.iconOnly)
        }
        .disabled(watchtower.isRunning)
        .help(Text("browse.analyzeAgain"))
        .accessibilityIdentifier("watchtower.refresh")
    }
}

extension WatchtowerModel {
    /// The data state of the RX pages (iPhone and Mac): no item is an empty vault, a failed run
    /// keeps the last report under the error, no report yet is loading. The error has fixed
    /// words; the raw error is in the log, never on screen.
    static func loadable(report: FfiWatchtowerReport?, phase: Phase, items: Int) -> DBLoadable<FfiWatchtowerReport> {
        if items == 0 { return .empty }
        if case .failed = phase {
            return .failed(
                DBLoadError(title: String(localized: "rx.watchtower.failed"), message: failureMessage),
                previous: report)
        }
        if let report { return .content(report) }
        return .loading(previous: nil)
    }

    var hasFailed: Bool { if case .failed = phase { true } else { false } }
}

// MARK: - Score

/// Semicircle gauge of the core's score, in the accent as on iPhone: the verdict beside it says what to
/// do. A press says how the score is counted.
struct ScoreGauge: View {
    /// Nil while the first report runs.
    let report: FfiWatchtowerReport?
    @State private var showsFormula = false
    @ScaledMetric(relativeTo: .largeTitle) private var digits = Theme.RX.Typography.display.spec.size

    private var score: Int? { report.map { Int($0.score) } }

    private static let arcStyle = StrokeStyle(lineWidth: 14, lineCap: .round)

    var body: some View {
        if let report {
            Button { showsFormula = true } label: { dial }
                .rxPress()
                .accessibilityHint(Text("watchtower.formula.hint.a11y"))
                .accessibilityIdentifier("watchtower.formula")
                .sheet(isPresented: $showsFormula) {
                    ScoreFormulaSheet(report: report)
                        #if os(macOS)
                        .onExitCommand { showsFormula = false }
                        #endif
                }
        } else {
            dial
        }
    }

    private var dial: some View {
        ZStack(alignment: .bottom) {
            Arc(fraction: 1)
                .stroke(Color.primary.opacity(0.10), style: Self.arcStyle)
            if let score {
                Arc(fraction: Double(score) / 100)
                    .stroke(Theme.RX.Palette.accentText.color, style: Self.arcStyle)
            }
            Text(verbatim: score.map { "\($0)/100" } ?? "–")
                .font(Theme.RX.Typography.display.font(size: min(digits, 64)))
                .foregroundStyle(Theme.RX.Palette.textPrimary.color)
                .monospacedDigit()
                .lineLimit(1)
                .minimumScaleFactor(0.5)
                // Inside the arc, so the figure never touches it.
                .frame(maxWidth: 140)
                .padding(.bottom, 2)
        }
        .frame(width: 230, height: 125)
        .contentShape(.rect)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("browse.securityScore"))
        .accessibilityValue(score.map { Text(verbatim: "\($0)/100") } ?? Text("browse.analyzing"))
    }

    /// Upper half circle, filled from the left by `fraction`.
    private struct Arc: Shape {
        let fraction: Double

        func path(in rect: CGRect) -> Path {
            let lineInset: CGFloat = 8
            let radius = min(rect.width / 2, rect.height) - lineInset
            let center = CGPoint(x: rect.midX, y: rect.maxY - lineInset)
            var path = Path()
            path.addArc(
                center: center, radius: radius, startAngle: .degrees(180),
                endAngle: .degrees(180 + 180 * min(max(fraction, 0), 1)), clockwise: false)
            return path
        }
    }
}

// MARK: - Strength

/// "Force globale des mots de passe": the password fields by strength level, weakest first. Nothing
/// while every password is good or better: that is the normal state.
struct StrengthCard: View {
    /// Counts by level, 0 (trop court) to 4 (excellent).
    let levels: [Int]

    private static let names = [
        String(localized: "browse.tooShort"), String(localized: "browse.weak2"), String(localized: "browse.fair2"),
        String(localized: "browse.good2"), String(localized: "browse.excellent"),
    ]
    /// The colors of the score. Two levels that share one differ by strength.
    private static let colors: [Color] = [
        Theme.RX.Palette.negative.color, Theme.RX.Palette.negative.color.opacity(0.6), Theme.RX.Palette.warning.color,
        Theme.RX.Palette.positive.color.opacity(0.6), Theme.RX.Palette.positive.color,
    ]
    private var shown: [Int] { levels.indices.filter { levels[$0] > 0 } }

    var body: some View {
        if shown.contains(where: { $0 < 3 }) {
            RXCard {
                RXCardHeader(Text("browse.overallPasswordStrength"))
                VStack(alignment: .leading, spacing: Theme.Space.m) {
                    bar
                    ChipFlow(spacing: Theme.Space.l) { legendEntries }
                }
                .padding(.horizontal, Theme.Space.l)
                .padding(.vertical, Theme.Space.s)
            }
        }
    }

    private var bar: some View {
        let total = levels.reduce(0, +)
        return GeometryReader { geo in
            let spacing: CGFloat = 3
            let width = geo.size.width - spacing * CGFloat(shown.count - 1)
            HStack(spacing: spacing) {
                ForEach(shown, id: \.self) { i in
                    Self.colors[i]
                        .frame(width: max(6, width * CGFloat(levels[i]) / CGFloat(total)))
                }
            }
            .clipShape(.capsule)
        }
        .frame(height: 12)
        .accessibilityHidden(true)
    }

    private var legendEntries: some View {
        ForEach(shown, id: \.self) { i in
            HStack(spacing: Theme.Space.xs) {
                Circle().fill(Self.colors[i]).frame(width: 8, height: 8)
                Text("\(Self.names[i]) \(levels[i])")
                    .rxFont(.callout)
                    .monospacedDigit()
                    .foregroundStyle(.secondaryInk)
            }
            .accessibilityElement(children: .combine)
        }
    }
}

// MARK: - Cards

/// One card of the grid: the checks it counts and its copy.
struct WatchtowerCard: Identifiable {
    enum Source {
        case local
        /// Needs the breach ranges.
        case breaches
        /// Needs the 2FA and passkey catalogs.
        case sites
        /// Needs the HIBP breach catalog.
        case breachCatalog
        /// Needs the transport probe ("Vérifier le chiffrement des sites").
        case transport
    }

    /// The four red issue cards, on the Mac page and the iPhone tab alike.
    static let alertIDs: Set<String> = ["compromised", "expiring", "breached_site", "provider_exposed"]

    var isAlert: Bool { Self.alertIDs.contains(id) }

    let id: String
    let checks: [String]
    let title: String
    let message: String
    let symbol: String
    let source: Source

    /// The site check of a card made of `missing_2fa` or `passkey_available` alone: its list rows
    /// carry the setup button. Nil for every other card.
    var siteCheck: String? {
        guard checks.count == 1, let check = checks.first,
            SiteSetupOffer.Kind(rawValue: check) != nil
        else { return nil }
        return check
    }

    func itemIDs(in report: FfiWatchtowerReport) -> Set<String> {
        Set(report.checks.filter { checks.contains($0.check) }.flatMap(\.itemIds))
    }

    /// A check with items to look at, on the iPhone tab and the Mac page alike. A check whose
    /// source did not run is not flagged; the clear list says why it has no figure.
    func isFlagged(in report: FfiWatchtowerReport) -> Bool {
        !itemIDs(in: report).isEmpty
    }

    /// Why the red checks cannot be called clear, or nil when every one of them really ran: the
    /// breach ranges were all checked and each alert source was available. While a scan runs,
    /// the step it is on.
    static func alertGap(
        report: FfiWatchtowerReport, checkBreaches: Bool, breachCatalog: Bool, isRunning: Bool
    ) -> String? {
        let notes = all.filter(\.isAlert).compactMap {
            $0.unavailableNote(report: report, checkBreaches: checkBreaches, breachCatalog: breachCatalog)
        }
        let gap: String? = switch report.pwned {
        case .checked: notes.first
        case .partial: String(localized: "rx.watchtower.notChecked.partial")
        case .unavailable, .disabled: notes.first ?? String(localized: "browse.breachCheckTurnedOff2")
        }
        guard let gap else { return nil }
        return isRunning ? String(localized: "browse.checkingForBreaches") : gap
    }

    /// Why the card has no figure: its data source did not run. Nil when it did.
    func unavailableNote(report: FfiWatchtowerReport, checkBreaches: Bool, breachCatalog: Bool) -> String? {
        switch source {
        case .local:
            return nil
        case .breaches:
            switch report.pwned {
            case .disabled: return String(localized: "browse.breachCheckTurnedOff2")
            // Not run: with the setting off, the card says so instead of showing a clean result.
            case .unavailable:
                return checkBreaches ? String(localized: "browse.waitingForNetwork")
                    : String(localized: "browse.breachCheckTurnedOff2")
            case .checked, .partial: return nil
            }
        case .sites:
            // The site pack ships in the app: these checks never wait for "Vérifier les fuites".
            return report.sitesChecked ? nil : String(localized: "browse.siteCatalogNotDownloaded")
        case .breachCatalog:
            return breachCatalog ? nil
                : checkBreaches ? String(localized: "browse.breachListNotDownloaded")
                : String(localized: "browse.turnOnCheckFor")
        case .transport:
            guard !report.transportChecked else { return nil }
            // Cards are drawn by views, on the main actor.
            let on = MainActor.assumeIsolated { WatchtowerModel.checkTransportStored }
            return on ? String(localized: "watchtower.transport.pending")
                : String(localized: "watchtower.transport.off")
        }
    }

    /// The alert about one item in a sentence that names it: the account and the one reason. Nil when
    /// the report does not say which.
    func sentence(naming item: FfiItemSummary, in report: FfiWatchtowerReport) -> Text? {
        let reasons = id == "provider_exposed" ? ["compromised", "weak", "reused", "missing_2fa"] : checks
        let reason = reasons.first { check in
            report.checks.contains { $0.check == check && $0.itemIds.contains(item.id) }
        }
        return switch reason {
        case "compromised": Text("watchtower.named.compromised \(item.title)")
        case "breached_site": Text("watchtower.named.breachedSite \(item.title)")
        case "weak": Text("watchtower.named.weak \(item.title)")
        case "reused": Text("watchtower.named.reused \(item.title)")
        case "missing_2fa": Text("watchtower.named.noTwoFactor \(item.title)")
        case "expired": Text("watchtower.named.expired \(item.title)")
        case "expiring": Text("watchtower.named.expiring \(item.title)")
        default: nil
        }
    }

    /// The first open alert in that sentence, when it is about one item: the page and Home say the
    /// same words. Nil without an alert, or when it covers several items.
    @MainActor static func namedAlert(in report: FfiWatchtowerReport, of summaries: [FfiItemSummary]) -> Text? {
        guard let card = all.first(where: { $0.isAlert && $0.isFlagged(in: report) }) else { return nil }
        let ids = card.itemIDs(in: report)
        guard ids.count == 1, let item = summaries.first(where: { ids.contains($0.id) }) else { return nil }
        return card.sentence(naming: item, in: report)
    }

    /// The advice of check 18 for one item, from the report's transport rows. Nil when the item
    /// has no row.
    static func transportAdvice(itemID: String, in report: FfiWatchtowerReport) -> String? {
        let row = report.checks.first { $0.check == "transport" }?.transportRows.first { $0.itemId == itemID }
        return switch row?.advice {
        case "passkey": String(localized: "watchtower.transport.advice.passkey")
        case "enable_2fa": String(localized: "watchtower.transport.advice.enable2fa")
        case "enable_2fa_if_offered": String(localized: "watchtower.transport.advice.enable2faIfOffered")
        case "keep_2fa": String(localized: "watchtower.transport.advice.keep2fa")
        case "change_password": String(localized: "watchtower.transport.advice.changePassword")
        default: nil
        }
    }

    /// The card holding `check`, for the item detail.
    static func of(check: String) -> WatchtowerCard? {
        all.first { $0.checks.contains(check) }
    }

    /// Items a removed member of a shared vault could read (sharing spec 10.4): not a report
    /// check, the ids come from the sharing state.
    static let seenByFormerMember = WatchtowerCard(
        id: "seen_by_former_member", checks: [],
        title: VaultSession.seenByFormerMemberTitle,
        message: String(localized: "watchtower.seenByFormerMember.message"),
        symbol: "person.crop.circle.badge.xmark", source: .local)

    static let all: [WatchtowerCard] = [
        WatchtowerCard(
            id: "compromised", checks: ["compromised"],
            title: String(localized: "browse.compromisedPasswords"),
            message: String(localized: "browse.theyAppearInKnown"),
            symbol: "exclamationmark.octagon.fill", source: .breaches),
        WatchtowerCard(
            id: "breached_site", checks: ["breached_site"],
            title: String(localized: "browse.breachedSites"),
            message: String(localized: "browse.theseSitesHadBreach"),
            symbol: "exclamationmark.shield.fill", source: .breachCatalog),
        WatchtowerCard(
            id: "provider_exposed", checks: ["provider_exposed"],
            title: String(localized: "browse.exposedSignInAccounts"),
            message: String(localized: "browse.accountUseToSign"),
            symbol: "person.crop.circle.badge.exclamationmark", source: .local),
        WatchtowerCard(
            id: "reused", checks: ["reused"],
            title: String(localized: "browse.reusedPasswords"),
            message: String(localized: "browse.onePasswordOnSeveral"),
            symbol: "arrow.triangle.2.circlepath", source: .local),
        WatchtowerCard(
            id: "weak", checks: ["weak"],
            title: String(localized: "browse.weakPasswords"),
            message: String(localized: "browse.easyToGuessReplace"),
            symbol: "lock.open.fill", source: .local),
        WatchtowerCard(
            id: "passkey", checks: ["passkey_available"],
            title: String(localized: "browse.passkeysAvailable"),
            message: String(localized: "browse.theseSitesSupportPasskeys"),
            symbol: "person.badge.key.fill", source: .sites),
        WatchtowerCard(
            id: "2fa", checks: ["missing_2fa"],
            title: String(localized: "browse.twoFactorAuthenticationAvailable"),
            message: String(localized: "browse.theseSitesOfferOne"),
            symbol: "lock.shield.fill", source: .sites),
        WatchtowerCard(
            id: "transport", checks: ["transport"],
            title: String(localized: "watchtower.transport.title"),
            message: String(localized: "watchtower.transport.message"),
            symbol: "lock.trianglebadge.exclamationmark", source: .transport),
        WatchtowerCard(
            id: "http", checks: ["insecure_url"],
            title: String(localized: "browse.httpSites"),
            message: String(localized: "browse.theseAddressesArentEncrypted"),
            symbol: "globe.badge.chevron.backward", source: .local),
        WatchtowerCard(
            id: "expiring", checks: ["expired", "expiring"],
            title: String(localized: "browse.expiringItems"),
            message: String(localized: "browse.cardsDocumentsAndLicenses"),
            symbol: "calendar.badge.exclamationmark", source: .local),
        WatchtowerCard(
            id: "wifi", checks: ["wifi_insecure"],
            title: String(localized: "browse.poorlyProtectedWiFi"),
            message: String(localized: "browse.theseNetworksUseWep"),
            symbol: "wifi.exclamationmark", source: .local),
        WatchtowerCard(
            id: "ssh", checks: ["ssh_weak"],
            title: String(localized: "browse.weakSshKeys"),
            message: String(localized: "browse.rsaKeysUnder3"),
            symbol: "terminal.fill", source: .local),
        WatchtowerCard(
            id: "wallet", checks: ["wallet_no_backup"],
            title: String(localized: "browse.walletsWithoutBackup"),
            message: String(localized: "browse.noteWherePhysicalCopy"),
            symbol: "archivebox.fill", source: .local),
        WatchtowerCard(
            id: "duplicate", checks: ["duplicate"],
            title: String(localized: "browse.duplicates"),
            message: String(localized: "browse.sameSiteAndSame"),
            symbol: "square.on.square", source: .local),
        WatchtowerCard(
            id: "old", checks: ["old_password"],
            title: String(localized: "browse.oldPasswords"),
            message: String(localized: "browse.unchangedForOverYear"),
            symbol: "clock.arrow.circlepath", source: .local),
        WatchtowerCard(
            id: "pending", checks: ["pending_unused"],
            title: String(localized: "browse.pendingPassword"),
            message: String(localized: "browse.generatedPasswordNeverConfirmed"),
            symbol: "hourglass", source: .local),
        WatchtowerCard(
            id: "rotation_failed", checks: ["rotation_failed"],
            title: String(localized: "browse.rotationFailed"),
            message: String(localized: "browse.rotationFailed.message"),
            symbol: "exclamationmark.arrow.triangle.2.circlepath", source: .local),
        WatchtowerCard(
            id: "rotation_due", checks: ["rotation_due"],
            title: String(localized: "browse.rotationDue"),
            message: String(localized: "browse.rotationDue.message"),
            symbol: "arrow.triangle.2.circlepath.circle.fill", source: .local),
        WatchtowerCard(
            id: "dormant", checks: ["dormant"],
            title: String(localized: "browse.dormantKeys"),
            message: String(localized: "browse.keysUnusedOver90"),
            symbol: "key.fill", source: .local),
    ]
}

// MARK: - Setting

/// "Vérifier les fuites" and "Me prévenir": two quiet rows, a short line under each, the switch on
/// the right. What the check sends is one click away (the info button), not a paragraph.
struct BreachSettingCard: View {
    @Environment(AppModel.self) private var model
    @Environment(\.toast) private var toast
    @Environment(\.openURL) private var openURL
    @State private var showingDetails = false
    @State private var showingTransportDetails = false

    var body: some View {
        @Bindable var watchtower = model.watchtower
        EditorCard {
            VStack(spacing: 0) {
                row(title: "Vérifier les fuites", detail: "Tes mots de passe ne quittent jamais l'appareil.",
                    isOn: $watchtower.checkBreaches, id: "watchtower.checkBreaches") {
                    Button {
                        showingDetails = true
                    } label: {
                        InfoGlyph()
                    }
                    .buttonStyle(.plain)
                    .help("browse.whatSent")
                    .popover(isPresented: $showingDetails, arrowEdge: .bottom) {
                        VStack(alignment: .leading, spacing: Theme.Space.s) {
                            Text("""
                                Pour chaque mot de passe, Cleon envoie à Have I Been Pwned les 5 premiers \
                                caractères de son empreinte SHA-1, partagés avec des centaines d'autres, et \
                                compare le reste ici. La liste des sites piratés est téléchargée en entier \
                                et gardée une semaine. Désactivé, aucune requête réseau.
                                """)
                                .font(.callout)
                            // The address check is separate (privacy suite, spec 4): its own page,
                            // its own consent, one address at a time.
                            Text("watchtower.breach.emailCheckSeparate")
                                .font(.footnote)
                                .foregroundStyle(.secondaryInk)
                        }
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(width: 320)
                        .padding(Theme.Space.l)
                    }
                    .accessibilityLabel(Text("browse.whatSent"))
                    .accessibilityIdentifier("watchtower.checkBreaches.info")
                }
                Divider().padding(.horizontal, Theme.Space.l)
                row(title: "watchtower.transport.setting.title", detail: "watchtower.transport.setting.detail",
                    isOn: $watchtower.checkTransport, id: "watchtower.checkTransport") {
                    Button {
                        showingTransportDetails = true
                    } label: {
                        InfoGlyph()
                    }
                    .buttonStyle(.plain)
                    .help("browse.whatSent")
                    .popover(isPresented: $showingTransportDetails, arrowEdge: .bottom) {
                        Text("watchtower.transport.setting.info")
                            .font(.callout)
                            .fixedSize(horizontal: false, vertical: true)
                            .frame(width: 320)
                            .padding(Theme.Space.l)
                    }
                    .accessibilityLabel(Text("browse.whatSent"))
                    .accessibilityIdentifier("watchtower.checkTransport.info")
                }
                Divider().padding(.horizontal, Theme.Space.l)
                row(title: "Me prévenir", detail: "Le nombre seulement, jamais le nom d'un élément.",
                    isOn: $watchtower.notify, id: "watchtower.notify") { EmptyView() }
            }
        }
        // The system said no: the switch went back off, and this says why with a way out.
        .onChange(of: watchtower.notifyDenials) { _, _ in
            let openURL = openURL
            toast(.info(
                String(localized: "rx.watchtower.notify.denied"), systemImage: "bell.slash",
                action: DBToastButton(String(localized: "app.openSettings")) {
                    if let url = Self.notificationSettingsURL { openURL(url) }
                }))
        }
    }

    /// The app's page in Settings (iOS), or the Notifications pane (macOS).
    private static var notificationSettingsURL: URL? {
        #if canImport(UIKit)
        URL(string: UIApplication.openSettingsURLString)
        #else
        URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension")
        #endif
    }

    private func row<Accessory: View>(
        title: LocalizedStringKey, detail: LocalizedStringKey, isOn: Binding<Bool>, id: String,
        @ViewBuilder accessory: () -> Accessory
    ) -> some View {
        HStack(spacing: Theme.Space.m) {
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                HStack(spacing: Theme.Space.xs) {
                    Text(title).rxFont(.body)
                    accessory()
                }
                Text(detail).rxFont(.footnote).foregroundStyle(.secondaryInk)
            }
            Spacer(minLength: Theme.Space.m)
            Toggle(title, isOn: isOn)
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
                .accessibilityIdentifier(id)
        }
        .padding(.horizontal, Theme.Space.l)
        .padding(.vertical, Theme.Space.m)
    }
}

/// The info mark after a setting's name, with a target as tall as a control.
private struct InfoGlyph: View {
    var body: some View {
        Image(systemName: "info.circle")
            .foregroundStyle(.secondaryInk)
            .frame(minWidth: Theme.RX.Metrics.minTapTarget, minHeight: Theme.RX.Metrics.minTapTarget)
            .contentShape(.rect)
    }
}
