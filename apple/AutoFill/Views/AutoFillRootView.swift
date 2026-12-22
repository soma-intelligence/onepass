import DesignKit
import SwiftUI
import VaultKit
#if os(iOS)
import UIKit
#endif

/// The extension's interface: one screen per `AutoFillModel.Screen`. The views only display and
/// forward the user's choices to the model; the model decides and completes the request.
struct AutoFillRootView: View {
    let model: AutoFillModel
    let session: VaultSession
    let request: AutoFillRequest
    /// The device's accounts when there are several (account switcher of the lists, MACAPP-06).
    var accounts: AutoFillAccounts?
    /// Picking another account: the controller locks this session and opens that one.
    var switchAccount: (@MainActor (String) -> Void)?
    /// Item icons, as in the app's lists: the app's icon pack, else the site's own icon (the
    /// extension keeps its own site icon cache).
    @State private var icons: ItemIconResolver

    init(
        model: AutoFillModel, session: VaultSession, request: AutoFillRequest, accounts: AutoFillAccounts? = nil,
        switchAccount: (@MainActor (String) -> Void)? = nil
    ) {
        self.model = model
        self.session = session
        self.request = request
        self.accounts = accounts
        self.switchAccount = switchAccount
        let settings = session.environment.settings
        _icons = State(initialValue: ItemIconResolver.live(settings: settings, custom: .vault({ session }, capacity: 32)))
    }

    var body: some View {
        screen
            .tint(Theme.controlTint)
            .environment(\.autofillIcons, icons)
    }

    @ViewBuilder private var screen: some View {
        switch model.screen {
        case .starting, .finished:
            // Before `start` nothing is decided yet; after the end the controller is dismissing the
            // extension and nothing from the vault stays on screen.
            Color.clear
        case .locked:
            UnlockView(model: model, session: session, site: siteName, account: accounts?.shownName)
        case .noAccount:
            MessageView(
                model: model,
                message: String(localized: "views.createOrRestoreAccount"))
        case .needsSecretKey:
            MessageView(
                model: model,
                message: String(localized: "views.enterSecretKeyIn"))
        case .integrityFailure(let failure):
            IntegrityView(model: model, failure: failure)
        case .list(let matches, let others):
            CandidateListView(
                model: model, session: session, matches: matches, others: others, oneTimeCode: isOneTimeCodeList,
                site: siteName, accounts: accounts, switchAccount: switchAccount)
        case .passkeyRegistration(let suggestions):
            if case .passkeyRegistration(let registration) = request {
                PasskeyRegistrationView(
                    model: model, session: session, registration: registration, suggestions: suggestions)
            }
        case .save(let existing):
            if case .savePassword(let save) = request {
                SavePasswordView(model: model, session: session, request: save, existing: existing)
            }
        case .textItems(let items):
            TextItemsView(model: model, session: session, items: items)
        case .textFields(let item):
            TextFieldsView(model: model, session: session, item: item)
        case .configuration:
            ConfigurationView(model: model, session: session)
        }
    }

    /// One-time code list, or the list a direct code request falls back to.
    private var isOneTimeCodeList: Bool {
        switch request {
        case .oneTimeCodeList, .credential(_, .oneTimeCode, _, _): true
        default: false
        }
    }

    /// The site or app asking ("exemple.fr", "Instagram"), for the headings: the first service of the
    /// request, an app by its name, never its raw identifier (G12).
    private var siteName: String? {
        guard let service = request.primaryService,
            !service.identifier.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else { return nil }
        return service.shownName
    }
}

/// The accounts of the device for the list's switcher, and the one this request is open on.
struct AutoFillAccounts {
    let accounts: [AccountProfile]
    let current: String

    /// "Perso", "Travail": the account's label, else its kind.
    static func name(_ account: AccountProfile) -> String {
        let label = account.label.trimmingCharacters(in: .whitespacesAndNewlines)
        if !label.isEmpty { return label }
        switch account.kind {
        case .personal: return String(localized: "views.accountPersonal")
        case .business: return String(localized: "views.accountWork")
        case .managed: return String(localized: "views.accountOrganization")
        }
    }

    /// The name of the account this request is open on, nil when the device has only one.
    var shownName: String? {
        guard accounts.count > 1 else { return nil }
        return accounts.first { $0.slot == current }.map(Self.name)
    }
}

extension EnvironmentValues {
    /// The extension's site icon loader (`AutoFillRootView`).
    @Entry var autofillIcons: ItemIconResolver?
}

/// Navigation bar with the title and "Annuler" (every screen), and "Retour" when `back` is set, over
/// the grouped background of the app's iPhone screens.
struct AutoFillScaffold<Content: View>: View {
    let title: Text
    let model: AutoFillModel
    var back: (() -> Void)?
    @ViewBuilder let content: Content

    var body: some View {
        NavigationStack {
            content
                .background(AutoFillBackground())
                .navigationTitle(title)
                #if os(iOS)
                .navigationBarTitleDisplayMode(.inline)
                #endif
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("common.cancel") { model.cancel() }
                            .accessibilityIdentifier("autofill.cancel")
                    }
                    if let back {
                        ToolbarItem(placement: .navigation) {
                            Button("common.back", systemImage: "chevron.backward", action: back)
                                .accessibilityIdentifier("autofill.back")
                        }
                    }
                }
        }
    }
}

// MARK: - Design

extension ShapeStyle where Self == Color {
    /// Text under a title: 4.7:1 on the grouped page, where the system's `.secondary` is 3.1:1.
    static var secondaryInk: Color { Theme.RX.Palette.textSecondary.color }
    /// An action written as text: the accent, readable in light and dark.
    static var actionInk: Color { Theme.RX.Palette.accentText.color }
}

/// One layout change: 0.3 s without bounce, a short fade with Reduce Motion.
enum AutoFillMotion {
    static func layout(reduceMotion: Bool) -> Animation {
        reduceMotion ? .easeOut(duration: 0.2) : .spring(duration: 0.3, bounce: 0)
    }
}

/// The smallest height of a row that can be pressed.
enum AutoFillMetrics {
    static let row: CGFloat = 48
}

/// The screen behind the cards: the plain grouped background, like the app's own (iOS); the
/// window's own material on the Mac.
struct AutoFillBackground: View {
    var body: some View {
        #if os(iOS)
        Color(uiColor: .systemGroupedBackground)
            .ignoresSafeArea()
        #else
        Color.clear
        #endif
    }
}

extension View {
    /// A group of rows: the grouped cell color on the page, the app's card radius.
    func autofillCard() -> some View {
        let shape = RoundedRectangle(cornerRadius: Theme.RX.Radius.card, style: .continuous)
        #if os(iOS)
        let fill = Theme.card
        #else
        let fill = Color.primary.opacity(0.05)
        #endif
        return background(fill, in: shape)
            .clipShape(shape)
    }
}

/// The header of a group of rows.
struct AutoFillLabel: View {
    let text: Text

    init(_ text: LocalizedStringKey) { self.text = Text(text) }
    init(verbatim text: String) { self.text = Text(verbatim: text) }

    var body: some View {
        text
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(.secondaryInk)
            .padding(.leading, 16)
            .accessibilityAddTraits(.isHeader)
    }
}

/// An empty group: one short sentence where the rows would be.
struct AutoFillEmptyText: View {
    let text: LocalizedStringKey

    init(_ text: LocalizedStringKey) { self.text = text }

    var body: some View {
        Text(text)
            .font(.subheadline)
            .foregroundStyle(.secondaryInk)
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .autofillCard()
    }
}

/// A row that highlights while pressed, like a list row. iPhone: lit the instant the finger lands,
/// the highlight fading on release (`RowHighlightButtonStyle`, shared with the app).
struct AutoFillRowStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        #if os(iOS)
        RowHighlightButtonStyle().makeBody(configuration: configuration)
        #else
        configuration.label
            .background(configuration.isPressed ? Color.primary.opacity(0.08) : .clear)
            .contentShape(Rectangle())
        #endif
    }
}

/// An item row: chosen icon, site icon (or the category artwork), title, detail, and a trailing view.
struct AutoFillRow<Trailing: View>: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    let type: FfiItemType
    let title: String
    let detail: String
    let url: String?
    /// The item's chosen icon (`CustomIconKey`), nil for none.
    var custom: CustomIconKey? = nil
    @ViewBuilder var trailing: Trailing

    var body: some View {
        HStack(spacing: 12) {
            AutoFillIcon(type: type, title: title, url: url, custom: custom, size: 36)
            VStack(alignment: .leading, spacing: 0) {
                Text(verbatim: title)
                    .font(.body.weight(.semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(lines)
                if !detail.isEmpty {
                    Text(verbatim: detail)
                        .font(.subheadline)
                        .foregroundStyle(.secondaryInk)
                        .lineLimit(lines)
                }
            }
            Spacer(minLength: 4)
            trailing
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .frame(minHeight: 56)
    }

    /// Two accounts of one site differ by their username: it wraps at the accessibility sizes.
    private var lines: Int { typeSize.isAccessibilitySize ? 3 : 1 }
}

/// `ItemIcon` with the chosen icon, else the site icon, loaded through the extension's loader.
struct AutoFillIcon: View {
    @Environment(\.autofillIcons) private var loader
    let type: FfiItemType
    let title: String
    let url: String?
    var custom: CustomIconKey? = nil
    var size: CGFloat = 36
    /// The automatic icon the task found, with what it was found for. The chosen icon is read
    /// from the loader's memory at each frame, never kept here.
    @State private var resolved: Resolved?

    /// What the task follows: a new title can match another brand of the pack.
    private struct TaskID: Equatable {
        let url: String?
        let title: String
        let custom: CustomIconKey?
    }

    private struct Resolved: Equatable {
        let id: TaskID
        let data: Data?
        /// Distinct per answer: a chosen icon that just loaded redraws the view.
        let answer = UUID()
    }

    private var taskID: TaskID { TaskID(url: url, title: title, custom: custom) }

    /// The chosen icon in memory, else the automatic icon found for the current `taskID` (never
    /// one found for an older address or title), else the one already on this device.
    private var shown: Data? {
        guard let loader else { return nil }
        if let chosen = loader.chosenIcon(custom) { return chosen }
        if let resolved, resolved.id == taskID { return resolved.data }
        return loader.cachedIcon(for: url, title: title, custom: nil)
    }

    var body: some View {
        ItemIcon(type: type, title: title, siteIcon: shown, size: size, domain: ItemIconResolver.registrableDomain(url))
            .task(id: taskID) {
                let id = taskID
                guard let loader, url != nil || custom != nil else {
                    resolved = nil
                    return
                }
                let loaded = await loader.icon(for: id.url, title: id.title, custom: id.custom)
                withAnimation(.easeOut(duration: 0.15)) { resolved = Resolved(id: id, data: loaded) }
            }
    }
}

/// Rows in one card, hairlines between them, aligned with the text of the rows.
struct AutoFillCardRows<Content: View>: View {
    /// Where the text starts: after the icon of an `AutoFillRow`, or 16 for rows without one.
    var inset: CGFloat = 64
    @ViewBuilder var content: Content

    var body: some View {
        VStack(spacing: 0) {
            Group(subviews: content) { rows in
                ForEach(Array(rows.enumerated()), id: \.offset) { index, row in
                    if index > 0 { Divider().padding(.leading, inset) }
                    row
                }
            }
        }
        .autofillCard()
    }
}

/// A full-width prominent action (capsule, glass), as the app's lock screen.
struct AutoFillPrimaryButton<Label: View>: View {
    let action: () -> Void
    @ViewBuilder var label: Label

    var body: some View {
        Button(action: action) {
            label
                .font(.body.weight(.semibold))
                .frame(maxWidth: .infinity, minHeight: 36)
        }
        .buttonStyle(.glassProminent).tint(Theme.accent)
        .buttonBorderShape(.capsule)
        .controlSize(.large)
    }
}

/// The last error of the session, when it is worth showing (a refused biometric prompt is not).
struct SessionErrorText: View {
    let session: VaultSession

    var body: some View {
        if let error = session.lastError, error != .passwordRequired {
            AutoFillErrorText(error.localizedMessage)
        }
    }
}

/// An error next to what it concerns: the words in ink, the symbol alone in red.
struct AutoFillErrorText: View {
    let message: String

    init(_ message: String) { self.message = message }

    var body: some View {
        Label {
            Text(message)
        } icon: {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.red)
        }
        .font(.footnote)
        .accessibilityIdentifier("autofill.error")
    }
}

/// "Ouvre Cléon": nothing can be filled from the extension, only "Annuler".
private struct MessageView: View {
    let model: AutoFillModel
    let message: String

    var body: some View {
        AutoFillScaffold(title: Text(verbatim: ""), model: model) {
            VStack(spacing: 8) {
                Text("views.openOnepassToSet")
                    .font(.title3.weight(.semibold))
                Text(message)
                    .font(.body)
                    .foregroundStyle(.secondaryInk)
            }
            .multilineTextAlignment(.center)
            .padding(32)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .accessibilityElement(children: .combine)
        }
    }
}

/// The core refused tampered data: nothing is shown from the vault.
private struct IntegrityView: View {
    let model: AutoFillModel
    let failure: VaultError

    var body: some View {
        AutoFillScaffold(title: Text("views.dataRefused"), model: model) {
            VStack(spacing: 16) {
                if case .integrity(let kind) = failure {
                    IntegrityBanner(kind: kind)
                } else {
                    Text(failure.localizedMessage)
                }
                Text("views.openOnepassToLearn")
                    .font(.footnote)
                    .foregroundStyle(.secondaryInk)
                Spacer()
            }
            .padding(20)
        }
    }
}

/// Item title used in accessibility identifiers (`autofill.candidate.<title>`).
func autofillIdentifier(_ prefix: String, _ title: String) -> String {
    "autofill.\(prefix).\(title)"
}

/// A field of a card: its label above its value (the app's detail rows).
struct AutoFillFieldRow<Value: View>: View {
    let label: Text
    @ViewBuilder var value: Value

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            label
                .font(.subheadline)
                .foregroundStyle(.secondaryInk)
            value
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .accessibilityElement(children: .combine)
    }
}

/// The check at the end of the chosen row; the other rows keep its place empty.
struct AutoFillChoiceMark: View {
    let selected: Bool

    var body: some View {
        Image(systemName: "checkmark")
            .font(.body.weight(.semibold))
            .foregroundStyle(.actionInk)
            .opacity(selected ? 1 : 0)
            .accessibilityHidden(true)
    }
}
