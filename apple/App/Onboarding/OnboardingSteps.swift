import DesignKit
import SwiftUI
import VaultKit

extension Font {
    /// The second line of a row and the notes of a step: 13 pt on iPhone, never under 11 pt on the
    /// Mac, where `.footnote` is 10 pt.
    static var stepNote: Font { Platform.isMac ? .subheadline : .footnote }
}

/// The body of the current step, shared by the iPhone, iPad and Mac layouts.
struct OnboardingStepContent: View {
    @Bindable var model: OnboardingModel

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.xl) {
            switch model.step {
            #if os(iOS)
            // `WelcomeScreen` is the first screen here.
            case .welcome: EmptyView()
            case .name: NameStep(model: model)
            case .askGoals, .askDevices, .askPeople: QuestionStep(model: model)
            case .importItems: ImportItemsStep(model: model)
            case .plan: PlanStep(model: model)
            case .letter: FounderLetterStep(model: model)
            #else
            case .welcome: WelcomeStep(model: model)
            case .name, .askGoals, .askDevices, .askPeople, .importItems, .plan, .letter: EmptyView()
            #endif
            case .device: DeviceStep(model: model)
            case .password: PasswordStep(model: model)
            case .secretKey: SecretKeyStep(model: model)
            case .iCloudJoin: ICloudJoinStep(model: model)
            case .visibleVaults: VisibleVaultsStep(model: model)
            case .restore: RestoreStep(model: model)
            case .done: DoneStep(model: model)
            case .pairMode: PairingModeStep(model: model)
            case .pairing: PairingStep(model: model)
            }
            // iPhone and iPad: the error sits in the bottom bar, above the keyboard and the primary
            // button, where it is always seen (under the fields it was hidden by the keyboard).
            if Platform.isMac, let error = model.errorMessage {
                OnboardingErrorCard(message: error, model: model)
                    .transition(.opacity)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .animation(Motion.fade, value: model.errorMessage)
        .disabled(model.busy)
        // VoiceOver hears every new error, wherever its focus is.
        .onChange(of: model.errorPulse) {
            guard let error = model.errorMessage else { return }
            AccessibilityNotification.Announcement(error).post()
        }
    }
}

/// An error where it happened, with its next step as a button: never only an alert.
struct OnboardingErrorCard: View {
    let message: String
    let model: OnboardingModel

    var body: some View {
        ErrorNote(
            message: message, messageID: "onboarding.error", actionID: "onboarding.errorAction",
            actionTitle: model.errorAction.map { Text(verbatim: $0.label) }
        ) { Task { await model.performErrorAction() } }
    }
}

/// What failed and the way on, on the error's tint.
private struct ErrorNote: View {
    let message: String
    let messageID: String
    let actionID: String
    let actionTitle: Text?
    let action: () -> Void

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.Space.m) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(Theme.RX.Palette.negative.color)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Theme.Space.xs) {
                Text(message)
                    .foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier(messageID)
                if let actionTitle {
                    Button(action: action) {
                        actionTitle
                            .fontWeight(.semibold)
                            .frame(minHeight: Theme.RX.Metrics.minTapTarget)
                            .contentShape(.rect)
                    }
                    .buttonStyle(.borderless)
                    .accessibilityIdentifier(actionID)
                }
            }
            Spacer(minLength: 0)
        }
        .font(Platform.isMac ? .body : .subheadline)
        .padding(.horizontal, Theme.Space.l)
        .padding(.vertical, Theme.Space.m)
        .background(
            Theme.RX.Palette.negative.color.opacity(0.10),
            in: RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous))
        .accessibilityElement(children: .contain)
    }
}

// MARK: - Shared pieces

/// The title of a step. `subtitle` is for a fact the person must not miss (what is lost for good,
/// where the key is, a format accepted) or for what tells two accounts apart, never for a sentence
/// about the screen.
struct StepTitle: View {
    private let title: Text
    private let subtitle: Text?

    init(title: LocalizedStringResource, subtitle: LocalizedStringResource?) {
        self.init(title: Text(title), subtitle: subtitle.map { Text($0) })
    }

    init(title: Text, subtitle: Text?) {
        self.title = title
        self.subtitle = subtitle
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            title
                .font(.largeTitle.bold())
                .accessibilityAddTraits(.isHeader)
            if let subtitle {
                subtitle
                    .font(Platform.isMac ? .title3 : .body)
                    .foregroundStyle(.secondaryInk)
            }
        }
        .multilineTextAlignment(.leading)
        .fixedSize(horizontal: false, vertical: true)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

enum Platform {
    #if os(macOS)
    static let isMac = true
    #else
    static let isMac = false
    #endif

    /// The Mac or the iPhone and iPad variant of a text (both literals reach the string catalog).
    static func text(mac: LocalizedStringResource, phone: LocalizedStringResource) -> LocalizedStringResource {
        isMac ? mac : phone
    }

    /// The Secret Key entry text: typed only on Mac and Vision Pro (no camera access for apps).
    static func secretKeyText(mac: LocalizedStringResource, phone: LocalizedStringResource) -> LocalizedStringResource {
        #if os(visionOS)
        mac
        #else
        text(mac: mac, phone: phone)
        #endif
    }

    /// "iPhone", "iPad", "Apple Vision Pro" or "Mac", for texts.
    @MainActor static var deviceName: String {
        #if os(macOS)
        "Mac"
        #elseif os(visionOS)
        "Apple Vision Pro"
        #else
        UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone"
        #endif
    }
}

/// The ground of a card. The outline is the selection.
private struct CardBackground: ViewModifier {
    var selected = false

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous)
        content
            .background(Theme.card, in: shape)
            .overlay { shape.strokeBorder(selected ? Color.accentInk : .clear, lineWidth: 2) }
    }
}

extension View {
    func card(selected: Bool = false) -> some View { modifier(CardBackground(selected: selected)) }

    /// A row that acts as a button: highlighted under the finger.
    @ViewBuilder fileprivate func onboardingRowStyle() -> some View {
        #if os(iOS)
        buttonStyle(RowHighlightButtonStyle())
        #else
        buttonStyle(.plain)
        #endif
    }

    /// The inside of a row: its margins and the smallest height a finger or the pointer needs.
    func onboardingRowFrame() -> some View {
        padding(.horizontal, Theme.Space.l)
            .padding(.vertical, Platform.isMac ? Theme.Space.s : Theme.Space.m)
            .frame(maxWidth: .infinity, minHeight: Platform.isMac ? 36 : 52, alignment: .leading)
            .contentShape(.rect)
    }

    /// The label of a glass button: 44 pt with the padding the system adds on a touch screen.
    fileprivate func glassLabel() -> some View { frame(minHeight: Platform.isMac ? nil : 30) }
}

/// Rows in one card, a hairline between them.
struct OnboardingRows<Content: View>: View {
    private let content: Content

    init(@ViewBuilder content: () -> Content) { self.content = content() }

    var body: some View {
        VStack(spacing: 0) {
            Group(subviews: content) { rows in
                ForEach(rows) { row in
                    row
                    if row.id != rows.last?.id { Divider().padding(.leading, Theme.Space.l) }
                }
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous))
        .card()
    }
}

/// A name and what follows it, on one line; one under the other at the accessibility sizes, where
/// two columns would break the words.
private struct OnboardingRowPair<Name: View, Trail: View>: View {
    @ViewBuilder let name: Name
    @ViewBuilder let trail: Trail
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        if typeSize.isAccessibilitySize {
            VStack(alignment: .leading, spacing: Theme.Space.xs) {
                name
                trail
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        } else {
            HStack(spacing: Theme.Space.m) {
                name
                Spacer(minLength: 0)
                trail.multilineTextAlignment(.trailing)
            }
        }
    }
}

/// One answer of a step: its name, what it changes when that is not in the name, and the mark.
struct OnboardingChoiceRow: View {
    let title: Text
    var detail: Text?
    let on: Bool
    /// One answer only: the mark is a radio.
    var radio = false
    let choose: () -> Void

    var body: some View {
        Button(action: choose) {
            HStack(spacing: Theme.Space.m) {
                VStack(alignment: .leading, spacing: Theme.Space.xs) {
                    title.foregroundStyle(.primary)
                    if let detail { detail.font(.stepNote).foregroundStyle(.secondaryInk) }
                }
                .multilineTextAlignment(.leading)
                .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                PersonalCheck(on: on, radio: radio)
            }
            .onboardingRowFrame()
        }
        .onboardingRowStyle()
        .visionHoverEffect()
        .accessibilityAddTraits(on ? .isSelected : [])
    }
}

/// The mark at the end of an answer: a check when several can be picked, a radio for one.
struct PersonalCheck: View {
    let on: Bool
    var radio = false

    var body: some View {
        Image(systemName: on ? (radio ? "largecircle.fill.circle" : "checkmark.circle.fill") : "circle")
            .font(.title3)
            .foregroundStyle(on ? Color.accentInk : Color.secondaryInk)
            .frame(minWidth: 24, minHeight: 24)
            .accessibilityHidden(true)
    }
}

/// A row that opens the next screen.
struct OnboardingLinkRow: View {
    let title: Text
    /// What tells this row from the next one (where an account syncs), on every row or none.
    var detail: Text?
    var value: Text?
    var working = false
    let open: () -> Void

    var body: some View {
        Button(action: open) {
            HStack(spacing: Theme.Space.m) {
                OnboardingRowPair {
                    VStack(alignment: .leading, spacing: Theme.Space.xs) {
                        title.foregroundStyle(.primary)
                        if let detail { detail.font(.stepNote).foregroundStyle(.secondaryInk) }
                    }
                    .multilineTextAlignment(.leading)
                    .fixedSize(horizontal: false, vertical: true)
                } trail: {
                    if let value { value.foregroundStyle(.secondaryInk) }
                }
                if working {
                    ProgressView().controlSize(.small)
                } else {
                    RXChevron()
                }
            }
            .onboardingRowFrame()
        }
        .onboardingRowStyle()
        .visionHoverEffect()
    }
}

/// A row that only says something: its name and its value.
struct OnboardingFactRow: View {
    let title: Text
    let value: Text

    var body: some View {
        OnboardingRowPair {
            title
        } trail: {
            value.foregroundStyle(.secondaryInk)
        }
        .onboardingRowFrame()
        .accessibilityElement(children: .combine)
    }
}

/// A setting turned on from a step (Face ID, AutoFill): the whole row is the button, a spinner
/// while the system asks, then "Activé".
struct OnboardingSwitchOnRow: View {
    let title: Text
    let done: Bool
    let working: Bool
    let identifier: String
    let turnOn: () -> Void

    var body: some View {
        if done || working {
            OnboardingRowPair {
                title
            } trail: {
                if done {
                    Text("app.on")
                        .foregroundStyle(.secondaryInk)
                        .accessibilityIdentifier(identifier + ".on")
                } else {
                    ProgressView().controlSize(.small)
                }
            }
            .onboardingRowFrame()
        } else {
            Button(action: turnOn) {
                OnboardingRowPair {
                    title.foregroundStyle(.primary)
                } trail: {
                    Text("onboarding.done.turnOn").foregroundStyle(.accentInk)
                }
                .onboardingRowFrame()
            }
            .onboardingRowStyle()
            .visionHoverEffect()
            .accessibilityIdentifier(identifier)
        }
    }
}

extension EnvironmentValues {
    /// Scrolls the current step until the view with this id sits whole above the bottom bar.
    @Entry var onboardingReveal: @MainActor (OnboardingFocus) -> Void = { _ in }
}

/// The fields of a step that pass the focus along (return goes to the next one).
enum OnboardingFocus: Hashable {
    case password, confirm
}

/// Text or secure field: filled on iPhone, bordered on Mac like the system's.
struct OnboardingField: View {
    let label: LocalizedStringResource
    /// An example or the format, never the label again.
    var prompt: LocalizedStringResource?
    /// False when the title of the step already names the field: VoiceOver still reads the label.
    var showsLabel = true
    @Binding var text: String
    var secure = false
    var mismatch = false
    var monospaced = false
    /// Secret Key entry: no autocorrection, ASCII keyboard, capitals, hidden from screen captures.
    var secretKey = false
    var identifier: String
    /// Focus chaining (secure fields): the step's focused field and this field's place in it. A
    /// plain binding, not `@FocusState`: the UIKit secure field is not a SwiftUI focusable view,
    /// so a focus state pointing at it would be reset.
    var focus: Binding<OnboardingFocus?>?
    var focusValue: OnboardingFocus?
    /// Return of a secure field: passed to the field itself, since it is UIKit on iOS and SwiftUI's
    /// `.onSubmit` and `.focused` never reach it (Return used to do nothing there). Text fields
    /// keep their callers' `.onSubmit`.
    var submitNext = false
    var onSubmit: () -> Void = {}

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.xs) {
            if showsLabel {
                Text(label).font(.subheadline).foregroundStyle(.secondaryInk)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Group {
                if secure {
                    // Emptied as it leaves the screen: iOS never offers to save the master password.
                    SecretInputField(
                        title: prompt.map { String(localized: $0) } ?? "", text: $text, focused: secureFocus,
                        submitNext: submitNext, onSubmit: onSubmit, identifier: identifier)
                        .accessibilityLabel(Text(label))
                } else {
                    // Without a prompt the system would write the label again inside the field.
                    TextField(text: $text, prompt: prompt.map { Text($0).inkPrompt } ?? Text(verbatim: "")) { Text(label) }
                }
            }
            .labelsHidden()
            .textFieldStyle(.plain)
            .font(monospaced ? .system(.body, design: .monospaced) : .body)
            .autocorrectionDisabled()
            #if os(iOS) || os(visionOS)
            .textInputAutocapitalization(secretKey ? .characters : .never)
            .keyboardType(secretKey ? .asciiCapable : .default)
            #endif
            .privacySensitive(secretKey || secure)
            .accessibilityIdentifier(identifier)
            .onboardingFieldFrame(edge: mismatch ? Theme.RX.Palette.negative.color : nil)
        }
    }
}

extension OnboardingField {
    /// The step's focus seen from one secure field: on when the focus is this field's value.
    private var secureFocus: Binding<Bool>? {
        guard let focus, let focusValue else { return nil }
        return Binding(
            get: { focus.wrappedValue == focusValue },
            set: { on in
                if on {
                    focus.wrappedValue = focusValue
                } else if focus.wrappedValue == focusValue {
                    focus.wrappedValue = nil
                }
            })
    }
}

extension View {
    /// The box of a field. It grows with Dynamic Type: a smallest height, never a fixed one.
    /// `edge` outlines it (an error, the focus).
    func onboardingFieldFrame(edge: Color?) -> some View {
        let shape = RoundedRectangle(cornerRadius: Theme.Radius.control, style: .continuous)
        return padding(.horizontal, Platform.isMac ? Theme.Space.m : Theme.Space.l)
            .padding(.vertical, Platform.isMac ? Theme.Space.s : Theme.Space.m)
            .frame(minHeight: Platform.isMac ? 36 : 52)
            .background(Theme.card, in: shape)
            .overlay {
                if let edge {
                    shape.strokeBorder(edge, lineWidth: 2)
                } else if Platform.isMac {
                    shape.strokeBorder(Theme.RX.Palette.separator.color, lineWidth: 1)
                }
            }
    }
}

// MARK: - Premier écran (Mac, Vision Pro)

#if !os(iOS)
/// The first screen: create a vault, or open the one that exists. iPhone and iPad have
/// `WelcomeScreen`.
private struct WelcomeStep: View {
    let model: OnboardingModel

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.l) {
            AppGlyph(size: 64).accessibilityHidden(true)
            StepTitle(title: Text(verbatim: "Cléon"), subtitle: nil)
        }
        VStack(alignment: .leading, spacing: Theme.Space.l) {
            switch model.iCloudVault {
            case .joinable where model.foundAccounts.count > 1:
                // Several accounts in iCloud Keychain: one row each, its password next.
                FoundAccountsList(model: model)
                OnboardingRows {
                    pairRow
                    restoreRow
                }
            case .joinable:
                // The account and its key are in iCloud: one tap, then the master password.
                mainButton("onboarding.welcome.iCloudJoin", identifier: "onboarding.iCloudJoin") { model.choose(.iCloud) }
                OnboardingRows {
                    pairRow
                    restoreRow
                }
            case .needsKey:
                // An account in iCloud whose key this device cannot get from iCloud Keychain:
                // creating would be refused; the other device hands the key over.
                Text("onboarding.welcome.vaultInICloudNeedsKey")
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("onboarding.vaultInICloud")
                mainButton("onboarding.welcome.pair", identifier: "onboarding.pair") { model.choose(.pair) }
                OnboardingRows { restoreRow }
            case .unknown where model.lookingInICloudFirst, .checking where model.lookingInICloudFirst:
                // A few seconds at most: a found account replaces this screen (spec 2026-11-25).
                ProgressView()
                    .controlSize(.small)
                    .accessibilityLabel(Text("onboarding.welcome.lookingInICloud"))
                    .accessibilityIdentifier("onboarding.lookingInICloud")
            default:
                mainButton("onboarding.welcome.create", identifier: "onboarding.create") { model.choose(.create) }
                OnboardingRows {
                    restoreRow
                    pairRow
                    if model.iCloudVault != .checking {
                        OnboardingLinkRow(title: Text("onboarding.welcome.sharedDevice")) { model.chooseSharedDevice() }
                            .accessibilityIdentifier("onboarding.sharedDevice")
                    }
                }
            }
        }
        .animation(Motion.fade, value: model.iCloudVault)
        .animation(Motion.fade, value: model.iCloudLookupSlow)
    }

    private var restoreRow: some View {
        OnboardingLinkRow(title: Text("onboarding.welcome.restore")) { model.choose(.restore) }
            .accessibilityIdentifier("onboarding.restore")
    }

    private var pairRow: some View {
        OnboardingLinkRow(title: Text("onboarding.welcome.pair")) { model.choose(.pair) }
            .accessibilityIdentifier("onboarding.pair")
    }

    /// The path most people take here.
    private func mainButton(
        _ title: LocalizedStringResource, identifier: String, action: @escaping () -> Void
    ) -> some View {
        Button(action: action) { Text(title).frame(minWidth: 200).glassLabel() }
            .buttonStyle(.glassProminent)
            .tint(Theme.accent)
            .controlSize(.large)
            .keyboardShortcut(.defaultAction)
            .accessibilityIdentifier(identifier)
    }
}
#endif

// MARK: - Mode de l'appareil

private struct DeviceStep: View {
    @Bindable var model: OnboardingModel

    var body: some View {
        StepTitle(title: "Mode de l'appareil", subtitle: nil)
        OnboardingRows {
            option(.personal, "Personnel", "onboarding.device.personal.consequence \(model.biometryName)")
                .accessibilityIdentifier("onboarding.personal")
            option(.shared, "Partagé", "onboarding.device.shared.consequence \(model.biometryName)")
                .accessibilityIdentifier("onboarding.shared")
        }
    }

    private func option(
        _ mode: DeviceMode, _ title: LocalizedStringResource, _ consequence: LocalizedStringResource
    ) -> some View {
        OnboardingChoiceRow(title: Text(title), detail: Text(consequence), on: model.mode == mode, radio: true) {
            model.mode = mode
        }
    }
}

// MARK: - Mot de passe maître

private struct PasswordStep: View {
    @Bindable var model: OnboardingModel
    @State private var focus: OnboardingFocus?
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.onboardingReveal) private var reveal

    var body: some View {
        #if os(iOS)
        if model.personal.vaultCreated {
            VaultReadyStep(model: model)
        } else {
            fields
        }
        #else
        fields
        #endif
    }

    /// Both fields above the bottom bar. At the accessibility sizes they do not fit together: only the
    /// one being filled.
    private func revealFields() {
        guard let focus else { return }
        reveal(typeSize.isAccessibilitySize ? focus : .confirm)
    }

    @ViewBuilder private var fields: some View {
        StepTitle(
            title: "Mot de passe maître",
            subtitle: Platform.text(
                mac: "onboarding.onlyPasswordNeedTo",
                phone: "Le seul à retenir. Personne ne peut le récupérer pour toi."))
        #if os(macOS)
        OnboardingField(
            label: "Ton prénom (affiché seulement sur tes appareils)", prompt: "Camille",
            text: $model.displayName, identifier: "onboarding.name")
        #endif
        VStack(alignment: .leading, spacing: Theme.Space.m) {
            OnboardingField(
                label: "Mot de passe maître", prompt: "Cinq mots tirés au hasard", showsLabel: Platform.isMac,
                text: $model.password, secure: true, identifier: "onboarding.password",
                focus: $focus, focusValue: .password, submitNext: true, onSubmit: { focus = .confirm })
                .id(OnboardingFocus.password)
            // One row at the usual text sizes: with the keyboard up, both fields stay in view.
            let row = typeSize.isAccessibilitySize
                ? AnyLayout(VStackLayout(alignment: .leading, spacing: Theme.Space.m))
                : AnyLayout(HStackLayout(spacing: Theme.Space.l))
            row {
                Button {
                    model.generateMasterPassword()
                } label: {
                    Text("Générer").glassLabel()
                }
                .neutralGlass()
                .fixedSize()
                .accessibilityIdentifier("onboarding.generate")
                if !model.password.isEmpty {
                    MasterStrengthMeter(password: model.password, bits: model.passwordBits)
                }
            }
            if let generated = model.generatedPassword, generated == model.password {
                Text(verbatim: generated)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .privacySensitive()
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("onboarding.generated")
            }
        }
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            OnboardingField(
                label: "onboarding.confirmMasterPassword", text: $model.confirmation, secure: true,
                mismatch: model.confirmationMismatch, identifier: "onboarding.confirm",
                focus: $focus, focusValue: .confirm, onSubmit: { Task { await model.primary() } })
            if model.confirmationMismatch {
                Text("app.twoEntriesDontMatch")
                    .font(.stepNote)
                    .foregroundStyle(Theme.RX.Palette.negative.color)
                    .accessibilityIdentifier("onboarding.mismatch")
            }
        }
        .id(OnboardingFocus.confirm)
        #if !os(macOS)
        // The keyboard and the strength bar take the room of the second field: bring it back whole.
        // The secure field is UIKit, so SwiftUI does not scroll to it by itself.
        .onChange(of: focus) { _, now in if now != nil { revealFields() } }
        .onChange(of: model.password.isEmpty) { _, empty in
            if !empty { revealFields() }
        }
        .onChange(of: model.confirmationMismatch) { _, wrong in
            if wrong { revealFields() }
        }
        #endif
        if model.mailboxSignupEnabled {
            OnboardingRows {
                OnboardingLinkRow(
                    title: Text("onboarding.syncChoice.link"), value: Text(verbatim: model.syncChoiceName)
                ) { model.showSyncChoice = true }
                    .accessibilityIdentifier("onboarding.syncChoice")
            }
            .sheet(isPresented: $model.showSyncChoice) {
                SyncChoiceSheet(choice: $model.syncChoice, offersCleonServer: model.offersCleonServer)
            }
        }
    }
}

/// Live strength of the master password, on the scale of the gate: the accent only once it passes.
private struct MasterStrengthMeter: View {
    let password: String
    let bits: Double
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var level: Int {
        if bits < 40 { return 1 }
        if !PasswordStrength.acceptsMasterPassword(password) { return 2 }
        return bits < 90 ? 3 : 4
    }

    private var word: String {
        switch level {
        case 1: String(localized: "onboarding.tooWeak")
        case 2: String(localized: "onboarding.almost")
        case 3: String(localized: "onboarding.strong")
        default: String(localized: "app.excellent")
        }
    }

    var body: some View {
        HStack(spacing: Theme.Space.m) {
            HStack(spacing: Theme.Space.xs) {
                ForEach(0..<4, id: \.self) { index in
                    Capsule()
                        .fill(index < level ? (level > 2 ? Color.accentInk : Color.secondaryInk) : Color.primary.opacity(0.1))
                        .frame(height: 4)
                }
            }
            Text(word)
                .font(.stepNote)
                .foregroundStyle(level > 2 ? Color.accentInk : Color.secondaryInk)
        }
        .animation(Motion.control(reduceMotion: reduceMotion), value: level)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("onboarding.passwordStrength"))
        .accessibilityValue(Text(word))
        .accessibilityIdentifier("onboarding.strength")
    }
}

// MARK: - Secret Key

private struct SecretKeyStep: View {
    @Bindable var model: OnboardingModel
    @State private var saveWarning = false
    #if os(iOS) || os(visionOS)
    @State private var sharedFile: SharedKitFile?
    #endif
    #if os(macOS)
    @State private var cloudDestination: URL?
    @State private var cloudWarning = false
    #endif

    var body: some View {
        StepTitle(
            title: "Secret Key",
            subtitle: model.kitBackedUpInICloud
                ? "onboarding.secretKey.alsoInICloud"
                : Platform.text(
                    mac: "onboarding.itWasCreatedOn",
                    phone: "Créée sur cet \(Platform.deviceName), elle ne le quitte jamais. Il te la faudra pour un nouvel appareil si aucun autre n'est à côté."))
        SecretKeyGroups(key: model.secretKey ?? "")
            .privacySensitive()
            .padding(Theme.Space.l)
            .frame(maxWidth: .infinity, alignment: .leading)
            .secretKeyCaptureGuard()
            .card()
        Text("onboarding.kitPlusMasterPassword")
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityIdentifier("onboarding.kitWarning")
            #if os(macOS)
            .alert(
                "Cet emplacement est synchronisé dans le cloud",
                isPresented: $cloudWarning
            ) {
                Button("app.saveAnyway", role: .destructive) {
                    if let url = cloudDestination { model.saveKit(to: url) }
                    cloudDestination = nil
                }
                Button("Annuler", role: .cancel) { cloudDestination = nil }
            } message: {
                Text("onboarding.fileWillCopiedTo")
            }
            #endif
        // Always shown, as the text above asks for them: a kit that cannot be built says so below,
        // with "Réessayer" and the Secret Key to copy instead.
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            OnboardingRows {
                action("onboarding.printKit") { model.printKit() }
                    .accessibilityIdentifier("onboarding.printKit")
                action("app.saveFile") { if model.prepareKit() { saveWarning = true } }
                    .accessibilityIdentifier("onboarding.saveKit")
                action("onboarding.kit.copySecretKey") { model.copySecretKey() }
                    .accessibilityIdentifier("onboarding.kitCopy")
            }
            if model.secretKeyCopied {
                Text("onboarding.kit.copied")
                    .font(.stepNote)
                    .foregroundStyle(.secondaryInk)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("onboarding.kitCopied")
            }
        }
        .onAppear { model.prepareKit() }
        .onDisappear { model.deleteKit() }
        .alert("onboarding.saveEmergencyKitTo", isPresented: $saveWarning) {
            Button("common.continue") { saveFile() }
            Button("Annuler", role: .cancel) {}
        } message: {
            Text(Platform.text(
                mac: "onboarding.fileCanLeaveDevice",
                phone: "Un fichier peut quitter cet appareil sans que tu le voies : iCloud Drive, Photos, les messageries et les captures d'écran synchronisent la Secret Key ailleurs. Préfère l'impression, ou enregistre sur un support hors ligne que tu ranges en lieu sûr."))
        }
        #if os(iOS) || os(visionOS)
        .sheet(item: $sharedFile, onDismiss: { model.sharingFinished() }) { file in
            KitShareController(url: file.url) { sharedFile = nil }
                .ignoresSafeArea()
        }
        #endif
        if let problem = model.kitProblem {
            ErrorNote(
                message: problem, messageID: "onboarding.kitProblem", actionID: "onboarding.kitRetry",
                actionTitle: Text("common.tryAgain")
            ) { model.retryKit() }
                .onAppear { AccessibilityNotification.Announcement(problem).post() }
                // A new card per attempt: "Réessayer" visibly answers, and its announcement repeats.
                .id(model.kitAttempts)
        }
        #if os(macOS)
        // iPhone and iPad: `KitStoredRow`, in the bottom bar above Continuer.
        NamedToggle("Je l'ai rangée hors ligne", isOn: $model.kitStoredOffline)
            .toggleStyle(.checkbox)
            .accessibilityIdentifier("onboarding.kitStored")
        #endif
    }

    private func action(_ title: LocalizedStringResource, run: @escaping () -> Void) -> some View {
        Button(action: run) {
            Text(title).foregroundStyle(.accentInk).onboardingRowFrame()
        }
        .onboardingRowStyle()
        .visionHoverEffect()
    }

    private func saveFile() {
        #if os(macOS)
        Task {
            guard let url = await KitSavePanel.chooseDestination() else { return }
            if KitDestination.isCloudSynced(url) {
                cloudDestination = url
                cloudWarning = true
            } else {
                model.saveKit(to: url)
            }
        }
        #else
        if let url = model.kitFileForSharing() { sharedFile = SharedKitFile(url: url) }
        #endif
    }
}

/// "Je l'ai rangée hors ligne": what "Continuer" waits for, always in view right above it.
struct KitStoredRow: View {
    @Bindable var model: OnboardingModel

    var body: some View {
        OnboardingRows {
            OnboardingChoiceRow(title: Text("Je l'ai rangée hors ligne"), on: model.kitStoredOffline) {
                model.kitStoredOffline.toggle()
            }
            .accessibilityIdentifier("onboarding.kitStored")
        }
    }
}

/// The Secret Key in columns of whole groups, so none is cut at a line end when it is written down.
private struct SecretKeyGroups: View {
    let key: String

    /// The key's groups of four; the odd last character joins the group before it, never alone.
    private var groups: [String] {
        var groups = key.split(separator: "-").map(String.init)
        if groups.count > 1, let last = groups.last, last.count < 2 {
            groups.removeLast()
            groups[groups.count - 1] += last
        }
        return groups
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            grid(groups, columns: 5)
            grid(groups, columns: 4)
            grid(groups, columns: 3)
            grid(groups, columns: 2)
            grid(groups, columns: 1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(verbatim: key))
        .accessibilityAddTraits(.isStaticText)
        .accessibilityIdentifier("onboarding.secretKey")
    }

    private func grid(_ groups: [String], columns: Int) -> some View {
        Grid(alignment: .leading, horizontalSpacing: Theme.Space.l, verticalSpacing: Theme.Space.s) {
            ForEach(Array(stride(from: 0, to: groups.count, by: columns)), id: \.self) { start in
                GridRow {
                    ForEach(start..<min(start + columns, groups.count), id: \.self) { index in
                        Text(verbatim: groups[index]).fixedSize()
                    }
                }
            }
        }
        .font(.system(.body, design: .monospaced))
    }
}

#if os(iOS) || os(visionOS)
private struct SharedKitFile: Identifiable {
    let url: URL
    var id: URL { url }
}
#endif

// MARK: - Coffres visibles (mode partagé)

private struct VisibleVaultsStep: View {
    let model: OnboardingModel

    var body: some View {
        StepTitle(title: "Coffres visibles", subtitle: "onboarding.visibleVaults.consequence")
        OnboardingRows {
            ForEach(model.session.allVaults, id: \.id) { vault in
                Toggle(isOn: Binding(
                    get: { !model.session.hiddenVaultIDs.contains(vault.id) },
                    set: { model.session.setVaultHidden(vault.id, hidden: !$0) }
                )) {
                    HStack(spacing: Theme.Space.m) {
                        VaultBadge(name: vault.meta.name, colorName: vault.meta.color, size: 28)
                        Text(vault.meta.name)
                    }
                }
                .tint(Theme.accent)
                .onboardingRowFrame()
            }
        }
    }
}

// MARK: - Restauration

private struct RestoreStep: View {
    @Bindable var model: OnboardingModel
    @State private var scanning = false
    @State private var confirmStartOver = false
    /// Restore only: whether "Créer un nouveau coffre" is offered (asked to iCloud with sync).
    @State private var newVaultOffer: NewVaultOffer?

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.lx) { content }
            .task {
                guard model.restoreOnly, newVaultOffer == nil else { return }
                newVaultOffer = await model.newVaultOffer()
            }
    }

    @ViewBuilder private var content: some View {
        StepTitle(
            title: Text(verbatim: "Emergency Kit"),
            subtitle: Text(Platform.secretKeyText(
                mac: "onboarding.typeSecretKeyPrinted",
                phone: "Scanne le QR code du kit ou tape ta Secret Key. Minuscules, espaces et tirets oubliés sont acceptés.")))
        if model.restoreOnly {
            // Only reached when the keychain really lost the Secret Key of the account in the store.
            Text("La Secret Key de ce compte n'est plus dans le trousseau de cet appareil. Saisis-la depuis ton Emergency Kit.")
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("onboarding.secretKeyMissing")
        }
        OnboardingField(
            label: "Secret Key", prompt: "XXXX-XXXX-XXXX-...", text: $model.restoreKey,
            monospaced: true, secretKey: true, identifier: "onboarding.restoreKey")
            .secretKeyCaptureGuard()
        #if os(iOS)
        if SecretKeyScanner.isDeviceSupported {
            Button {
                scanning = true
            } label: {
                Text("onboarding.scanKitQrCode").glassLabel()
            }
            .neutralGlass()
            .accessibilityIdentifier("onboarding.scan")
            .sheet(isPresented: $scanning) {
                SecretKeyScannerSheet(accept: model.acceptScannedKit) { key in
                    model.restoreKey = key
                    scanning = false
                }
            }
        }
        #endif
        #if os(macOS)
        if !model.restoreOnly {
            OnboardingField(
                label: "Ton prénom (affiché seulement sur tes appareils)", prompt: "Camille",
                text: $model.displayName, identifier: "onboarding.name")
        }
        #endif
        if model.needsAccountID {
            // Several accounts of this iCloud are not on this device: the kit names which one.
            OnboardingField(
                label: "onboarding.restore.accountID", prompt: "onboarding.restore.accountID.prompt",
                text: $model.restoreAccountID, monospaced: true, identifier: "onboarding.restoreAccountID")
            note("onboarding.restore.accountID.footer")
        }
        OnboardingField(
            label: "Mot de passe maître", text: $model.restorePassword,
            secure: true, identifier: "onboarding.restorePassword")
        if !model.cloudKitEnabled { note("onboarding.restore.noICloud") }
        if model.restoreOnly {
            // The account came through the sync: the other device can hand over its Secret Key.
            Button {
                model.choose(.pair)
            } label: {
                Text("onboarding.pairWithMyOther").glassLabel()
            }
            .neutralGlass()
            .accessibilityIdentifier("onboarding.pairInstead")
            switch newVaultOffer {
            case .offered:
                // No Emergency Kit: the local copy cannot be opened, the only way out is a new vault.
                Button {
                    confirmStartOver = true
                } label: {
                    Text("onboarding.createNewVault").glassLabel()
                }
                .neutralGlass()
                .accessibilityIdentifier("onboarding.startOver")
                .sheet(isPresented: $confirmStartOver) {
                    StartOverConfirmation { try await model.startOver() }
                }
            case .accountInICloud:
                note("Ton coffre est dans iCloud : il reviendrait sur cet appareil. Pour l'ouvrir, saisis la Secret Key de ton Emergency Kit.")
                    .accessibilityIdentifier("onboarding.vaultInICloud")
            case .unavailable:
                note("Impossible de vérifier iCloud pour le moment. Vérifie ta connexion puis reviens sur cet écran.")
            case nil:
                EmptyView()
            }
        }
    }

    private func note(_ text: LocalizedStringResource) -> some View {
        Text(text)
            .font(.stepNote)
            .foregroundStyle(.secondaryInk)
            .fixedSize(horizontal: false, vertical: true)
    }
}

// MARK: - Coffre iCloud

/// The account found in iCloud: whose it is and where it syncs, then its master password only (spec
/// 2026-11-25). Its Secret Key comes from iCloud Keychain.
private struct ICloudJoinStep: View {
    @Bindable var model: OnboardingModel

    private var name: Text {
        if let chosen = model.chosenAccount { return Text(verbatim: chosen.onboardingTitle) }
        guard let owner = model.iCloudOwner else { return Text("onboarding.iCloudJoin.yourVault") }
        return Text("onboarding.found.personal \(owner)")
    }

    private var place: Text {
        if let chosen = model.chosenAccount, chosen.label.syncHome != .iCloud {
            return Text(verbatim: chosen.onboardingDetail)
        }
        return Text("onboarding.iCloudJoin.accountDetail")
    }

    var body: some View {
        StepTitle(title: name, subtitle: place)
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("onboarding.iCloudAccount")
        if !model.otherICloudAccounts.isEmpty {
            ICloudOtherAccounts(model: model)
        }
        #if os(macOS)
        if !model.restoreOnly, model.iCloudOwner == nil, !model.mainICloudAccountJoined {
            OnboardingField(
                label: "Ton prénom (affiché seulement sur tes appareils)", prompt: "Camille",
                text: $model.displayName, identifier: "onboarding.name")
        }
        #endif
        if let pending = model.pendingICloudAccount {
            OnboardingField(
                label: "Mot de passe maître de \(pending.owner ?? String(localized: "ce compte"))",
                text: $model.restorePassword, secure: true, identifier: "onboarding.iCloudPassword",
                onSubmit: { Task { await model.primary() } })
            Button {
                model.skipPendingICloudAccount()
            } label: {
                Text("Passer ce compte")
                    .frame(minHeight: Theme.RX.Metrics.minTapTarget)
                    .contentShape(.rect)
            }
            #if os(macOS)
            .buttonStyle(.link)
            #endif
            .accessibilityIdentifier("onboarding.skipICloudAccount")
        } else {
            OnboardingField(
                label: "Mot de passe maître", text: $model.restorePassword,
                secure: true, identifier: "onboarding.iCloudPassword",
                onSubmit: { Task { await model.primary() } })
        }
        if !model.mainICloudAccountJoined {
            otherMethod
        }
    }

    private var otherMethod: some View {
        Menu {
            Button("onboarding.iCloudJoin.useQRCode") { model.pairInstead() }
            Button("onboarding.iCloudJoin.useKit") { model.switchToRestore() }
        } label: {
            Text("onboarding.iCloudJoin.otherMethod")
                .frame(minHeight: Theme.RX.Metrics.minTapTarget)
                .contentShape(.rect)
        }
        #if os(macOS)
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        #endif
        .accessibilityIdentifier("onboarding.otherMethod")
    }
}

/// The other accounts of the same iCloud, ticked to open them with the main one. One already open
/// says so; the one whose password is asked is marked by a key.
private struct ICloudOtherAccounts: View {
    let model: OnboardingModel

    var body: some View {
        OnboardingRows {
            ForEach(Array(model.otherICloudAccounts.enumerated()), id: \.element.id) { position, found in
                row(found, position: position)
            }
        }
    }

    private func row(_ found: ICloudFoundAccount, position: Int) -> some View {
        let joined = model.joinedICloudAccounts.contains(found.id)
        let pending = model.pendingICloudAccount?.id == found.id
        let ticked = model.selectedICloudAccounts.contains(found.id)
        let name = found.owner ?? String(localized: "Compte \(position + 2)")
        return Button {
            model.toggleICloudAccount(found.id)
        } label: {
            HStack(spacing: Theme.Space.m) {
                Text(name).foregroundStyle(.primary)
                Spacer(minLength: 0)
                if pending {
                    Image(systemName: "key.fill").foregroundStyle(.secondaryInk)
                } else {
                    PersonalCheck(on: joined || ticked)
                }
            }
            .onboardingRowFrame()
        }
        .onboardingRowStyle()
        .disabled(joined || pending || model.busyMessage != nil)
        .accessibilityLabel(name)
        .accessibilityValue(joined ? String(localized: "Ouvert") : ticked ? String(localized: "Sélectionné") : String(localized: "Non sélectionné"))
        .accessibilityAddTraits(ticked ? .isSelected : [])
        .accessibilityIdentifier("onboarding.iCloudOther.\(position)")
    }
}

// MARK: - Terminé

private struct DoneStep: View {
    let model: OnboardingModel

    var body: some View {
        StepTitle(title: "onboarding.youreAllSet", subtitle: nil)
            .accessibilityIdentifier("onboarding.doneTitle")
        OnboardingRows {
            if let place = model.vaultPlace {
                OnboardingFactRow(title: Text("onboarding.done.vault"), value: Text(verbatim: place))
            }
            if model.kitSkipped {
                OnboardingFactRow(title: Text(verbatim: "Emergency Kit"), value: Text("onboarding.done.kitLater"))
            }
            // Face ID (Touch ID) and AutoFill: one button each, both optional (spec 2026-11-25).
            if model.biometricsOffered {
                OnboardingSwitchOnRow(
                    title: Text(verbatim: model.biometryName), done: model.biometricsEnabled,
                    working: model.busy && !model.biometricsEnabled, identifier: "onboarding.enableBiometrics"
                ) { Task { await model.enrollBiometrics() } }
            }
            if model.autoFillOffered {
                OnboardingSwitchOnRow(
                    title: Text("term.autofill"), done: model.autoFillEnabled,
                    working: model.autoFillRequesting, identifier: "onboarding.enableAutoFill"
                ) { Task { await model.turnOnAutoFill() } }
            }
        }
        if model.autoFillAsked, !model.autoFillEnabled { AutoFillSettingsNote() }
        #if os(macOS)
        if model.biometricsOffered, !model.biometricsEnabled {
            NamedToggle("onboarding.alsoAllowAppleWatch", isOn: Bindable(model).allowWatch)
                .toggleStyle(.checkbox)
        }
        #endif
        if !model.otherFoundAccounts.isEmpty { OtherFoundAccounts(model: model) }
        #if os(macOS)
        HStack(spacing: Theme.Space.m) {
            Button("app.openOnepass") { Task { await model.primary() } }
                .buttonStyle(.glassProminent)
                .tint(Theme.accent)
                .keyboardShortcut(.defaultAction)
                .accessibilityIdentifier("onboarding.primary")
            if model.path == .create {
                // A new vault is empty: the other password manager is the first thing to bring in.
                Button("browse.importFromAnotherPassword") { model.finishAndImport() }
                    .neutralGlass()
                    .accessibilityIdentifier("onboarding.import")
            }
        }
        .controlSize(.large)
        #endif
    }
}

/// AutoFill is still off after the system prompt: where to turn it on.
struct AutoFillSettingsNote: View {
    var body: some View {
        Text("onboarding.autoFill.settingsHint")
            .font(.stepNote)
            .foregroundStyle(.secondaryInk)
            .fixedSize(horizontal: false, vertical: true)
    }
}

// MARK: - Accounts found in iCloud Keychain

extension SyncedSecretKeyEntry {
    /// "Coffre de Quentin", "Soma Labs (pro)".
    var onboardingTitle: String {
        switch label.kind {
        case .org:
            guard let name = label.orgName, !name.isEmpty else { return String(localized: "onboarding.found.orgUnnamed") }
            return String(localized: "onboarding.found.org \(name)")
        case .personal:
            guard let owner = label.owner, !owner.isEmpty else { return String(localized: "onboarding.iCloudJoin.yourVault") }
            return String(localized: "onboarding.found.personal \(owner)")
        }
    }

    /// Where it syncs: iCloud, the Cleon server, or the server's name.
    var onboardingDetail: String {
        if let server = label.server.flatMap(URL.init(string:))?.host(), !server.isEmpty {
            return String(localized: "onboarding.found.onServer \(server)")
        }
        switch label.syncHome {
        case .iCloud, .unknown: return String(localized: "onboarding.found.inICloud")
        case .mailbox: return String(localized: "onboarding.found.onCleonServer")
        }
    }
}

/// The welcome's list when iCloud Keychain holds several accounts (spec 2026-12-05): one row each,
/// tap one, then its master password.
struct FoundAccountsList: View {
    let model: OnboardingModel

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            Text("onboarding.found.title")
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            OnboardingRows {
                ForEach(model.foundAccounts) { entry in
                    OnboardingLinkRow(
                        title: Text(verbatim: entry.onboardingTitle), detail: Text(verbatim: entry.onboardingDetail),
                        working: model.resolvingAccount == entry.accountID
                    ) { Task { await model.chooseFoundAccount(entry) } }
                        .disabled(model.resolvingAccount != nil || model.busy)
                        .accessibilityIdentifier("onboarding.foundAccount.\(entry.accountID)")
                }
            }
            if let error = model.errorMessage, !Platform.isMac {
                Text(error)
                    .font(.stepNote)
                    .foregroundStyle(Theme.RX.Palette.negative.color)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .accessibilityIdentifier("onboarding.foundAccounts")
    }
}

/// "Coffre prêt": the other accounts found in iCloud Keychain, each opened with its own password
/// next, or left for later.
private struct OtherFoundAccounts: View {
    let model: OnboardingModel

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            Text("onboarding.found.others.title")
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            OnboardingRows {
                ForEach(model.otherFoundAccounts) { entry in
                    OnboardingLinkRow(
                        title: Text(verbatim: entry.onboardingTitle), detail: Text(verbatim: entry.onboardingDetail)
                    ) { Task { await model.openFoundAccountNext(entry) } }
                        .accessibilityIdentifier("onboarding.openFoundAccount.\(entry.accountID)")
                }
            }
        }
        .accessibilityIdentifier("onboarding.otherFoundAccounts")
    }
}
