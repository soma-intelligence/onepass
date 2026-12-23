import DesignKit
import SwiftUI
import VaultKit

/// Label above the control; the validation message goes below.
struct EditorRow<Content: View>: View {
    /// The field label from the core template (French data, not a UI string).
    let label: String
    var message: String?
    @ViewBuilder var content: Content
    @Environment(\.rxCards) private var rxCards
    @Environment(\.editorFieldName) private var fieldName

    var body: some View {
        VStack(alignment: .leading, spacing: rxCards ? Theme.RX.Space.xxs : Theme.Space.xxs) {
            // The control carries the name itself: read once.
            EditorLabel(label).accessibilityHidden(fieldName != nil)
            // The label is shown once, above: the control's own label is hidden and its text
            // starts on the left.
            content
                .labelsHidden()
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, alignment: .leading)
            if let message {
                EditorErrorLabel(message: message)
                    .accessibilityIdentifier("editor.error")
            }
        }
    }
}

/// A validation message under a field.
struct EditorErrorLabel: View {
    let message: String

    var body: some View {
        Label(message, systemImage: "exclamationmark.circle.fill")
            .font(.footnote)
            .foregroundStyle(Theme.RX.Palette.negative.color)
    }
}

/// The name above a value. Quiet: the accent is kept for the main action.
struct EditorLabel: View {
    let text: String

    init(_ text: String) { self.text = text }

    var body: some View {
        Text(text).font(.subheadline.weight(.medium)).foregroundStyle(Theme.RX.Palette.textSecondary.color)
    }
}

/// The title above a card of the item page.
struct CardTitle: View {
    let title: Text

    init(_ title: LocalizedStringKey) { self.title = Text(title) }
    init(verbatim title: String) { self.title = Text(verbatim: title) }

    var body: some View {
        title
            .font(.subheadline.weight(.medium))
            .foregroundStyle(Theme.RX.Palette.textSecondary.color)
            .padding(.leading, Theme.Space.l)
            .accessibilityAddTraits(.isHeader)
    }
}

extension EnvironmentValues {
    /// What a field row's control is called ("Username, required"), set by `EditorFieldRow`: the
    /// label above the control is another view, which neither the Mac nor VoiceOver ties to it.
    @Entry var editorFieldName: String? = nil
}

private struct EditorFieldName: ViewModifier {
    let fallback: String
    @Environment(\.editorFieldName) private var name

    func body(content: Content) -> some View {
        content.accessibilityLabel(Text(verbatim: name ?? fallback))
    }
}

extension View {
    /// Names the control of a field row; `fallback` outside the item editor.
    func editorFieldName(_ fallback: String) -> some View { modifier(EditorFieldName(fallback: fallback)) }
}

/// A rounded block of rows (the editor's cards): rows are separated by `CardDivider`.
struct EditorCard<Content: View>: View {
    @ViewBuilder var content: Content
    @Environment(\.colorScheme) private var scheme
    /// The RX look: the card token and radius, no hairline, no shadow.
    @Environment(\.rxCards) private var rxCards
    #if os(macOS)
    @Environment(\.macGlass) private var macGlass
    #endif

    var body: some View {
        #if os(iOS)
        if rxCards {
            VStack(alignment: .leading, spacing: 0) { content }
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.RX.Palette.cardBackground.color,
                            in: .rect(cornerRadius: Theme.RX.Radius.card, style: .continuous))
        } else {
            classic
        }
        #elseif os(macOS)
        if macGlass {
            VStack(alignment: .leading, spacing: 0) { content }
                .frame(maxWidth: .infinity, alignment: .leading)
                .macGlassCard()
        } else {
            classic
        }
        #else
        classic
        #endif
    }

    private var classic: some View {
        VStack(alignment: .leading, spacing: 0) { content }
            .frame(maxWidth: .infinity, alignment: .leading)
            #if os(iOS)
            // The grouped cell color over the grouped background (`groupedScreen`), so a card reads
            // the same in the lists, the detail and the editor.
            .background(Theme.card, in: .rect(cornerRadius: Theme.Radius.card, style: .continuous))
            #else
            // Dark: see-through over the window. Light: white over a soft gray page (`groupedScreen`).
            .background(scheme == .dark ? AnyShapeStyle(.fill.quaternary) : AnyShapeStyle(Theme.RX.Palette.cardBackground.color),
                in: .rect(cornerRadius: Theme.Radius.card, style: .continuous))
            #endif
    }
}

extension View {
    /// iPhone and iPad: the grouped background behind the cards of the detail and the editor.
    /// Mac and Vision Pro: unchanged (the window glass).
    @ViewBuilder func groupedScreen() -> some View {
        #if os(iOS)
        background(Color(uiColor: .systemGroupedBackground).ignoresSafeArea())
        #elseif os(macOS)
        modifier(MacGroupedScreen())
        #else
        self
        #endif
    }
}

#if os(macOS)
/// Mac, light appearance: a soft gray page under the white cards. Dark keeps the window as is.
private struct MacGroupedScreen: ViewModifier {
    @Environment(\.colorScheme) private var scheme

    func body(content: Content) -> some View {
        content.background(scheme == .dark ? Color.clear : Theme.RX.Palette.pageBackground.color)
    }
}
#endif

struct CardDivider: View {
    var body: some View { Divider().padding(.horizontal, Theme.Space.l) }
}

/// "+ ajouter ..." inside a card.
struct AddRowButton: View {
    let title: String
    let action: () -> Void

    var body: some View {
        Button(action: action) { AddRowLabel(title: Text(verbatim: title)) }
            .buttonStyle(.plain)
    }
}

/// The same row, opening a menu.
struct AddRowMenu<Entries: View>: View {
    let title: LocalizedStringKey
    @ViewBuilder let entries: Entries

    var body: some View {
        Menu { entries } label: { AddRowLabel(title: Text(title)) }
            .menuStyle(.button)
            .menuIndicator(.hidden)
            .buttonStyle(.plain)
    }
}

private struct AddRowLabel: View {
    let title: Text

    var body: some View {
        Label { title } icon: { Image(systemName: "plus") }
            .foregroundStyle(Theme.RX.Palette.textPrimary.color)
            .cardRowTarget()
    }
}

/// The "−" at the end of a removable row.
struct RemoveRowButton: View {
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: "minus.circle").font(.title3)
                .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                .editorTapTarget()
        }
        .buttonStyle(.borderless)
    }
}

/// The "…" at the end of a card row, for what is rarely needed.
struct RowMoreMenu<Entries: View>: View {
    let label: Text
    @ViewBuilder let entries: Entries

    var body: some View {
        Menu { entries } label: {
            Image(systemName: "ellipsis")
                .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                .editorTapTarget()
        }
        .menuStyle(.button)
        .buttonStyle(.borderless)
        .menuIndicator(.hidden)
        // The Mac draws a menu's label with the tint, not its own style.
        .tint(Theme.RX.Palette.textSecondary.color)
        .fixedSize()
        .accessibilityLabel(label)
    }
}

extension View {
    /// Inner padding of a card row.
    func editorRowPadding() -> some View {
        padding(.horizontal, Theme.Space.l).padding(.vertical, Theme.Space.m)
    }

    /// The label of a card row that is one button. The padding is inside it: outside, only the
    /// height of the text answered the finger.
    func cardRowTarget() -> some View {
        frame(maxWidth: .infinity, alignment: .leading).editorRowPadding().contentShape(.rect)
    }
}

/// Text, email, phone and URL fields: a text field with the right keyboard. Email and username
/// fields suggest the addresses already saved in the vault, most used first, as chips under the
/// field while it is being typed in.
struct TextFieldEditor: View {
    @Environment(AppModel.self) private var model
    let field: FfiField
    @Binding var value: FfiFieldValue
    @FocusState private var focused: Bool

    private var text: Binding<String> {
        Binding(get: { value.text }, set: { value = .fromText($0, kind: field.kind) })
    }

    private var suggestsAccounts: Bool { field.kind == .email || field.id == "username" }

    /// A sign-in name: no capital letter, no autocorrection, the username content type.
    private var isAccountField: Bool { field.id == "username" || field.id == "login" || field.id == "account" }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            TextField(field.displayLabel, text: text, prompt: Text(placeholder).inkPrompt)
                // Innermost, so it wins over the kind's defaults (sentence case for text).
                .accountInput(isAccount: isAccountField)
                .fieldInput(field.kind)
                .onSubmit { if let first = suggestions.first { text.wrappedValue = first } }
                .editorChained($focused)
                .editorFieldName(field.displayLabel)
                .accessibilityIdentifier("editor.field.\(field.id)")
            if suggestsAccounts, focused, !suggestions.isEmpty {
                suggestionChips
                    .transition(.opacity)
            }
        }
        .animation(Motion.fade, value: focused)
        .animation(Motion.fade, value: suggestions)
    }

    /// Up to three saved addresses that start with what is typed (all of them when empty), most
    /// used first; an exact match hides the list.
    private var suggestions: [String] {
        guard suggestsAccounts else { return [] }
        let typed = value.text.trimmingCharacters(in: .whitespaces).lowercased()
        let known = AccountSuggestions.ranked(model.session.summaries.filter { $0.trashedAt == nil }.map(\.subtitle),
            emailsOnly: field.kind == .email)
        if known.contains(where: { $0.lowercased() == typed }) { return [] }
        return Array(known.filter { typed.isEmpty || $0.lowercased().hasPrefix(typed) }.prefix(3))
    }

    private var suggestionChips: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: Theme.Space.s) {
                ForEach(suggestions, id: \.self) { suggestion in
                    Button {
                        text.wrappedValue = suggestion
                        focused = false
                    } label: {
                        Text(verbatim: suggestion)
                            .font(.callout)
                            .lineLimit(1)
                            .padding(.horizontal, Theme.Space.m)
                            .padding(.vertical, Theme.Space.xs)
                            .background(.fill.tertiary, in: Capsule())
                            .foregroundStyle(Theme.RX.Palette.textPrimary.color)
                            // 44 pt hit area around the small capsule.
                            .frame(minHeight: Theme.RX.Metrics.minTapTarget)
                            .contentShape(.rect)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(Text("item.use \(suggestion)"))
                    .accessibilityIdentifier("editor.field.\(field.id).suggestion")
                }
            }
        }
        .scrollClipDisabled()
    }

    private var placeholder: String {
        // The required format only: the label above already says what to type.
        field.kind == .url ? "https://" : ""
    }
}

/// The usernames and addresses already saved in the vault (the items' subtitles), most used first.
enum AccountSuggestions {
    static func ranked(_ subtitles: [String], emailsOnly: Bool) -> [String] {
        var counts: [String: Int] = [:]
        var firstSeen: [String: Int] = [:]
        for (index, raw) in subtitles.enumerated() {
            let value = raw.trimmingCharacters(in: .whitespaces)
            // Card numbers and other masked subtitles are not accounts.
            guard !value.isEmpty, !value.contains("•"), !value.contains(" "),
                !emailsOnly || isEmail(value)
            else { continue }
            counts[value, default: 0] += 1
            if firstSeen[value] == nil { firstSeen[value] = index }
        }
        return counts.keys.sorted {
            counts[$0]! != counts[$1]! ? counts[$0]! > counts[$1]! : firstSeen[$0]! < firstSeen[$1]!
        }
    }

    static func isEmail(_ value: String) -> Bool {
        let parts = value.split(separator: "@")
        return parts.count == 2 && !parts[0].isEmpty && parts[1].contains(".")
    }
}

extension View {
    /// Keyboard, content type and autocorrection for a field kind (iOS; the Mac has none of these).
    func fieldInput(_ kind: FfiFieldType) -> some View {
        #if os(iOS) || os(visionOS)
        let keyboard: UIKeyboardType =
            switch kind {
            case .url: .URL
            case .email: .emailAddress
            case .phone: .phonePad
            case .number: .numberPad
            case .money: .decimalPad
            // Coordinates need the minus sign and both separators.
            case .location: .numbersAndPunctuation
            default: .default
            }
        let plain = kind != .text
        return self
            .keyboardType(keyboard)
            .textInputAutocapitalization(plain ? .never : .sentences)
            .autocorrectionDisabled(plain)
            .textContentType(contentType(kind))
        #else
        return self.autocorrectionDisabled(kind != .text)
        #endif
    }
}

extension View {
    /// Usernames: never capitalised or corrected, and offered as a username to AutoFill.
    @ViewBuilder func accountInput(isAccount: Bool) -> some View {
        #if os(iOS) || os(visionOS)
        if isAccount {
            self
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .textContentType(.username)
        } else {
            self
        }
        #else
        if isAccount { self.autocorrectionDisabled() } else { self }
        #endif
    }
}

#if os(iOS) || os(visionOS)
/// No `.password` or `.oneTimeCode`: the editor holds vault secrets, and those content types make
/// iOS offer to save the value in the system password manager (outside the vault's encryption)
/// or fill in a code received by SMS.
private func contentType(_ kind: FfiFieldType) -> UITextContentType? {
    switch kind {
    case .url: .URL
    case .email: .emailAddress
    case .phone: .telephoneNumber
    default: nil
    }
}
#endif

extension EnvironmentValues {
    /// Cards drawn in the RX look (Theme.RX): set by the screens that have it while the switch is on.
    @Entry var rxCards = false
}

// MARK: - Keyboard chain (iOS)

/// Asks the field with this id (`EditorFieldRow` key) to take the keyboard; `serial` makes the
/// same field askable twice.
struct EditorFocusRequest: Equatable {
    let target: String
    let serial: Int
}

extension EnvironmentValues {
    /// The row's id in the editor's keyboard chain, set by `EditorFieldRow`.
    @Entry var editorFocusID: String? = nil
    /// The field asked to take the keyboard (Return or "Suivant" on the previous one).
    @Entry var editorFocusRequest: EditorFocusRequest? = nil
    /// Moves the keyboard to the field after this id. Set on iOS only: the Mac keeps Tab.
    @Entry var editorAdvance: (@MainActor (String) -> Void)? = nil
    /// A field of the chain took the keyboard ("Suivant" in the keyboard bar starts from it).
    @Entry var editorFieldFocused: (@MainActor (String) -> Void)? = nil
}

/// A SwiftUI text field in the editor's keyboard chain: Return reads "Suivant" and moves on, a
/// request focuses it, and it reports when it takes the keyboard.
private struct EditorChainedField: ViewModifier {
    let focused: FocusState<Bool>.Binding
    @Environment(\.editorFocusID) private var id
    @Environment(\.editorFocusRequest) private var request
    @Environment(\.editorAdvance) private var advance
    @Environment(\.editorFieldFocused) private var reportFocus

    func body(content: Content) -> some View {
        content
            .focused(focused)
            .submitLabel(id != nil && advance != nil ? .next : .done)
            .onSubmit { if let id { advance?(id) } }
            .onChange(of: request) { _, request in
                if let request, request.target == id { focused.wrappedValue = true }
            }
            .onChange(of: focused.wrappedValue) { _, now in
                if now, let id { reportFocus?(id) }
            }
    }
}

/// The same chain for the UIKit secure field (`SecretInputField` takes a Bool binding).
struct EditorChainedSecureFocus: ViewModifier {
    @Binding var focused: Bool
    @Environment(\.editorFocusID) private var id
    @Environment(\.editorFocusRequest) private var request
    @Environment(\.editorFieldFocused) private var reportFocus

    func body(content: Content) -> some View {
        content
            .onChange(of: request) { _, request in
                if let request, request.target == id { focused = true }
            }
            .onChange(of: focused) { _, now in
                if now, let id { reportFocus?(id) }
            }
    }
}

extension View {
    /// Joins the editor's keyboard chain with this field's own focus.
    func editorChained(_ focused: FocusState<Bool>.Binding) -> some View {
        modifier(EditorChainedField(focused: focused))
    }
}
