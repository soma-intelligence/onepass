import DesignBridgeKit
import DesignKit
#if os(iOS)
import CoreMotion
import UniformTypeIdentifiers
#endif
import SwiftUI
import VaultKit

extension EnvironmentValues {
    /// The item whose detail is on screen: copying its password or one-time code, or opening its
    /// website, counts as a use (Fréquemment utilisés, Récemment utilisés). Nil elsewhere.
    @Entry var itemUseRef: ItemRef?
}

extension String {
    /// Field labels read like the editor's: lowercase in French ("mot de passe"), a capital first in
    /// English, Spanish and Italian (`LabelCase`). An acronym first ("PIN", "URL") stays as is.
    var detailLabelCase: String { LabelCase.detail(self) }
}

/// One non-empty field in the detail view, drawn for its kind as rows of a card. Secrets are masked
/// (30 s re-mask, masked again on lock and when the scene leaves the foreground, kept masked while
/// the screen is captured on iOS and visionOS); copies go through the session clipboard (90 s,
/// local only, concealed).
struct FieldValueView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openURL) private var openURL
    @Environment(\.itemUseRef) private var itemUseRef
    #if os(iOS) || os(visionOS)
    @Environment(\.isSceneCaptured) private var captured
    #else
    private let captured = false
    #endif
    let field: FfiField
    /// Type of the item the field belongs to (card number badge), nil when unknown.
    var itemType: FfiItemType?
    /// Tells the detail a value was copied (toast).
    let onCopied: (String) -> Void

    init(field: FfiField, itemType: FfiItemType? = nil, onCopied: @escaping (String) -> Void) {
        self.field = field
        self.itemType = itemType
        self.onCopied = onCopied
    }

    private var session: VaultSession { model.session }
    private var label: String { field.displayLabel.detailLabelCase }

    var body: some View {
        switch field.value {
        case .otp(let secret):
            TotpFieldView(field: field, captured: captured) { code in
                copy(code, concealed: true)
                noteUse(.totp)
            }
                .id(secret)
                .privacySensitive()
        case .password(let value):
            row(value, secret: true, monospaced: true) {
                WeakPasswordNote(bits: PasswordStrength.estimatedBits(value))
            }
        case .concealed(let value) where itemType == .creditCard && field.id == "number":
            // The card's face in the header already shows the network.
            row(value, secret: true, monospaced: true, hiddenText: CardMask.text(forNumber: value)) { EmptyView() }
        case .concealed(let value), .mnemonic(let value):
            row(value, secret: true, monospaced: true)
        case .url(let value):
            urlRow(url: value)
        case .text(let v), .email(let v), .phone(let v):
            row(v, secret: false, monospaced: false)
        case .menu(let v):
            // Stored in French (core menu option), shown in the app's language.
            row(CoreLabels.menuOption(v), secret: false, monospaced: false)
        case .date(let d):
            row(FieldDates.long(d), secret: false, monospaced: false)
        case .monthYear(let year, let month):
            row(FieldDates.monthYear(year: year, month: month), secret: false, monospaced: false)
        case .number(let n):
            row(String(n), secret: false, monospaced: false)
        case .money(let minor, let currency):
            row(Money.formatted(minorUnits: minor, currency: currency), secret: false, monospaced: false)
        case .address(let a):
            row(AddressEditor.lines(a), secret: false, monospaced: false)
        case .location(let l):
            LocationRow(field: field, location: l) {
                copy(l.address.flatMap { $0.isEmpty ? nil : $0 } ?? LocationEditor.coordinates(l), concealed: false)
            }
        case .sshKey(let key):
            sshRows(key)
        case .barcode(let value, let format):
            BarcodeRow(field: field, value: value, format: format) { copy(value, concealed: false) }
        case .itemLink(let id):
            itemLinkRow(id)
        case .passkey(let passkey):
            PasskeyRow(field: field, passkey: passkey)
        case .file:
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                EditorLabel(label)
                ReadOnlyFieldView(field: field)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .editorRowPadding()
        case .empty:
            EmptyView()
        }
    }

    private func row(
        _ value: String, secret: Bool, monospaced: Bool, label: String? = nil, copyIdentifier: String? = nil,
        allowsLarge: Bool? = nil
    ) -> some View {
        row(value, secret: secret, monospaced: monospaced, label: label, copyIdentifier: copyIdentifier,
            allowsLarge: allowsLarge) { EmptyView() }
    }

    private func row<Accessory: View>(
        _ value: String, secret: Bool, monospaced: Bool, label: String? = nil, copyIdentifier: String? = nil,
        allowsLarge: Bool? = nil, hiddenText: String? = nil, @ViewBuilder accessory: () -> Accessory
    ) -> some View {
        let session = session
        let onReveal: ((Bool) -> Void)? = secret ? { shown in
            session.noteActivity()
            // Unmasked (or shown large): a key use, never a use of the item (viewing is none).
            if shown { noteKeyUse(.revealed) }
        } : nil
        return ValueRow(
            label: label ?? self.label, value: value, isSecret: secret, monospaced: monospaced,
            copyIdentifier: copyIdentifier ?? "field.copy.\(field.id)",
            // "Afficher en grand" for passwords (barcodes have their own row).
            allowsLarge: allowsLarge ?? (field.kind == .password),
            concealToken: session.concealGeneration, captured: captured, hiddenText: hiddenText,
            onCopy: {
                copy(value, concealed: secret)
                // The password copy counts as a use, as before; another secret only as a key use.
                if field.kind == .password { noteUse(.copied) } else if secret { noteKeyUse(.copied) }
            },
            onReveal: onReveal,
            accessory: accessory)
            .copyShortcut(field.kind == .password && field.id == "password" ? "⌘C" : nil)
            .privacySensitive(secret)
    }

    @ViewBuilder private func sshRows(_ key: FfiSshKey) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            if !key.privatePem.isEmpty {
                row(key.privatePem, secret: true, monospaced: true, label: String(localized: "item.privateKey \(label)"), allowsLarge: false)
            }
            if !key.publicOpenssh.isEmpty {
                if !key.privatePem.isEmpty { CardDivider() }
                row(key.publicOpenssh, secret: false, monospaced: true, label: String(localized: "item.publicKey2"),
                    copyIdentifier: "field.copy.\(field.id).public", allowsLarge: false)
            }
            if !key.fingerprintSha256.isEmpty {
                if !key.privatePem.isEmpty || !key.publicOpenssh.isEmpty { CardDivider() }
                row(key.fingerprintSha256, secret: false, monospaced: true, label: String(localized: "item.fingerprint"),
                    copyIdentifier: "field.copy.\(field.id).fingerprint", allowsLarge: false)
            }
        }
    }

    private func copy(_ value: String, concealed: Bool) {
        session.copy(value, concealed: concealed)
        onCopied(String(localized: "app.copiedClearedIn90"))
    }

    /// A password or one-time code copied, a website opened: the item was used.
    /// `action` names the key use of a secret handed out (with the field's stored label); nil for
    /// the website, which hands out none.
    private func noteUse(_ action: FfiKeyUseAction?) {
        if let itemUseRef { model.noteItemUse(itemUseRef, action: action, field: action == nil ? "" : field.label) }
    }

    /// A secret handed out that is no use of the item for its counter: the key-use log only.
    private func noteKeyUse(_ action: FfiKeyUseAction) {
        if let itemUseRef { model.noteItemKeyUse(itemUseRef, action: action, field: field.label) }
    }

    private func urlRow(url: String) -> some View {
        let target = Self.openable(url)
        return DetailRow(
            label: label, copyIdentifier: "field.copy.\(field.id)", onCopy: { copy(url, concealed: false) },
            showsMenu: target != nil
        ) {
            Text(url).lineLimit(1).truncationMode(.middle)
        } accessory: {
            EmptyView()
        } menu: {
            if let target {
                Button("item.openInBrowser", systemImage: "arrow.up.forward.app") {
                    openURL(target)
                    noteUse(nil)
                }
            }
        }
    }

    /// Only web links open (a bare host gets https://); anything else is copy only.
    static func openable(_ text: String) -> URL? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let candidate = trimmed.contains("://") ? trimmed : "https://" + trimmed
        guard let url = URL(string: candidate), let scheme = url.scheme?.lowercased(),
            scheme == "https" || scheme == "http", url.host() != nil
        else { return nil }
        return url
    }

    @ViewBuilder private func itemLinkRow(_ id: String) -> some View {
        let linked = session.summaries.first { $0.id == id }
        VStack(alignment: .leading, spacing: Theme.Space.xxs) {
            EditorLabel(label)
            if let linked {
                Button {
                    model.editing = false
                    model.selectedItem = ItemRef(vaultID: linked.vaultId, itemID: linked.id)
                } label: {
                    Label(linked.title, systemImage: "link").foregroundStyle(Theme.RX.Palette.textPrimary.color)
                }
                .buttonStyle(.borderless)
                .accessibilityIdentifier("field.link.\(field.id)")
            } else {
                Text("Élément introuvable").foregroundStyle(Theme.RX.Palette.textSecondary.color)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .editorRowPadding()
    }
}

// MARK: - Rows

/// Says that a password is weak, in one word. A good password says nothing.
struct WeakPasswordNote: View {
    let bits: Double

    static func isWeak(_ bits: Double) -> Bool { StrengthMeter.level(forBits: bits) < 2 }

    /// The core's word, alone on its line: a capital first.
    static func word(_ bits: Double) -> String {
        let word = StrengthMeter.label(forBits: bits)
        return word.prefix(1).uppercased() + word.dropFirst()
    }

    var body: some View {
        if Self.isWeak(bits) {
            let word = Self.word(bits)
            Text(verbatim: word)
                .font(.callout)
                .foregroundStyle(Theme.RX.Palette.warning.color)
                .accessibilityLabel(Text("onboarding.passwordStrength"))
                .accessibilityValue(Text(verbatim: word))
        }
    }
}

extension DetailRow {
    /// See `valueNamesItself`.
    func namingValue(_ on: Bool = true) -> DetailRow {
        var row = self
        row.valueNamesItself = on
        return row
    }

    /// See `centersOnValue`.
    func centeredOnValue(_ on: Bool = true) -> DetailRow {
        var row = self
        row.centersOnValue = on
        return row
    }
}

extension VerticalAlignment {
    /// The centre of a detail row's value line (`DetailRow.centersOnValue`).
    private enum DetailValue: AlignmentID {
        static func defaultValue(in context: ViewDimensions) -> CGFloat { context[VerticalAlignment.center] }
    }

    static let detailValue = VerticalAlignment(DetailValue.self)
}

/// The eye of a secret row: shows or masks its value.
struct RowReveal {
    let shown: Bool
    var identifier: String?
    let toggle: () -> Void
}

/// A read-only row of a detail card: small quiet label above the value, an optional accessory on the
/// right (strength, countdown), then its controls: the eye of a secret, a menu when there is more to
/// do, and Copier, always in the trailing column. Clicking the row copies.
/// Every control is a button named after its field ("Copy password"), reachable with Tab and
/// VoiceOver; on the Mac the row also carries them as named actions.
struct DetailRow<Value: View, Accessory: View, MenuItems: View>: View {
    let label: String
    let copyIdentifier: String?
    let copyLabel: Text
    /// The menu bar command that does the same ("⌘C"), told by the Mac tooltip.
    let copyShortcut: String?
    let onCopy: (() -> Void)?
    let reveal: RowReveal?
    let showsMenu: Bool
    let value: Value
    let accessory: Accessory
    let menu: MenuItems
    /// The accessory and the actions centred on the value line instead of the whole row (the RX
    /// verification code: the menu sits on the digits' row, not between label and code).
    var centersOnValue = false
    /// The value carries the field's name for VoiceOver: the label above it is not read twice.
    var valueNamesItself = false
    @State private var hovered = false
    #if os(macOS)
    @Environment(\.rxCards) private var rxCards
    /// The control of the actions that has the keyboard focus (full keyboard access).
    @FocusState private var focusedAction: ActionFocus?

    private enum ActionFocus: Hashable {
        case reveal, menu, copy
    }

    /// Copier and the menu show under the pointer or while one of them has the keyboard focus;
    /// at rest the row looks as before.
    private var actionsShown: Bool { hovered || focusedAction != nil }
    #else
    /// visionOS: the actions show while the row is hovered (gaze or pointer).
    private var actionsShown: Bool { hovered }
    #endif
    #if os(iOS)
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    /// Copies made from this row; each one plays the haptic and restarts the "copied" hold.
    @State private var copies = 0
    /// The row shows it was copied: "Copié" by its label and a check in place of the copy glyph.
    @State private var showsCopied = false
    #endif

    init(
        label: String, copyIdentifier: String? = nil, copyLabel: Text? = nil, copyShortcut: String? = nil,
        onCopy: (() -> Void)?, reveal: RowReveal? = nil, showsMenu: Bool,
        @ViewBuilder value: () -> Value, @ViewBuilder accessory: () -> Accessory,
        @ViewBuilder menu: () -> MenuItems
    ) {
        self.label = label
        self.copyIdentifier = copyIdentifier
        self.copyLabel = copyLabel ?? Text("field.action.copy \(label)")
        self.copyShortcut = copyShortcut
        self.onCopy = onCopy
        self.reveal = reveal
        self.showsMenu = showsMenu
        self.value = value()
        self.accessory = accessory()
        self.menu = menu()
    }

    /// The label over the value, and on iPhone "Copié" beside it for a moment.
    private var labelledValue: some View {
        VStack(alignment: .leading, spacing: Theme.Space.xxs) {
            #if os(iOS)
            HStack(spacing: Theme.Space.s) {
                EditorLabel(label).accessibilityHidden(valueNamesItself)
                if showsCopied {
                    Text("common.copied")
                        .font(.footnote.bold())
                        .foregroundStyle(Theme.RX.Palette.positive.color)
                        .accessibilityIdentifier("field.copied")
                }
            }
            #else
            EditorLabel(label).accessibilityHidden(valueNamesItself)
            #endif
            value.frame(maxWidth: .infinity, alignment: .leading)
                .alignmentGuide(.detailValue) { $0[VerticalAlignment.center] }
        }
        #if os(iOS)
        .contentShape(.rect)
        .onTapGesture { copy() }
        #endif
    }

    /// Accessibility text sizes: the accessory and the controls under the value, which keeps the
    /// full width (beside it, "Excellent" and two buttons left the password three dots).
    private var stacked: Bool {
        #if os(iOS)
        dynamicTypeSize.isAccessibilitySize
        #else
        false
        #endif
    }

    @ViewBuilder private var trailing: some View {
        #if os(macOS)
        if rxCards {
            // Keep the countdown and the weak password note visible when copying.
            accessory
            actions
        } else {
            ZStack(alignment: .trailing) {
                accessory.opacity(actionsShown ? 0 : 1)
                actions
            }
        }
        #else
        accessory
        if stacked { Spacer(minLength: 0) }
        actions
        #endif
    }

    var body: some View {
        Group {
            if stacked {
                VStack(alignment: .leading, spacing: Theme.Space.xs) {
                    labelledValue
                    HStack(spacing: Theme.Space.m) { trailing }
                }
            } else {
                HStack(alignment: centersOnValue ? .detailValue : .center, spacing: Theme.Space.m) {
                    labelledValue
                    trailing
                }
            }
        }
        .padding(.horizontal, Theme.Space.l)
        .padding(.vertical, Theme.Space.s)
        .frame(minHeight: 56)
        #if !os(iOS)
        .background {
            RoundedRectangle(
                cornerRadius: Theme.Radius.nested(outer: Theme.Radius.card, padding: Theme.Space.xs), style: .continuous)
                .fill(actionsShown ? AnyShapeStyle(.fill.quaternary) : AnyShapeStyle(.clear))
                .padding(Theme.Space.xs)
        }
        #endif
        .contentShape(.rect)
        #if os(iOS)
        .dbHaptic(.success, trigger: copies)
        .task(id: copies) {
            guard copies > 0 else { return }
            try? await Task.sleep(for: Motion.copiedHold)
            guard !Task.isCancelled else { return }
            withAnimation(Motion.fade) { showsCopied = false }
        }
        #else
        .onTapGesture { onCopy?() }
        #endif
        #if os(macOS)
        .onHover { hovered = $0 }
        #endif
        .accessibilityElement(children: .contain)
        #if os(macOS)
        .modifier(CopyAccessibilityAction(onCopy: onCopy, label: copyLabel))
        // The eye and the menu's actions (Afficher en grand) on the row itself.
        .accessibilityActions {
            if let reveal { Button(action: reveal.toggle) { revealLabel(reveal) } }
            if showsMenu { menu }
        }
        #endif
    }

    private func revealLabel(_ reveal: RowReveal) -> Text {
        reveal.shown ? Text("field.action.hide \(label)") : Text("field.action.reveal \(label)")
    }

    #if os(macOS)
    /// "Copy password (⌘C)".
    private var copyHelp: Text {
        guard let copyShortcut else { return copyLabel }
        return Text("\(copyLabel) (\(Text(verbatim: copyShortcut)))")
    }
    #endif

    @ViewBuilder private var actions: some View {
        #if os(macOS)
        HStack(spacing: Theme.Space.xs) {
            if let reveal {
                Button(action: reveal.toggle) {
                    Image(systemName: reveal.shown ? "eye.slash" : "eye")
                        .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                        .frame(minWidth: Theme.RX.Metrics.minTapTarget, minHeight: Theme.RX.Metrics.minTapTarget)
                        .contentShape(.rect)
                }
                .buttonStyle(.borderless)
                .focused($focusedAction, equals: .reveal)
                .help(revealLabel(reveal))
                .accessibilityLabel(revealLabel(reveal))
                .accessibilityIdentifier(reveal.identifier ?? "")
            }
            if showsMenu {
                Menu {
                    menu
                } label: {
                    Image(systemName: "chevron.down")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                        .frame(minWidth: Theme.RX.Metrics.minTapTarget, minHeight: Theme.RX.Metrics.minTapTarget)
                        .contentShape(.rect)
                }
                .menuStyle(.button)
                .buttonStyle(.borderless)
                .menuIndicator(.hidden)
                // The Mac draws a menu's label with the tint, not its own style.
                .tint(Theme.RX.Palette.textSecondary.color)
                .fixedSize()
                .focused($focusedAction, equals: .menu)
                .accessibilityLabel(Text("app.actionsFor \(label)"))
            }
            if let onCopy {
                Button(action: onCopy) {
                    if rxCards {
                        Image(systemName: "doc.on.doc")
                            .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                            .frame(minWidth: Theme.RX.Metrics.minTapTarget, minHeight: Theme.RX.Metrics.minTapTarget)
                            .contentShape(.rect)
                    } else {
                        Text("Copier").font(.callout.weight(.medium)).foregroundStyle(Theme.RX.Palette.textPrimary.color)
                    }
                }
                .buttonStyle(.borderless)
                .focused($focusedAction, equals: .copy)
                .help(copyHelp)
                .accessibilityLabel(copyLabel)
                .accessibilityIdentifier(copyIdentifier ?? "")
            }
        }
        // Hidden at rest but still in the keyboard loop: focusing a control shows both. VoiceOver
        // reads the row's named actions instead (`CopyAccessibilityAction`, `accessibilityActions`).
        .opacity(rxCards || actionsShown ? 1 : 0)
        .allowsHitTesting(rxCards || actionsShown)
        .accessibilityHidden(!rxCards && !actionsShown)
        #elseif os(iOS)
        if onCopy != nil || showsMenu || reveal != nil {
            // At the accessibility sizes the glyphs fill their 44 pt: they need a gap, and the
            // card's own margin.
            HStack(spacing: stacked ? Theme.Space.m : 0) {
                if let reveal {
                    Button(action: reveal.toggle) {
                        Image(systemName: reveal.shown ? "eye.slash" : "eye")
                            .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                            .contentTransition(reduceMotion ? .opacity : .symbolEffect(.replace))
                            .frame(minWidth: 44, minHeight: 44)
                            .contentShape(.rect)
                    }
                    .accessibilityLabel(revealLabel(reveal))
                    .accessibilityIdentifier(reveal.identifier ?? "")
                }
                if showsMenu {
                    Menu { menu } label: {
                        Image(systemName: "ellipsis")
                            .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                            .frame(minWidth: 44, minHeight: 44)
                            .contentShape(.rect)
                            .accessibilityLabel(Text("app.actionsFor \(label)"))
                    }
                    .menuStyle(.button)
                }
                if onCopy != nil {
                    Button(action: copy) {
                        Image(systemName: showsCopied ? "checkmark" : "doc.on.doc")
                            .foregroundStyle(showsCopied ? Theme.RX.Palette.positive.color : Theme.RX.Palette.textSecondary.color)
                            .contentTransition(reduceMotion ? .opacity : .symbolEffect(.replace))
                            .frame(minWidth: 44, minHeight: 44)
                            .contentShape(.rect)
                    }
                    .accessibilityLabel(copyLabel)
                    .accessibilityIdentifier(copyIdentifier ?? "")
                }
            }
            .buttonStyle(.borderless)
            .fixedSize()
            .padding(.trailing, stacked ? 0 : -10)
        }
        #else
        if onCopy != nil || showsMenu || reveal != nil {
            Menu {
                if let reveal {
                    Button(action: reveal.toggle) {
                        Label { revealLabel(reveal) } icon: { Image(systemName: reveal.shown ? "eye.slash" : "eye") }
                    }
                }
                if let onCopy {
                    Button(action: onCopy) { Label { copyLabel } icon: { Image(systemName: "doc.on.doc") } }
                        .accessibilityIdentifier(copyIdentifier ?? "")
                }
                if showsMenu { menu }
            } label: {
                Image(systemName: "ellipsis")
                    .accessibilityLabel(Text("app.actionsFor \(label)"))
            }
            .menuStyle(.button)
            .buttonStyle(.borderless)
            .fixedSize()
        }
        #endif
    }

    #if os(iOS)
    /// Copies, then says so where the finger is: a success haptic and the glyph turned into a check
    /// for a moment (the toast at the bottom says when the clipboard is cleared).
    private func copy() {
        guard let onCopy else { return }
        onCopy()
        copies += 1
        withAnimation(Motion.fade) { showsCopied = true }
    }
    #endif
}

/// VoiceOver reaches "Copier" even while the hover buttons are hidden.
private struct CopyAccessibilityAction: ViewModifier {
    let onCopy: (() -> Void)?
    let label: Text

    func body(content: Content) -> some View {
        if let onCopy {
            content.accessibilityAction(named: label, onCopy)
        } else {
            content
        }
    }
}

/// A text value in a detail card, masked when secret: the eye shows it, the menu shows it large.
/// A revealed secret is masked again after 30 s, when the row goes away, and whenever `concealToken`
/// changes (the session bumps it on lock and when the scene leaves the foreground). While `captured`
/// (screen recording, mirroring, AirPlay) a secret is drawn as bullets, and a revealed one is masked again.
struct ValueRow<Accessory: View>: View {
    let label: String
    let value: String
    let isSecret: Bool
    let monospaced: Bool
    let copyIdentifier: String?
    let allowsLarge: Bool
    let concealToken: Int
    let captured: Bool
    let onCopy: () -> Void
    let onReveal: ((Bool) -> Void)?
    let accessory: Accessory
    /// Drawn instead of the bullets while hidden (a card number shows "•••• 4242").
    let hiddenText: String?
    /// See `DetailRow.copyShortcut`.
    var copyShortcut: String?

    private let autoHideAfter: TimeInterval = 30
    @State private var revealed = false
    @State private var revealedAt: Date?
    @State private var large = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    #if os(iOS)
    /// Shown while a finger holds the value (released: masked again at once).
    @State private var held = false
    @State private var holdTask: Task<Void, Never>?
    /// Tilting the phone toward the face while a secret shows makes it larger to read.
    @State private var tilt = TiltReader()
    @Environment(\.horizontalSizeClass) private var sizeClass
    #endif

    init(
        label: String, value: String, isSecret: Bool, monospaced: Bool, copyIdentifier: String?,
        allowsLarge: Bool, concealToken: Int = 0, captured: Bool = false, hiddenText: String? = nil,
        onCopy: @escaping () -> Void, onReveal: ((Bool) -> Void)?,
        @ViewBuilder accessory: () -> Accessory
    ) {
        self.hiddenText = hiddenText
        self.label = label
        self.value = value
        self.isSecret = isSecret
        self.monospaced = monospaced
        self.copyIdentifier = copyIdentifier
        self.allowsLarge = allowsLarge
        self.concealToken = concealToken
        self.captured = captured
        self.onCopy = onCopy
        self.onReveal = onReveal
        self.accessory = accessory()
    }

    #if os(iOS)
    /// The press began: reveal once it has lasted a moment. It ended or slid off: mask now.
    private func holdChanged(_ pressing: Bool) {
        holdTask?.cancel()
        guard isSecret, !captured else { return }
        if pressing {
            holdTask = Task { @MainActor in
                try? await Task.sleep(for: .milliseconds(300))
                if !Task.isCancelled { held = true }
            }
        } else {
            held = false
        }
    }
    #endif

    private var reveal: RowReveal? {
        guard isSecret else { return nil }
        // Beside its copy button's own identifier: "field.reveal.password".
        let id = copyIdentifier.map { $0.replacingOccurrences(of: ".copy.", with: ".reveal.") }
        return RowReveal(shown: revealed, identifier: id) { setRevealed(!revealed) }
    }

    /// "Afficher en grand". On iPhone it joins the row once the secret shows: three buttons beside
    /// a masked password left it no width.
    private var showsMenu: Bool {
        #if os(iOS)
        allowsLarge && (revealed || !isSecret)
        #else
        allowsLarge
        #endif
    }

    private var hidden: Bool {
        #if os(iOS)
        isSecret && ((!revealed && !held) || captured)
        #else
        isSecret && (!revealed || captured)
        #endif
    }

    /// iPhone: a shown secret read at arm's length grows while the phone is tilted toward the face.
    private var enlarged: Bool {
        #if os(iOS)
        isSecret && !hidden && tilt.towardFace
        #else
        false
        #endif
    }

    var body: some View {
        DetailRow(
            label: label, copyIdentifier: copyIdentifier, copyShortcut: copyShortcut, onCopy: onCopy,
            reveal: reveal, showsMenu: showsMenu
        ) {
            Text(hidden ? (hiddenText ?? FieldRow.mask) : value)
                .font(enlarged ? .system(.title, design: .monospaced).weight(.semibold)
                    : monospaced ? .body.monospaced() : .body)
                .animation(Motion.control(reduceMotion: reduceMotion), value: enlarged)
                // The mask stays on one line in a narrow column (the unfolded iPhone's detail
                // half): its bullets shrink a little instead of wrapping.
                .lineLimit(hidden ? 1 : nil)
                .minimumScaleFactor(hidden ? 0.6 : 1)
                #if os(iOS)
                // Hold to see, on the value itself: shown after a short press, masked the moment
                // the finger lifts or slides away. Taps elsewhere on the row (copy) are untouched.
                .onLongPressGesture(minimumDuration: 0.3, maximumDistance: 24, perform: {}) { pressing in
                    holdChanged(pressing)
                }
                #endif
                .textSelection(.disabled)
                .accessibilityLabel(Text(label))
                .accessibilityValue(hidden ? Text("item.hidden2") : Text(verbatim: value))
        } accessory: {
            #if os(iOS)
            // A shown password needs the width more than its rating.
            if !revealed { accessory }
            #else
            accessory
            #endif
        } menu: {
            if allowsLarge {
                Button("item.showLarge", systemImage: "arrow.up.left.and.arrow.down.right") { showLarge() }
            }
        }
        .namingValue()
        .task(id: revealedAt) {
            guard let at = revealedAt else { return }
            try? await Task.sleep(for: .seconds(autoHideAfter))
            if !Task.isCancelled, revealed, Date().timeIntervalSince(at) >= autoHideAfter { setRevealed(false) }
        }
        .onDisappear { if revealed { setRevealed(false) } }
        .onChange(of: concealToken) { if revealed { setRevealed(false) } }
        #if os(iOS)
        .dbHaptic(trigger: held) { _, now in now ? .commit : nil }
        // Folding the phone hides whatever was shown.
        .onChange(of: sizeClass) {
            held = false
            if revealed { setRevealed(false) }
        }
        .onChange(of: !hidden && isSecret) { _, showing in
            if showing { tilt.start() } else { tilt.stop() }
        }
        // Drag a plain value out to another app (the preview shows the field's name). Not a secret:
        // the system's drag lift is itself a long press and would take the hold-to-see gesture.
        .modifier(FieldDragOut(label: label, value: value, enabled: !isSecret))
        #endif
        // Captured: masked now, and still masked once the capture ends.
        .onChange(of: captured) { _, now in if now, revealed { setRevealed(false) } }
        .sheet(isPresented: Binding(get: { large && !hidden }, set: { large = $0 })) {
            VStack(spacing: Theme.Space.l) {
                Text(label).font(.headline)
                Text(value)
                    .font(.system(.largeTitle, design: .monospaced))
                    .multilineTextAlignment(.center)
                    .minimumScaleFactor(0.4)
                Button("Fermer") { large = false }.keyboardShortcut(.cancelAction)
            }
            .padding(Theme.Space.xxl)
            .presentationDetents([.medium])
        }
    }

    func copyShortcut(_ keys: String?) -> ValueRow {
        var row = self
        row.copyShortcut = keys
        return row
    }

    private func setRevealed(_ on: Bool) {
        guard isSecret else { return }
        revealed = on
        revealedAt = on ? Date() : nil
        if !on { large = false }
        onReveal?(on)
    }

    /// A secret goes through the same reveal path before it is shown large.
    private func showLarge() {
        if isSecret { setRevealed(true) }
        large = true
    }
}

/// A passkey of a Login (spec 6): the site it signs in to and the account name. Its date is in the
/// item's history. Nothing secret: the private key never leaves the core.
private struct PasskeyRow: View {
    let field: FfiField
    let passkey: FfiPasskey

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.xxs) {
            EditorLabel(field.displayLabel.detailLabelCase)
            Text(passkey.rpId.isEmpty ? String(localized: "item.unknownWebsite") : passkey.rpId)
                .lineLimit(1)
                .truncationMode(.middle)
            if !passkey.userName.isEmpty {
                Text(passkey.userName)
                    .font(.subheadline)
                    .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .editorRowPadding()
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("field.passkey.\(field.id)")
    }
}

/// Location: the place's label and address (copied on click), a small map with its pin, and
/// "Ouvrir dans Plans". A location never placed (blank coordinates) shows its text only.
private struct LocationRow: View {
    let field: FfiField
    let location: FfiLocation
    let onCopy: () -> Void

    private var point: GeoPoint { GeoPoint(latitude: location.lat, longitude: location.lon) }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            DetailRow(
                label: field.displayLabel.detailLabelCase, copyIdentifier: "field.copy.\(field.id)", onCopy: onCopy,
                showsMenu: false
            ) {
                VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                    if !location.label.isEmpty { Text(location.label) }
                    if let address = location.address, !address.isEmpty {
                        Text(address)
                            .foregroundStyle(location.label.isEmpty
                                ? Theme.RX.Palette.textPrimary.color : Theme.RX.Palette.textSecondary.color)
                            .font(location.label.isEmpty ? .body : .callout)
                    }
                    // A placed location shows its map below, never raw coordinates.
                    if location.label.isEmpty, location.address?.isEmpty ?? true {
                        Text(point.isPlaced ? String(localized: "item.placeOnMap") : LocationEditor.coordinates(location))
                            .foregroundStyle(point.isPlaced
                                ? Theme.RX.Palette.textSecondary.color : Theme.RX.Palette.textPrimary.color)
                    }
                }
            } accessory: {
                EmptyView()
            } menu: {
                EmptyView()
            }
            if point.isPlaced {
                LocationMap(point: point, title: location.label)
                    .frame(height: 140)
                    .padding(.horizontal, Theme.Space.l)
                    .accessibilityIdentifier("field.location.map.\(field.id)")
                OpenInMapsButton(location: location)
                    .accessibilityIdentifier("field.location.open.\(field.id)")
            }
        }
    }
}

/// "Ouvrir dans Plans" under a map.
struct OpenInMapsButton: View {
    let location: FfiLocation

    var body: some View {
        Button { location.openInMaps() } label: {
            Text("item.openInMaps")
                .font(.callout.weight(.medium))
                .foregroundStyle(Theme.RX.Palette.textPrimary.color)
                .frame(minHeight: Theme.RX.Metrics.minTapTarget)
                .contentShape(.rect)
        }
        .buttonStyle(.borderless)
        .padding(.horizontal, Theme.Space.l)
        .padding(.vertical, Theme.Space.xs)
    }
}

/// Barcode: value as text, "Afficher en grand" with the generated image and its format.
private struct BarcodeRow: View {
    let field: FfiField
    let value: String
    let format: FfiBarcodeFormat
    let onCopy: () -> Void
    @State private var large = false

    var body: some View {
        DetailRow(
            label: field.displayLabel.detailLabelCase, copyIdentifier: "field.copy.\(field.id)", onCopy: onCopy,
            showsMenu: true
        ) {
            Text(value).font(.body.monospaced())
        } accessory: {
            EmptyView()
        } menu: {
            Button("item.showLarge", systemImage: "barcode.viewfinder") { large = true }
        }
        .sheet(isPresented: $large) {
            BarcodeLargeView(label: field.displayLabel, value: value, format: format)
        }
    }
}

/// A website of the item, under the fields card: label ("site web" by default) and the link, which
/// opens in the browser. Copier on hover (Mac) or as an icon (elsewhere). On a login
/// (`signInItemID`), a tap opens the site and signs in (`OpenAndSignIn`, "Ouvrir et se
/// connecter"); the row's menu also has a plain "Ouvrir" and "Copier".
struct WebsiteRow: View {
    @Environment(\.rxCards) private var rxCards
    @Environment(AppModel.self) private var model
    @Environment(\.openURL) private var openURL
    @Environment(\.itemUseRef) private var itemUseRef
    let url: FfiUrl
    let index: Int
    /// The login whose website this is (hex id), or nil: then a tap only opens the page.
    var signInItemID: String? = nil
    /// Shows a toast (copied, or the iPhone hint about the Safari extension).
    let onCopied: (String) -> Void
    @State private var hovered = false
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    #if os(iOS)
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var copies = 0
    @State private var showsCopied = false
    #endif

    private var label: String {
        url.label.isEmpty ? String(localized: "app.website").detailLabelCase : url.label.detailLabelCase
    }
    private var copyLabel: Text { Text("field.action.copy \(label)") }

    var body: some View {
        HStack(spacing: Theme.Space.m) {
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                EditorLabel(label)
                if let target = FieldValueView.openable(url.url) {
                    Button {
                        if let signInItemID {
                            Self.openAndSignIn(
                                itemID: signInItemID, rawURL: url.url, openURL: openURL, toast: onCopied)
                        } else {
                            openURL(target)
                        }
                        if let itemUseRef { model.noteItemUse(itemUseRef, action: nil, field: "") }
                    } label: {
                        HStack(spacing: Theme.Space.xs) {
                            Text(url.url)
                                .lineLimit(dynamicTypeSize.isAccessibilitySize ? 3 : 1)
                                .truncationMode(.middle)
                                .underline(hovered)
                            // Says it opens, without the accent.
                            Image(systemName: "arrow.up.right")
                                .font(.footnote.weight(.medium))
                                .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                                .accessibilityHidden(true)
                        }
                        .foregroundStyle(Theme.RX.Palette.textPrimary.color)
                        .contentShape(.rect)
                    }
                    .buttonStyle(.plain)
                    #if os(macOS)
                    .pointerStyle(.link)
                    #endif
                    .accessibilityHint(Text(signInItemID == nil ? "common.open" : "item.openAndSignIn"))
                    .accessibilityIdentifier("item.url.open.\(index)")
                } else {
                    Text(url.url).lineLimit(1).truncationMode(.middle)
                }
            }
            Spacer(minLength: 0)
            Button(action: copy) {
                #if os(macOS)
                if rxCards {
                    Image(systemName: "doc.on.doc")
                        .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                        .frame(minWidth: Theme.RX.Metrics.minTapTarget, minHeight: Theme.RX.Metrics.minTapTarget)
                        .contentShape(.rect)
                } else {
                    Text("Copier").font(.callout.weight(.medium)).foregroundStyle(Theme.RX.Palette.textPrimary.color)
                }
                #elseif os(iOS)
                Image(systemName: showsCopied ? "checkmark" : "doc.on.doc")
                    .foregroundStyle(showsCopied ? Theme.RX.Palette.positive.color : Theme.RX.Palette.textSecondary.color)
                    .contentTransition(reduceMotion ? .opacity : .symbolEffect(.replace))
                    .frame(width: 44, height: 44)
                    .contentShape(.rect)
                #else
                Image(systemName: "doc.on.doc")
                #endif
            }
            .buttonStyle(.borderless)
            #if os(macOS)
            .opacity(rxCards || hovered ? 1 : 0)
            .help(copyLabel)
            #elseif os(iOS)
            .padding(.vertical, -10)
            .padding(.trailing, -10)
            .dbHaptic(.success, trigger: copies)
            .task(id: copies) {
                guard copies > 0 else { return }
                try? await Task.sleep(for: Motion.copiedHold)
                guard !Task.isCancelled else { return }
                showsCopied = false
            }
            #endif
            .accessibilityLabel(copyLabel)
            .accessibilityIdentifier("item.url.copy.\(index)")
        }
        .padding(.horizontal, Theme.Space.l)
        .padding(.vertical, Theme.Space.s)
        .contentShape(.rect)
        .contextMenu {
            if let target = FieldValueView.openable(url.url) {
                if let signInItemID {
                    Button("item.openAndSignIn", systemImage: "person.badge.key") {
                        Self.openAndSignIn(
                            itemID: signInItemID, rawURL: url.url, openURL: openURL, toast: onCopied)
                    }
                    .accessibilityIdentifier("item.url.signIn.\(index)")
                }
                Button("common.open", systemImage: "safari") {
                    OpenAndSignIn.cancel()
                    openURL(target)
                }
                .accessibilityIdentifier("item.url.openOnly.\(index)")
            }
            Button("Copier", systemImage: "doc.on.doc", action: copy)
        }
        #if os(macOS)
        .onHover { hovered = $0 }
        #endif
    }

    /// "Ouvrir et se connecter": record the pending sign-in, then open the page in the browser.
    /// An `http` site opens without sign in. On iPhone and iPad, before the Safari extension ever
    /// ran, a one-line hint says that turning it on signs in by itself; nothing is copied.
    static func openAndSignIn(
        itemID: String, rawURL: String, openURL: OpenURLAction, toast: (String) -> Void
    ) {
        switch OpenAndSignIn.prepare(itemID: itemID, rawURL: rawURL) {
        case .signIn(let target):
            openURL(target) { opened in
                if !opened { OpenAndSignIn.cancel() }
            }
            #if os(iOS)
            if !OpenAndSignIn.safariExtensionPaired() {
                toast(String(localized: "item.signInHintSafari"))
            }
            #endif
        case .openOnly(let target):
            openURL(target)
        case nil:
            break
        }
    }

    private func copy() {
        model.session.copy(url.url, concealed: false)
        onCopied(String(localized: "app.copiedClearedIn90"))
        #if os(iOS)
        copies += 1
        showsCopied = true
        #endif
    }
}

#if os(iOS)
/// A field's value dragged out as plain text, the drag preview showing only the field's name.
private struct FieldDragOut: ViewModifier {
    let label: String
    let value: String
    let enabled: Bool

    func body(content: Content) -> some View {
        if enabled {
            content.onDrag {
                let provider = NSItemProvider()
                let text = value
                provider.registerDataRepresentation(forTypeIdentifier: UTType.utf8PlainText.identifier, visibility: .all) { load in
                    load(Data(text.utf8), nil)
                    return nil
                }
                provider.suggestedName = label
                return provider
            } preview: {
                Text(label)
                    .padding(Theme.Space.m)
                    .background(Theme.RX.Palette.raisedBackground.color, in: Capsule())
            }
        } else {
            content
        }
    }
}

/// The phone tilted toward the face (screen nearly upright, top edge away): device motion only,
/// no permission, running only while a secret is shown.
@Observable
@MainActor
final class TiltReader {
    private(set) var towardFace = false
    @ObservationIgnored private let motion = CMMotionManager()

    func start() {
        guard motion.isDeviceMotionAvailable, !motion.isDeviceMotionActive else { return }
        motion.deviceMotionUpdateInterval = 0.1
        motion.startDeviceMotionUpdates(to: .main) { [weak self] data, _ in
            guard let self, let pitch = data?.attitude.pitch else { return }
            // Above about 70 degrees: held up in front of the eyes.
            let up = pitch > 1.2
            if up != self.towardFace { self.towardFace = up }
        }
    }

    func stop() {
        motion.stopDeviceMotionUpdates()
        towardFace = false
    }
}
#endif

