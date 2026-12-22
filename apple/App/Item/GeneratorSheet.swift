import DesignKit
import SwiftUI
import VaultKit

/// Password generator (core `generatePassword`): characters (8 to 100, default 20; digits, symbols,
/// without ambiguous characters), passphrase (3 to 10 words, default 5; separator; French or
/// English) or PIN (4 to 12 digits). The word under the value reads `passwordEntropyBits`.
struct GeneratorSheet: View {
    enum Mode: String, CaseIterable, Identifiable {
        case characters, words, pin
        var id: Self { self }
        var label: String {
            switch self {
            case .characters: String(localized: "item.characters")
            case .words: String(localized: "item.passphrase")
            case .pin: String(localized: "item.pin")
            }
        }
    }

    /// `.use` fills a field of an item ("Utiliser"); `.copy` is the standalone generator opened by
    /// the "Générer un mot de passe" Control, whose value only goes to the clipboard ("Copier").
    enum Purpose {
        case use, copy
    }

    let onUse: (String) -> Void
    /// Also called on "Utiliser", with the recipe bits behind the strength word.
    var onUseWithBits: (@MainActor (String, Double) -> Void)?
    var purpose: Purpose = .use
    @Environment(\.dismiss) private var dismiss

    @State private var mode: Mode = .characters
    @State private var length = 20.0
    @State private var digits = true
    @State private var symbols = true
    @State private var avoidAmbiguous = false
    @State private var wordCount = 5.0
    @State private var separator = "-"
    @State private var french = true
    @State private var pinLength = 6.0
    @State private var generated = ""
    @State private var failed = false

    static let separators: [(String, String)] = [
        ("-", String(localized: "item.hyphen")), (".", String(localized: "item.period")),
        ("_", String(localized: "item.underscore")), (" ", String(localized: "item.space")),
        (",", String(localized: "item.comma")),
    ]

    var recipe: FfiPasswordRecipe {
        switch mode {
        case .characters:
            .characters(length: UInt32(length), digits: digits, symbols: symbols, avoidAmbiguous: avoidAmbiguous)
        case .words:
            .words(count: UInt32(wordCount), separator: separator, french: french, capitalize: false)
        case .pin:
            .pin(length: UInt32(pinLength))
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    VStack(alignment: .leading, spacing: Theme.Space.s) {
                        Text(generated.isEmpty ? " " : generated)
                            .font(.system(.title, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .accessibilityIdentifier("generator.value")
                        strength
                    }
                    Button("item.regenerate") { regenerate() }
                        .tint(.primary)
                        .accessibilityIdentifier("generator.regenerate")
                    if failed {
                        Text(VaultError.invalidInputMessage("recipe")).foregroundStyle(Theme.RX.Palette.negative.color).font(.footnote)
                    }
                }
                Section {
                    Picker("generator.mode.label", selection: $mode) {
                        ForEach(Mode.allCases) { Text($0.label).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .accessibilityLabel(Text("generator.mode.label"))
                    .accessibilityIdentifier("generator.mode")
                    switch mode {
                    case .characters:
                        stepperSlider("Longueur", value: $length, range: 8...100)
                        NamedToggle("Chiffres", isOn: $digits)
                            .accessibilityIdentifier("generator.digits")
                        NamedToggle("Symboles", isOn: $symbols)
                            .accessibilityIdentifier("generator.symbols")
                        NamedToggle("item.noLookAlikeCharacters", isOn: $avoidAmbiguous)
                            .accessibilityIdentifier("generator.noLookAlikes")
                    case .words:
                        stepperSlider("Mots", value: $wordCount, range: 3...10)
                        Picker("item.separator", selection: $separator) {
                            ForEach(Self.separators, id: \.0) { Text($0.1).tag($0.0) }
                        }
                        .accessibilityLabel(Text("item.separator"))
                        .accessibilityIdentifier("generator.separator")
                        Picker("item.language", selection: $french) {
                            Text("item.french").tag(true)
                            Text("item.english").tag(false)
                        }
                        .accessibilityLabel(Text("item.language"))
                        .accessibilityIdentifier("generator.language")
                    case .pin:
                        stepperSlider("Chiffres", value: $pinLength, range: 4...12)
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle("item.generator")
            #if os(iOS) || os(visionOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(purpose == .copy ? "Fermer" : "Annuler") { dismiss() }
                        .tint(.primary)
                        .accessibilityIdentifier("generator.cancel")
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(purpose == .copy ? "Copier" : "Utiliser") {
                        onUse(generated)
                        onUseWithBits?(generated, passwordEntropyBits(recipe: recipe))
                        dismiss()
                    }
                    .sheetConfirmStyle()
                    .disabled(generated.isEmpty)
                    .accessibilityIdentifier("generator.use")
                }
            }
            .onChange(of: recipe, initial: true) { regenerate() }
        }
        // The editor behind keeps its controls neutral: here the switches and Utiliser are accented.
        .tint(Theme.controlTint)
        .presentationDetents([.large])
        #if os(macOS)
        .frame(minWidth: 420, minHeight: 460)
        #endif
    }

    /// The core's word for the recipe, quiet unless the password is weak.
    private var strength: some View {
        let bits = passwordEntropyBits(recipe: recipe)
        let word = WeakPasswordNote.word(bits)
        return Text(verbatim: word)
            .font(.callout)
            .foregroundStyle(WeakPasswordNote.isWeak(bits)
                ? Theme.RX.Palette.warning.color : Theme.RX.Palette.textSecondary.color)
            .accessibilityLabel(Text("onboarding.passwordStrength"))
            .accessibilityValue(Text(verbatim: word))
    }

    private func stepperSlider(_ label: LocalizedStringKey, value: Binding<Double>, range: ClosedRange<Double>) -> some View {
        VStack(alignment: .leading, spacing: Theme.Space.xs) {
            HStack {
                Text(label)
                Spacer()
                Text("\(Int(value.wrappedValue))").monospacedDigit()
                    .foregroundStyle(Theme.RX.Palette.textSecondary.color)
            }
            // The slider says both.
            .accessibilityHidden(true)
            Slider(value: value, in: range, step: 1)
                .accessibilityLabel(Text(label))
                .accessibilityValue(Text("\(Int(value.wrappedValue))"))
        }
    }

    private func regenerate() {
        do {
            generated = try generatePassword(recipe: recipe)
            failed = false
        } catch {
            generated = ""
            failed = true
        }
    }
}
