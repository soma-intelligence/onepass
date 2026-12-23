#if os(iOS)
import DesignKit
import SwiftUI
import UniformTypeIdentifiers
import VaultKit

/// The symbol that leads a step of the "Étapes" card, bare, in a square of `size`.
struct PersonalTile: View {
    let symbol: String
    var size: CGFloat = 36

    var body: some View {
        Image(systemName: symbol)
            .font(.body.weight(.semibold))
            .foregroundStyle(.secondaryInk)
            .frame(minWidth: size, minHeight: size)
            .accessibilityHidden(true)
    }
}

// MARK: - Prénom

/// The first name: on the profile, the Emergency Kit and the letter.
struct NameStep: View {
    @Bindable var model: OnboardingModel
    @FocusState private var focused: Bool

    var body: some View {
        StepTitle(title: "onboarding.v2.name.title", subtitle: nil)
        TextField(text: Bindable(model.personal).answers.name, prompt: Text("Camille").inkPrompt) {
            Text("onboarding.v2.name.title")
        }
        .textContentType(.givenName)
        .textInputAutocapitalization(.words)
        .autocorrectionDisabled()
        .submitLabel(.next)
        .focused($focused)
        .onSubmit { Task { await model.primary() } }
        .onboardingFieldFrame(edge: nil)
        .accessibilityIdentifier("onboarding.v2.name")
        .onAppear { focused = true }
    }
}

// MARK: - Questions

/// What matters, the other devices, who shares. Only answers that change "Étapes" are offered: the
/// app finds the rest by itself (reused passwords, leaks, this device).
struct QuestionStep: View {
    @Bindable var model: OnboardingModel

    private struct Option: Identifiable {
        let id: String
        let label: LocalizedStringResource
    }

    var body: some View {
        StepTitle(title: title, subtitle: nil)
        OnboardingRows {
            ForEach(options) { option in
                OnboardingChoiceRow(title: Text(option.label), on: isOn(option.id)) { toggle(option.id) }
                    .accessibilityIdentifier("onboarding.v2.option.\(option.id)")
            }
        }
    }

    private var title: LocalizedStringResource {
        switch model.step {
        case .askGoals: "onboarding.v2.q.goals"
        case .askDevices: "onboarding.v2.q.devices"
        default: "onboarding.v2.q.people"
        }
    }

    private var options: [Option] {
        switch model.step {
        case .askGoals: [
            Option(id: "remember", label: "onboarding.v2.goal.remember"),
            Option(id: "codes", label: "onboarding.v2.goal.codes"),
            Option(id: "travel", label: "onboarding.v2.goal.travel"),
        ]
        case .askDevices: [
            Option(id: "mac", label: "onboarding.v2.device.mac"),
            Option(id: "watch", label: "onboarding.v2.device.watch"),
        ]
        default: [
            Option(id: "solo", label: "onboarding.v2.people.solo"),
            Option(id: "couple", label: "onboarding.v2.people.couple"),
            Option(id: "family", label: "onboarding.v2.people.family"),
            Option(id: "team", label: "onboarding.v2.people.team"),
        ]
        }
    }

    private func isOn(_ id: String) -> Bool {
        let a = model.personal.answers
        switch model.step {
        case .askGoals: return a.goals.contains { $0.rawValue == id }
        case .askDevices: return a.devices.contains { $0.rawValue == id }
        default: return a.people.contains { $0.rawValue == id }
        }
    }

    private func toggle(_ id: String) {
        switch model.step {
        case .askGoals: if let v = OnboardingAnswers.Goal(rawValue: id) { model.personal.answers.toggle(v) }
        case .askDevices: if let v = OnboardingAnswers.Device(rawValue: id) { model.personal.answers.toggle(v) }
        default: if let v = OnboardingAnswers.People(rawValue: id) { model.personal.answers.toggle(v) }
        }
    }
}

// MARK: - Import

/// Where the passwords are, before the vault: "Importer" opens the export of the source picked
/// (Credential Exchange arrives through the system, a file through the picker), its items are
/// counted, then comes the master password. Nothing to export: "Continuer".
struct ImportItemsStep: View {
    @Bindable var model: OnboardingModel

    private var personal: PersonalizeState { model.personal }

    var body: some View {
        content
            .fileImporter(
                isPresented: Bindable(model.personal).picking,
                allowedContentTypes: [.commaSeparatedText, .json, .zip, .data, .xml],
                allowsMultipleSelection: false
            ) { result in
                if case .success(let urls) = result, let url = urls.first {
                    Task { await personal.read(url) }
                }
            }
            #if DEBUG
            .onChange(of: personal.picking) { _, picking in
                // Demo data: the fictional export is read without the picker.
                guard picking, personal.selectedSource?.id == OnboardingDemoExport.source.id else { return }
                personal.picking = false
                Task { await personal.readDemoExport() }
            }
            #endif
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: Theme.Space.xl) {
            if personal.hasImport {
                StepTitle(
                    title: Text("onboarding.v2.import.items \(personal.itemCount)"),
                    subtitle: personal.selectedSource.map { Text(verbatim: $0.name) })
                    .accessibilityIdentifier("onboarding.v2.import.count")
            } else {
                StepTitle(title: "onboarding.v2.import.title", subtitle: nil)
                sources
                if let source = personal.selectedSource, !source.hint.isEmpty {
                    Text(verbatim: source.hint)
                        .font(.footnote)
                        .foregroundStyle(.secondaryInk)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if personal.importPhase == .reading {
                    ProgressView().frame(maxWidth: .infinity)
                }
                if case .failed(let message) = personal.importPhase {
                    Label(message, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(Theme.RX.Palette.negative.color)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("onboarding.v2.import.error")
                }
            }
        }
    }

    private var sources: some View {
        OnboardingRows {
            ForEach(personal.sources()) { source in
                OnboardingChoiceRow(
                    title: Text(verbatim: source.name), on: personal.selectedSource?.id == source.id, radio: true
                ) { personal.choose(source) }
                    .accessibilityIdentifier("onboarding.v2.source.\(source.id)")
            }
            OnboardingChoiceRow(title: Text("onboarding.v2.source.hand"), on: personal.startsByHand, radio: true) {
                personal.chooseByHand()
            }
            .accessibilityIdentifier("onboarding.v2.source.hand")
        }
        .disabled(personal.importPhase == .reading)
    }
}

// MARK: - Coffre créé

/// The vault exists: what the import brought, where the vault and its key are, then Face ID (Touch
/// ID) and AutoFill, each with its "Activer" (the classic flow's last screen).
struct VaultReadyStep: View {
    let model: OnboardingModel

    var body: some View {
        StepTitle(
            title: Text("onboarding.v2.vault.created"),
            subtitle: model.personal.importedCount > 0
                ? Text("onboarding.v2.import.items \(model.personal.importedCount)") : nil)
            .accessibilityIdentifier("onboarding.v2.vault.created")
        OnboardingRows {
            if let place = model.vaultPlace {
                OnboardingFactRow(title: Text("onboarding.done.vault"), value: Text(verbatim: place))
            }
            if model.kitBackedUpInICloud {
                OnboardingFactRow(title: Text("Secret Key"), value: Text("onboarding.v2.vault.iCloudKeychain"))
                // Its step is skipped (`leaveVaultReady`): without this line the kit is never named.
                OnboardingFactRow(title: Text(verbatim: "Emergency Kit"), value: Text("onboarding.done.kitLater"))
            }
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
    }
}
#endif
