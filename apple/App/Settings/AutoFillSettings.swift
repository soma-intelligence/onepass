import DesignKit
import SwiftUI
import VaultKit

/// Remplissage automatique (spec 6): provider state, "Activer Cleon" (system prompt, with the system
/// settings as fallback), verification code app, QuickType suggestions, and what the system sees.
/// The state is read again when the page appears, after the prompt, and on every return to the
/// foreground (`AppModel.scenePhaseChanged`).
struct AutoFillSettings: View {
    @Environment(AppModel.self) private var model
    @State private var requesting = false
    #if os(macOS) && !ONEPASS_APP_STORE
    /// Remplir partout, pushed by `onepass://settings/fill-anywhere` (`FillAnywhereLink`).
    @State private var showFillAnywhere = false
    #endif

    private var settings: VaultSettings { model.settings }

    var body: some View {
        // Read so the page redraws when a setting changes.
        let _ = model.settingsRevision
        Form {
            Group {
            providerSection
            SafariExtensionSection()
            #if os(macOS)
            if let bridge = model.browserBridge {
                BrowserBridgeSection(bridge: bridge)
            }
            #endif
            #if os(macOS) && !ONEPASS_APP_STORE
            if FillAnywhereHelper.isPresent {
                Section {
                    NavigationLink {
                        FillAnywhereSettings()
                    } label: {
                        Text("fillAnywhere.title")
                    }
                    .accessibilityIdentifier("autofill.fillAnywhere")
                } footer: {
                    SettingsFootnote("fillAnywhere.link.footer")
                }
            }
            #endif
            Section {
                Button("settings.verificationCodes") {
                    Task { await AutoFillStatus.openVerificationCodeSettings() }
                }
                .accessibilityIdentifier("autofill.codes")
            }
            Section {
                NamedToggle("settings.autofill.quickType", isOn: Binding(
                    get: { settings.quickTypeSuggestions },
                    set: { on in
                        model.session.setQuickTypeSuggestions(on)
                        model.settingsChanged()
                    }
                ))
                .accessibilityIdentifier("autofill.quicktype")
            } footer: {
                SettingsFootnote("settings.autofill.quickType.footer")
            }
            Section {
                NamedToggle("settings.autofill.copyCode", isOn: Binding(
                    get: { settings.copyCodeAfterFill },
                    set: { on in model.updateSettings { $0.copyCodeAfterFill = on } }
                ))
                .accessibilityIdentifier("autofill.copyCode")
            } footer: {
                #if os(macOS)
                // The extension ends right after the fill: nothing is left to clear the code.
                SettingsFootnote("settings.autofill.copyCode.footer.mac")
                #else
                SettingsFootnote("settings.autofill.copyCode.footer")
                #endif
            }
            #if os(iOS)
            // The system asks the extension for a password only on iOS (26.2 and later).
            GeneratorProfileSection()
            #endif
            Section {
                NavigationLink {
                    ForgetSiteChoices()
                } label: {
                    Text("settings.autofill.forgetSites")
                }
                .accessibilityIdentifier("autofill.forgetSites")
            }
            AutofillHistorySection()
            }
            .rxSettingsRows()
        }
        .rxSettingsSkin()
        .settingsPage("term.autofill")
        .task { await model.refreshAutoFillStatus() }
        #if os(macOS) && !ONEPASS_APP_STORE
        .navigationDestination(isPresented: $showFillAnywhere) { FillAnywhereSettings() }
        .onAppear(perform: takeFocusRequest)
        .onChange(of: model.settingsFocusRequest) { takeFocusRequest() }
        #endif
    }

    #if os(macOS) && !ONEPASS_APP_STORE
    /// `onepass://settings/fill-anywhere`: Remplir partout on top, when this build has the helper.
    private func takeFocusRequest() {
        guard model.settingsFocusRequest == FillAnywhereLink.focus else { return }
        model.settingsFocusRequest = nil
        if FillAnywhereHelper.isPresent { showFillAnywhere = true }
    }
    #endif

    @ViewBuilder private var providerSection: some View {
        let enabled = model.autofillEnabled
        Section {
            // While it is off, the button alone says so.
            if enabled == false {
                Button("app.turnOnOnepass", action: activate)
                    .disabled(requesting)
                    // UI tests read the state here too.
                    .accessibilityValue(statusValue(enabled))
                    // Opens the system settings itself when the system shows no prompt.
                    .accessibilityIdentifier("autofill.enable")
            } else {
                LabeledContent("Cleon") {
                    if enabled == true { Text("app.on") } else { ProgressView().controlSize(.small) }
                }
                // UI tests read the value: "Activé", or empty while the state is read.
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(Text("Cleon"))
                .accessibilityValue(statusValue(enabled))
                .accessibilityIdentifier("autofill.status")
            }
            if enabled == true {
                Button("settings.manageInSystemSettings") {
                    Task { await AutoFillStatus.openProviderSettings() }
                }
                .accessibilityIdentifier("autofill.systemSettings")
            }
        }
    }

    private func statusValue(_ enabled: Bool?) -> Text {
        switch enabled {
        case true?: Text("app.on")
        case false?: Text("app.off")
        case nil: Text(verbatim: "")
        }
    }

    private func activate() {
        guard !requesting else { return }
        requesting = true
        Task {
            await model.requestAutoFillActivation()
            requesting = false
        }
    }
}

/// "Oublier les choix pour un site": the sites the visible vaults remember a choice for, and on the Mac
/// the apps "Remplir partout" learned one for, each with a button that forgets it in every item (other
/// devices drop it at the next sync).
struct ForgetSiteChoices: View {
    @Environment(AppModel.self) private var model
    @State private var sites: [String]?
    @State private var forgetting: String?
    @State private var errorMessage: String?

    var body: some View {
        Form {
            Group {
            if let errorMessage {
                Section { StateNote(Text(errorMessage)) }
            }
            Section {
                switch sites {
                case nil:
                    ProgressView()
                case let sites? where sites.isEmpty:
                    Text("settings.noSiteRememberedYet")
                        .foregroundStyle(.secondary)
                case let sites?:
                    ForEach(sites, id: \.self) { site in
                        LabeledContent(Self.name(of: site)) {
                            Button("settings.forget", role: .destructive) { forgetting = site }
                                .destructiveInk()
                                .accessibilityIdentifier("autofill.forgetSites.forget")
                        }
                    }
                }
            } footer: {
                SettingsFootnote("settings.autofill.forgetSites.pageFooter")
            }
            }
            .rxSettingsRows()
        }
        .rxSettingsSkin()
        .settingsPage("settings.autofill.forgetSites.title")
        .task { await reload() }
        .confirmationDialog(
            Text("settings.autofill.forgetSites.confirm \(forgetting.map(Self.name(of:)) ?? "")"), isPresented: Binding(get: { forgetting != nil }, set: { if !$0 { forgetting = nil } }),
            titleVisibility: .visible, presenting: forgetting
        ) { site in
            Button("settings.forget", role: .destructive) { Task { await forget(site) } }
            Button("Annuler", role: .cancel) {}
        }
    }

    /// A site as it is, an app (`macapp://<bundle id>`) by its name.
    private static func name(of site: String) -> String {
        #if os(macOS) && !ONEPASS_APP_STORE
        let scheme = "macapp://"
        if site.hasPrefix(scheme) { return FillAnywhereHelper.appName(String(site.dropFirst(scheme.count))) }
        #endif
        return site
    }

    private func reload() async {
        do {
            sites = try await model.session.knownUsageSites()
            errorMessage = nil
        } catch {
            sites = []
            errorMessage = VaultError(error).localizedMessage
        }
    }

    private func forget(_ site: String) async {
        forgetting = nil
        do {
            try await model.session.forgetSiteUsage(site: site)
            await reload()
        } catch {
            // Never shown as done: some vaults may still remember the site.
            let message = VaultError(error).localizedMessage
            await reload()
            errorMessage = message
        }
    }
}


/// "Apprendre de mes choix": the device-local autofill history that ranks first the login chosen
/// before on a site, per browser and browser profile. On by default (it never leaves the device);
/// off erases it. "Effacer l'historique" erases it and keeps learning.
struct AutofillHistorySection: View {
    @Environment(AppModel.self) private var model
    @State private var enabled: Bool?
    @State private var count: Int?
    @State private var confirmClear = false
    @State private var errorMessage: String?

    var body: some View {
        Section {
            NamedToggle("settings.autofill.history", isOn: Binding(
                get: { enabled ?? false },
                set: { on in Task { await set(on) } }
            ))
            .disabled(enabled == nil)
            .accessibilityIdentifier("autofill.history")
            if enabled == true {
                Button("settings.autofill.history.clear", role: .destructive) {
                    confirmClear = true
                }
                .destructiveInk()
                .disabled((count ?? 0) == 0)
                .accessibilityIdentifier("autofill.history.clear")
            }
            if let errorMessage {
                StateNote(Text(errorMessage))
            }
        } footer: {
            SettingsFootnote("settings.autofill.history.footer")
        }
        .task { await reload() }
        .confirmationDialog(
            "settings.autofill.history.clear.confirm", isPresented: $confirmClear, titleVisibility: .visible
        ) {
            Button("settings.autofill.history.clear", role: .destructive) { Task { await clear() } }
            Button("Annuler", role: .cancel) {}
        }
    }

    private func reload() async {
        do {
            enabled = try await model.session.autofillHistoryEnabled()
            count = try await model.session.autofillHistoryCount()
            errorMessage = nil
        } catch {
            errorMessage = VaultError(error).localizedMessage
        }
    }

    private func set(_ on: Bool) async {
        do {
            try await model.session.setAutofillHistoryEnabled(on)
        } catch {
            errorMessage = VaultError(error).localizedMessage
        }
        await reload()
    }

    private func clear() async {
        do {
            try await model.session.clearAutofillHistory()
        } catch {
            errorMessage = VaultError(error).localizedMessage
        }
        await reload()
    }
}
