import DesignKit
import SwiftUI
import VaultKit

/// "Rotation" in an API credential's detail (OP-26, spec 2026-11-29-key-rotation-design.md): the
/// rule (provider, interval), the last and next rotation, "Renouveler maintenant" and the replaced
/// versions. No value is ever shown here: a new key the user created goes in through a secure
/// field, nothing comes back out. Without a rule, an API credential gets "Configurer la rotation";
/// other item types show the card only once a rule exists (set from the CLI).
struct SecretRotationSection: View {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.openURL) private var openURL

    let item: FfiItem
    /// Rules and rotations can be changed (not in Supprimés récemment, not in a read-only window).
    let editable: Bool
    /// Reads the item again after a write (its fields changed).
    let changed: () async -> Void
    let toast: (String) -> Void

    @State private var info: (itemID: String, value: FfiRotationInfo?)?
    @State private var loadFailed = false
    @State private var editing = false
    @State private var askValue = false
    @State private var confirmRotate = false
    @State private var confirmRevoked: FfiRotationPrevious?
    @State private var working = false
    @State private var showHistory = false

    private var session: VaultSession { model.session }
    private var current: FfiRotationInfo? { info?.itemID == item.id ? info?.value : nil }
    private var loaded: Bool { info?.itemID == item.id }

    var body: some View {
        Group {
            if let rotation = current {
                card { ruled(rotation) }
            } else if loadFailed {
                card {
                    Text("rotation.loadFailed")
                        .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                        .editorRowPadding()
                    if editable {
                        CardDivider()
                        Button { Task { await load() } } label: { Text("rotation.retry").cardRowTarget() }
                            .buttonStyle(.borderless)
                    }
                }
            } else if loaded, item.itemType == .apiCredential, editable {
                // The row names the feature: no title above it.
                EditorCard { setUpRow }.accessibilityIdentifier("item.rotation")
            }
        }
        .task(id: LoadKey(id: item.id, updatedAt: item.updatedAt)) { await load() }
        .sheet(isPresented: $editing) {
            SecretRotationPolicySheet(item: item, current: current?.policy) { policy in
                await save(policy)
            }
        }
        .sheet(isPresented: $askValue) {
            if let rotation = current {
                SecretRotationValueSheet(item: item, info: rotation) { value in
                    await rotate(newValue: value)
                }
            }
        }
        .confirmationDialog("rotation.confirm.title", isPresented: $confirmRotate, titleVisibility: .visible) {
            Button("rotation.rotateNow") { Task { await rotate(newValue: nil) } }
                .accessibilityIdentifier("rotation.confirm")
            Button("Annuler", role: .cancel) {}
        } message: {
            Text(confirmMessage)
        }
        .confirmationDialog(
            "rotation.revoked.title",
            isPresented: Binding(get: { confirmRevoked != nil }, set: { if !$0 { confirmRevoked = nil } }),
            titleVisibility: .visible
        ) {
            Button("rotation.revoked.confirm", role: .destructive) {
                if let previous = confirmRevoked { Task { await revoked(previous) } }
            }
            Button("Annuler", role: .cancel) {}
        } message: {
            Text("rotation.revoked.message")
        }
    }

    // MARK: - Card

    private func card<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            CardTitle("rotation.header")
            EditorCard { content() }
        }
        .accessibilityIdentifier("item.rotation")
    }

    private var setUpRow: some View {
        Button {
            editing = true
        } label: {
            HStack(spacing: Theme.Space.m) {
                Text("rotation.setUp")
                Spacer(minLength: Theme.Space.s)
                Image(systemName: "chevron.right")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                    .accessibilityHidden(true)
            }
            .cardRowTarget()
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("rotation.setUp")
    }

    @ViewBuilder private func ruled(_ rotation: FfiRotationInfo) -> some View {
        row(title: Text(SecretRotationText.provider(rotation.policy.provider)),
            value: Text(rotation.automatic ? "rotation.mode.automatic" : "rotation.mode.assisted"))
        CardDivider()
        row(title: Text("rotation.last"),
            value: rotation.lastRotated.flatMap(SecretRotationText.day).map(Text.init(verbatim:))
                ?? Text("rotation.never"))
        if let next = rotation.nextDue, let text = SecretRotationText.day(next) {
            CardDivider()
            row(title: Text("rotation.next"), value: Text(verbatim: text), late: rotation.due)
        }
        if let expires = rotation.expiresOn, let text = SecretRotationText.day(expires) {
            CardDivider()
            row(title: Text("rotation.expires"), value: Text(verbatim: text))
        }
        if let code = rotation.status.failureCode {
            CardDivider()
            notice(symbol: "exclamationmark.triangle.fill", tint: Theme.RX.Palette.negative.color,
                   text: SecretRotationText.failure(code))
                .accessibilityIdentifier("rotation.failed")
        }
        if !rotation.missingParams.isEmpty {
            CardDivider()
            notice(symbol: "exclamationmark.circle", tint: Theme.RX.Palette.warning.color,
                   text: String(localized: "rotation.missingParams \(rotation.missingParams.joined(separator: ", "))"))
        }
        if rotation.status == .manualRevoke {
            CardDivider()
            notice(symbol: "hand.raised", tint: Theme.RX.Palette.warning.color, text: String(localized: "rotation.manualRevoke"))
        }
        if !rotation.history.isEmpty {
            CardDivider()
            historyToggle(rotation.history.count)
            if showHistory {
                ForEach(rotation.history.reversed(), id: \.index) { previous in
                    CardDivider()
                    historyRow(previous, console: rotation.consoleUrl)
                }
            }
        }
        if editable {
            CardDivider()
            HStack(spacing: Theme.Space.m) {
                Button {
                    if rotation.automatic { confirmRotate = true } else { askValue = true }
                } label: {
                    Group {
                        if working {
                            ProgressView().controlSize(.small)
                        } else {
                            Text("rotation.rotateNow")
                        }
                    }
                    .editorTapTarget()
                }
                .disabled(working || !rotation.missingParams.isEmpty)
                .accessibilityIdentifier("rotation.rotateNow")
                Spacer(minLength: Theme.Space.s)
                Button { editing = true } label: { Text("rotation.editRule").editorTapTarget() }
                    .disabled(working)
                    .accessibilityIdentifier("rotation.editRule")
            }
            .buttonStyle(.borderless)
            .foregroundStyle(Theme.RX.Palette.textPrimary.color)
            .padding(.horizontal, Theme.Space.l)
            .padding(.vertical, Theme.Space.xxs)
        }
    }

    private func row(title: Text, value: Text, late: Bool = false) -> some View {
        HStack(spacing: Theme.Space.m) {
            title
            Spacer(minLength: Theme.Space.s)
            HStack(spacing: Theme.Space.xs) {
                // Red alone would not say it to everyone.
                if late { Image(systemName: "exclamationmark.triangle.fill") }
                value.multilineTextAlignment(.trailing)
            }
            .foregroundStyle(late ? Theme.RX.Palette.negative.color : Theme.RX.Palette.textSecondary.color)
        }
        .editorRowPadding()
        .accessibilityElement(children: .combine)
    }

    private func notice(symbol name: String, tint: Color, text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.Space.m) {
            Image(systemName: name)
                .foregroundStyle(tint)
                .frame(width: 20)
                .accessibilityHidden(true)
            Text(verbatim: text)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .editorRowPadding()
        .accessibilityElement(children: .combine)
    }

    private func historyToggle(_ count: Int) -> some View {
        Button {
            withAnimation(FoldMotion.animation(reduceMotion: reduceMotion)) { showHistory.toggle() }
        } label: {
            HStack(spacing: Theme.Space.m) {
                Text("rotation.history \(count)")
                Spacer(minLength: Theme.Space.s)
                Image(systemName: "chevron.right")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                    .accessibilityHidden(true)
                    .rotationEffect(.degrees(showHistory ? 90 : 0))
            }
            .cardRowTarget()
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("rotation.history")
        .accessibilityValue(showHistory ? Text("item.expanded") : Text("item.collapsed"))
    }

    private func historyRow(_ previous: FfiRotationPrevious, console: String?) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.Space.m) {
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                Text(verbatim: SecretRotationText.replaced(previous))
                Text(verbatim: SecretRotationText.revocation(previous))
                    .font(.footnote)
                    .foregroundStyle(previous.revocation == .manual
                        ? Theme.RX.Palette.warning.color : Theme.RX.Palette.textSecondary.color)
            }
            Spacer(minLength: Theme.Space.s)
            if editable, previous.revocation == .manual {
                VStack(alignment: .trailing, spacing: 0) {
                    if let console, let url = URL(string: console) {
                        Button { openURL(url) } label: { Text("rotation.openConsole").editorTapTarget() }
                    }
                    Button { confirmRevoked = previous } label: { Text("rotation.revoked.button").editorTapTarget() }
                        .accessibilityIdentifier("rotation.revoked.\(previous.index)")
                }
                .buttonStyle(.borderless)
                .foregroundStyle(Theme.RX.Palette.textPrimary.color)
                .font(.callout)
            }
        }
        .editorRowPadding()
        .accessibilityElement(children: .contain)
    }

    private var confirmMessage: String {
        guard let rotation = current else { return "" }
        let provider = SecretRotationText.provider(rotation.policy.provider)
        return rotation.policy.graceDays == 0
            ? String(localized: "rotation.confirm.now \(provider)")
            : String(localized: "rotation.confirm.grace \(provider) \(String(localized: "rotation.days \(Int(rotation.policy.graceDays))"))")
    }

    // MARK: - Actions

    private func load() async {
        do {
            let value = try await session.secretRotationInfo(vaultID: item.vaultId, itemID: item.id)
            info = (item.id, value)
            loadFailed = false
        } catch {
            info = nil
            loadFailed = true
        }
    }

    private func save(_ policy: FfiRotationPolicy?) async -> Bool {
        do {
            try await session.setSecretRotationPolicy(vaultID: item.vaultId, itemID: item.id, policy: policy)
            await changed()
            await load()
            // A first rule is when the reminders start to matter: ask for notifications then.
            model.rescheduleSecretRotationReminders(askPermission: policy != nil)
            return true
        } catch {
            toast(VaultError(error).localizedMessage)
            return false
        }
    }

    private func rotate(newValue: String?) async -> Bool {
        working = true
        defer { working = false }
        do {
            let result = try await session.rotateSecret(vaultID: item.vaultId, itemID: item.id, newValue: newValue)
            await changed()
            await load()
            model.rescheduleSecretRotationReminders()
            if result.ok {
                toast(SecretRotationText.done(result))
            } else {
                toast(SecretRotationText.failure(result.errorCode))
            }
            return result.ok
        } catch {
            toast(VaultError(error).localizedMessage)
            return false
        }
    }

    private func revoked(_ previous: FfiRotationPrevious) async {
        do {
            try await session.confirmSecretRevoked(vaultID: item.vaultId, itemID: item.id, index: previous.index)
            await changed()
            await load()
        } catch {
            toast(VaultError(error).localizedMessage)
        }
    }

    private struct LoadKey: Equatable {
        let id: String
        let updatedAt: Int64
    }
}

/// The rule editor: provider, admin item, field, interval, warning, grace period and the
/// provider's parameters (never a secret: those live in the admin item).
struct SecretRotationPolicySheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    let item: FfiItem
    let current: FfiRotationPolicy?
    /// Saves the rule (nil removes it); true when it was saved.
    let save: (FfiRotationPolicy?) async -> Bool

    @State private var provider: FfiRotationProvider = .manual
    @State private var adminID: String = ""
    @State private var field: String = "key"
    @State private var interval: Int = 90
    @State private var warn: Int = 14
    @State private var grace: Int = 7
    @State private var keyID: String = ""
    @State private var params: [String: String] = [:]
    @State private var saving = false
    @State private var confirmRemove = false

    private static let intervals = [0, 30, 60, 90, 180, 365]
    private var providers: [FfiRotationProviderInfo] { secretRotationProviders() }
    private var info: FfiRotationProviderInfo? { providers.first { $0.provider == provider } }

    /// API credentials of the account that can hold the provider's admin key.
    private var adminCandidates: [FfiItemSummary] {
        model.session.summaries
            .filter { $0.itemType == .apiCredential && $0.trashedAt == nil }
            .filter { $0.id != item.id || provider == .azure }
            .sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
    }

    /// Secret fields of the item, the ones a rule can rotate.
    private var secretFields: [FfiField] {
        item.sections.filter { !ItemDraft.isRotationSection($0.id) }.flatMap(\.fields)
            .filter { $0.kind == .concealed || $0.kind == .password }
    }

    private var needsAdmin: Bool { provider == .openAi || provider == .azure || provider == .githubApp }

    private var canSave: Bool {
        !field.isEmpty && (!needsAdmin || !adminID.isEmpty) && !saving
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Picker("rotation.provider", selection: $provider) {
                        ForEach(providers, id: \.id) { p in
                            Text(SecretRotationText.provider(p.provider)).tag(p.provider)
                        }
                    }
                    .accessibilityLabel(Text("rotation.provider"))
                    .accessibilityIdentifier("rotation.provider")
                } footer: {
                    SettingsFootnote(Text(verbatim: SecretRotationText.providerHelp(provider)))
                }
                if needsAdmin {
                    Section {
                        Picker("rotation.admin", selection: $adminID) {
                            Text("rotation.admin.none").tag("")
                            ForEach(adminCandidates, id: \.id) { s in
                                Text(verbatim: s.id == item.id ? String(localized: "rotation.admin.self") : s.title)
                                    .tag(s.id)
                            }
                        }
                        .accessibilityLabel(Text("rotation.admin"))
                        .accessibilityIdentifier("rotation.admin")
                    } footer: {
                        SettingsFootnote("rotation.admin.help")
                    }
                }
                if let required = info?.requiredParams, !required.isEmpty {
                    Section {
                        ForEach(required, id: \.self) { name in
                            TextField(text: binding(name), prompt: Text(verbatim: name).inkPrompt) {
                                Text(verbatim: SecretRotationText.param(name))
                            }
                            .accessibilityLabel(Text(verbatim: SecretRotationText.param(name)))
                            .autocorrectionDisabled()
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                        }
                    } header: {
                        SettingsHeader("rotation.params")
                    }
                }
                Section {
                    Picker("rotation.field", selection: $field) {
                        ForEach(secretFields, id: \.id) { f in
                            Text(verbatim: f.displayLabel(itemType: item.itemType)).tag(f.id)
                        }
                    }
                    .accessibilityLabel(Text("rotation.field"))
                    .accessibilityIdentifier("rotation.field")
                    Picker("rotation.interval", selection: $interval) {
                        ForEach(Self.intervals, id: \.self) { days in
                            if days == 0 {
                                Text("rotation.interval.onDemand").tag(0)
                            } else {
                                Text("rotation.days \(days)").tag(days)
                            }
                        }
                    }
                    .accessibilityLabel(Text("rotation.interval"))
                    .accessibilityIdentifier("rotation.interval")
                    Stepper(value: $warn, in: 1...90) {
                        LabeledContent("rotation.warn") { Text("rotation.days \(warn)") }
                    }
                    .accessibilityLabel(Text("rotation.warn"))
                    .accessibilityValue(Text("rotation.days \(warn)"))
                    Stepper(value: $grace, in: 0...30) {
                        LabeledContent("rotation.grace") {
                            grace == 0 ? Text("rotation.grace.none") : Text("rotation.days \(grace)")
                        }
                    }
                    .accessibilityLabel(Text("rotation.grace"))
                    .accessibilityValue(grace == 0 ? Text("rotation.grace.none") : Text("rotation.days \(grace)"))
                } footer: {
                    SettingsFootnote("rotation.grace.help")
                }
                Section {
                    TextField("rotation.keyID", text: $keyID, prompt: Text("rotation.keyID.prompt").inkPrompt)
                        .accessibilityLabel(Text("rotation.keyID"))
                        .autocorrectionDisabled()
                } footer: {
                    SettingsFootnote("rotation.keyID.help")
                }
                if current != nil {
                    Section {
                        Button("rotation.remove", role: .destructive) { confirmRemove = true }
                            .accessibilityIdentifier("rotation.remove")
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle("rotation.rule")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Annuler") { dismiss() }.tint(.primary)
                }
                ToolbarItem(placement: .confirmationAction) {
                    if saving {
                        ProgressView().controlSize(.small)
                    } else {
                        Button("Enregistrer") { Task { await commit() } }
                            .sheetConfirmStyle()
                            .disabled(!canSave)
                            .accessibilityIdentifier("rotation.save")
                    }
                }
            }
            .confirmationDialog("rotation.remove.title", isPresented: $confirmRemove, titleVisibility: .visible) {
                Button("rotation.remove", role: .destructive) {
                    Task {
                        saving = true
                        if await save(nil) { dismiss() }
                        saving = false
                    }
                }
                Button("Annuler", role: .cancel) {}
            } message: {
                Text("rotation.remove.message")
            }
        }
        #if os(macOS)
        .frame(minWidth: 440, minHeight: 520)
        #endif
        .onAppear(perform: fill)
        .onChange(of: provider) { _, new in
            if current == nil, let def = providers.first(where: { $0.provider == new })?.defaultField,
                secretFields.contains(where: { $0.id == def })
            {
                field = def
            }
        }
    }

    private func binding(_ name: String) -> Binding<String> {
        Binding(get: { params[name] ?? "" }, set: { params[name] = $0 })
    }

    private func fill() {
        if let p = current {
            provider = p.provider
            adminID = p.adminItemId ?? ""
            field = p.field
            interval = Int(p.intervalDays ?? 0)
            warn = Int(p.warnDays)
            grace = Int(p.graceDays)
            keyID = p.keyId ?? ""
            params = Dictionary(p.params.map { ($0.name, $0.value) }, uniquingKeysWith: { a, _ in a })
        } else {
            interval = Int(item.rotateEveryDays ?? 90)
            if !secretFields.contains(where: { $0.id == field }), let first = secretFields.first { field = first.id }
        }
    }

    private func commit() async {
        saving = true
        defer { saving = false }
        let policy = FfiRotationPolicy(
            provider: provider,
            adminItemId: needsAdmin && !adminID.isEmpty ? adminID : nil,
            field: field,
            intervalDays: interval > 0 ? UInt16(interval) : nil,
            warnDays: UInt16(warn),
            graceDays: UInt16(grace),
            keyId: keyID.trimmingCharacters(in: .whitespaces).isEmpty ? nil : keyID,
            params: params.sorted { $0.key < $1.key }.map { FfiRotationParam(name: $0.key, value: $0.value) })
        if await save(policy) { dismiss() }
    }
}

/// "Renouveler maintenant" for an assisted provider: the user creates the new key at the provider,
/// pastes it here, Cleon checks it and keeps the old one for the grace period.
struct SecretRotationValueSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL

    let item: FfiItem
    let info: FfiRotationInfo
    /// Rotates with the pasted value; true when it worked.
    let rotate: (String) async -> Bool

    @State private var value = ""
    @State private var working = false
    @FocusState private var focused: Bool

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text(verbatim: SecretRotationText.assistedSteps(info.policy.provider))
                        .font(.subheadline)
                        .fixedSize(horizontal: false, vertical: true)
                    if let console = info.consoleUrl, let url = URL(string: console) {
                        Button("rotation.openConsole") { openURL(url) }
                    }
                }
                Section {
                    SecureField(ink: "rotation.newValue", text: $value)
                        .focused($focused)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .accessibilityLabel(Text("rotation.newValue"))
                        .accessibilityIdentifier("rotation.newValue")
                } footer: {
                    SettingsFootnote("rotation.newValue.help")
                }
            }
            .formStyle(.grouped)
            .navigationTitle("rotation.rotateNow")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Annuler") { dismiss() }.tint(.primary)
                }
                ToolbarItem(placement: .confirmationAction) {
                    if working {
                        ProgressView().controlSize(.small)
                    } else {
                        Button("rotation.replace") {
                            Task {
                                working = true
                                let ok = await rotate(value.trimmingCharacters(in: .whitespacesAndNewlines))
                                working = false
                                if ok { value = ""; dismiss() }
                            }
                        }
                        .sheetConfirmStyle()
                        .disabled(value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        .accessibilityIdentifier("rotation.replace")
                    }
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 420, minHeight: 360)
        #endif
        .onAppear { focused = true }
        // The pasted key never outlives the sheet.
        .onDisappear { value = "" }
    }
}

/// Texts of the rotation card, in the app's language.
enum SecretRotationText {
    static func provider(_ p: FfiRotationProvider) -> String {
        switch p {
        case .githubPat: String(localized: "rotation.provider.githubPat")
        case .githubApp: String(localized: "rotation.provider.githubApp")
        case .openAi: String(localized: "rotation.provider.openai")
        case .stripe: String(localized: "rotation.provider.stripe")
        case .azure: String(localized: "rotation.provider.azure")
        case .manual: String(localized: "rotation.provider.manual")
        }
    }

    static func providerHelp(_ p: FfiRotationProvider) -> String {
        switch p {
        case .githubPat: String(localized: "rotation.provider.githubPat.help")
        case .githubApp: String(localized: "rotation.provider.githubApp.help")
        case .openAi: String(localized: "rotation.provider.openai.help")
        case .stripe: String(localized: "rotation.provider.stripe.help")
        case .azure: String(localized: "rotation.provider.azure.help")
        case .manual: String(localized: "rotation.provider.manual.help")
        }
    }

    static func assistedSteps(_ p: FfiRotationProvider) -> String {
        String(localized: "rotation.assisted.steps \(provider(p))")
    }

    static func param(_ name: String) -> String {
        switch name {
        case "project_id": String(localized: "rotation.param.projectId")
        case "tenant_id": String(localized: "rotation.param.tenantId")
        case "app_object_id": String(localized: "rotation.param.appObjectId")
        case "installation_id": String(localized: "rotation.param.installationId")
        case "verify_url": String(localized: "rotation.param.verifyUrl")
        default: name
        }
    }

    static func day(_ d: FfiDate) -> String? {
        var calendar = Calendar.current
        calendar.timeZone = .current
        return d.date(in: calendar)?.formatted(date: .abbreviated, time: .omitted)
    }

    static func replaced(_ p: FfiRotationPrevious) -> String {
        String(localized: "rotation.replacedOn \(day(p.replacedOn) ?? "")")
    }

    static func revocation(_ p: FfiRotationPrevious) -> String {
        switch p.revocation {
        case .pending: String(localized: "rotation.revokeAfter \(day(p.revokeAfter) ?? "")")
        case .revoked: String(localized: "rotation.revocation.revoked")
        case .manual: String(localized: "rotation.revocation.manual")
        }
    }

    static func done(_ r: FfiRotationResult) -> String {
        switch r.oldKey {
        case .deferred:
            String(localized: "rotation.done.deferred \(r.oldKeyUntil.flatMap(day) ?? "")")
        case .manual: String(localized: "rotation.done.manual")
        case .revokeFailed: String(localized: "rotation.done.revokeFailed")
        case .revoked, .none: String(localized: "rotation.done")
        }
    }

    /// A failure code as a sentence. Codes are stable (`RotationError::code` in the core).
    static func failure(_ code: String) -> String {
        if code == "verify_failed" { return String(localized: "rotation.error.verify") }
        if code == "needs_value" || code == "param_new_value" { return String(localized: "rotation.error.value") }
        if code.hasPrefix("admin_") { return String(localized: "rotation.error.admin") }
        if code.hasPrefix("param_") { return String(localized: "rotation.error.param") }
        if code == "rollback_failed" { return String(localized: "rotation.error.rollback") }
        if code == "save_failed" { return String(localized: "rotation.error.save") }
        if code.hasSuffix("_offline") || code.hasSuffix("_unreachable") || code.hasSuffix("_tls") {
            return String(localized: "rotation.error.network")
        }
        if code.contains("_http_401") || code.contains("_http_403") { return String(localized: "rotation.error.denied") }
        return String(localized: "rotation.error.other \(code)")
    }
}
