import DesignKit
import SwiftUI
import UniformTypeIdentifiers
import VaultKit

/// A password manager or browser an export can come from, with the core formats it writes (the
/// first one is used when the content does not say which) and where its export lives.
struct ImportSource: Identifiable, Hashable {
    let id: String
    let name: String
    let formats: [String]
    let hint: String

    /// "Détecter automatiquement": the format comes from the content alone.
    static let automatic = ImportSource(
        id: "auto", name: String(localized: "settings.detectAutomatically"), formats: [],
        hint: String(localized: "settings.onepassRecognizesFormatFrom"))

    static let all: [ImportSource] = [
        ImportSource(
            id: "apple", name: String(localized: "settings.applePasswords"), formats: ["safari-csv"],
            hint: String(localized: "settings.passwordsAppFileExport")),
        ImportSource(
            id: "safari", name: "Safari", formats: ["safari-csv"],
            hint: String(localized: "settings.fileExportBrowsingData")),
        ImportSource(
            id: "1password", name: "1Password", formats: ["1pux", "1password-csv"],
            hint: String(localized: "settings.fileExportThen1pux")),
        ImportSource(
            id: "bitwarden", name: "Bitwarden", formats: ["bitwarden-json", "bitwarden-csv"],
            hint: String(localized: "settings.toolsExportVaultAs")),
        ImportSource(
            id: "nordpass", name: "NordPass", formats: ["nordpass-csv"],
            hint: String(localized: "settings.settingsImportAndExport")),
        ImportSource(
            id: "dashlane", name: "Dashlane", formats: ["dashlane-zip", "dashlane-csv"],
            hint: String(localized: "settings.settingsExportDataCsv")),
        ImportSource(
            id: "lastpass", name: "LastPass", formats: ["lastpass-csv"],
            hint: String(localized: "settings.advancedOptionsExportLastpass")),
        ImportSource(
            id: "protonpass", name: "Proton Pass", formats: ["protonpass-csv"],
            hint: String(localized: "settings.settingsExportAsCsv")),
        ImportSource(
            id: "keeper", name: "Keeper", formats: ["keeper-csv"],
            hint: String(localized: "settings.settingsExportCsvFile")),
        ImportSource(
            id: "enpass", name: "Enpass", formats: ["enpass-json"],
            hint: String(localized: "settings.fileExportAsJson")),
        ImportSource(
            id: "roboform", name: "RoboForm", formats: ["roboform-csv"],
            hint: String(localized: "settings.optionsExportLoginsAnd")),
        ImportSource(
            id: "keepass", name: "KeePass, KeePassXC", formats: ["keepass-xml"],
            hint: String(localized: "settings.fileExportAsKeepass")),
        ImportSource(
            id: "chrome", name: "Google Chrome", formats: ["chrome-csv"],
            hint: String(localized: "settings.googlePasswordManagerSettings")),
        ImportSource(
            id: "edge", name: "Microsoft Edge", formats: ["chrome-csv"],
            hint: String(localized: "settings.settingsPasswordsExportPasswords")),
        ImportSource(
            id: "brave", name: "Brave", formats: ["chrome-csv"],
            hint: String(localized: "settings.bravePasswordManagerSettings")),
        ImportSource(
            id: "opera", name: "Opera", formats: ["chrome-csv"],
            hint: String(localized: "settings.settingsPasswordsExportPasswords2")),
        ImportSource(
            id: "arc", name: "Arc", formats: ["chrome-csv"],
            hint: String(localized: "settings.arcPasswordManagerSettings")),
        ImportSource(
            id: "vivaldi", name: "Vivaldi", formats: ["chrome-csv"],
            hint: String(localized: "settings.settingsPrivacyPasswordsExport")),
        ImportSource(
            id: "firefox", name: "Firefox", formats: ["firefox-csv"],
            hint: String(localized: "settings.aboutLoginsExportLogins")),
        ImportSource(
            id: "cxf", name: String(localized: "settings.otherPasswordManagerCredential"), formats: ["cxf"],
            hint: String(localized: "settings.jsonFileInCredential")),
        ImportSource(
            id: "otpauth", name: String(localized: "Codes à usage unique"), formats: ["otpauth"],
            hint: String(localized: "settings.otpauthLinksGoogleAuthenticator")),
        ImportSource(
            id: "wifi", name: String(localized: "settings.wiFiNetworksQr"), formats: ["wifi-qr"],
            hint: String(localized: "settings.wiFiQrCode")),
        ImportSource(
            id: "onepass", name: String(localized: "settings.onepassCsvExport"), formats: ["onepass-csv"],
            hint: String(localized: "settings.plainTextCsvFile")),
        ImportSource(
            id: "pdf", name: String(localized: "settings.credentialsPdf"), formats: ["pdf-text"],
            hint: String(localized: "settings.passwordListPrintedTo")),
    ]

    /// Whether, and how, this source's passkeys come over (OP-37): in the export file with their
    /// private keys, only through the system's Credential Exchange (iOS and macOS 26), or not at
    /// all. Nil for sources that never hold passkeys (codes, Wi-Fi, PDF, Cleon's own CSV).
    static func passkeyNote(for id: String) -> String? {
        switch id {
        case "bitwarden", "keepass", "cxf":
            String(localized: "import.passkeys.inFile")
        case "apple", "safari", "1password":
            String(localized: "import.passkeys.viaExchange")
        case "dashlane", "protonpass":
            String(localized: "import.passkeys.exchangeIfOffered")
        case "nordpass", "lastpass", "keeper", "enpass", "roboform",
             "chrome", "edge", "brave", "opera", "arc", "vivaldi", "firefox":
            String(localized: "import.passkeys.none")
        default: nil
        }
    }

    /// Display name of a core format, for the preview.
    static func name(ofFormat format: String) -> String {
        switch format {
        case "safari-csv": String(localized: "settings.applePasswordsSafariCsv")
        case "chrome-csv": String(localized: "settings.chromeAndChromiumBrowsers")
        default: all.first { $0.formats.contains(format) }?.name ?? format
        }
    }
}

/// Holds the bytes of the chosen export between the preview and the import, and wipes them as soon
/// as they are no longer needed (import done, other file, sheet closed). Never logged.
@MainActor
final class ImportBuffer {
    private(set) var data = Data()

    func replace(with new: Data) {
        wipe()
        data = new
    }

    func wipe() {
        VaultSession.wipeImportBuffer(&data)
        data = Data()
    }
}

/// "Importer…" (Fichier menu, ⌘⇧I, and Réglages > Général): drop the export or choose its source,
/// check what it holds, choose the vault, import. The file is read on this device only, never kept:
/// its bytes are wiped once the import is done or the sheet closes.
struct ImportSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    /// The source the next chosen file is read as (`.automatic` for a dropped file).
    @State private var source: ImportSource?
    /// The source whose export steps are shown under its group.
    @State private var selected: ImportSource?
    @State private var query = ""
    @State private var dropTargeted = false
    @State private var picking = false
    @State private var buffer = ImportBuffer()
    @State private var fileName = ""
    @State private var format: String?
    @State private var preview: FfiImportSummary?
    /// Items of the export already in the chosen vault from an earlier import: updated, not added.
    /// What importing into the chosen vault would do (`previewImportInto`): nil until counted.
    @State private var into: FfiImportSummary?
    /// Merge, skip or import for each item of the export that looks like one already in the chosen
    /// vault (`into.duplicates`), the core's suggestion until the user changes it.
    @State private var duplicateChoices = ImportDuplicateChoices()
    @State private var vaultID = ""
    @State private var busy = false
    @State private var errorMessage: String?
    /// A Cleon archive was chosen: it goes to the restore sheet.
    @State private var restoreRequest: RestoreRequest?
    /// What the import wrote, shown before the sheet closes.
    @State private var done: FfiImportSummary?
    @State private var doneVaultName = ""
    /// The guided "passkeys restées dans 1Password" screen is shown over the result (or, from the
    /// sources, over them): `PasskeyMigrationView`.
    @State private var passkeyGuide = false
    /// How many of the import's keyless passkeys were paired with their item (`PasskeyMigration`).
    @State private var passkeysIdentified = 0
    /// Credentials another app handed over through the system's Credential Exchange (Passwords >
    /// Export to Cleon): read with this one-time token when the sheet opens, then previewed and
    /// imported like a CXF file (passkeys included).
    private let credentialExchange: UUID?

    init(credentialExchange: UUID? = nil) {
        self.credentialExchange = credentialExchange
    }

    private static let calloutID = "import.callout"

    var body: some View {
        ZStack {
            if passkeyGuide {
                passkeyGuideStep
                    .transition(step(from: .trailing))
            } else if let done {
                doneStep(done)
                    .transition(step(from: .trailing))
            } else if let preview, let format {
                previewStep(preview, format: format)
                    .transition(step(from: .trailing))
            } else {
                sourceStep
                    .transition(step(from: .leading))
            }
        }
        .clipped()
        .disabled(busy)
        .overlay {
            if busy { busyOverlay.transition(.opacity) }
        }
        .animation(Motion.layout(reduceMotion: reduceMotion), value: preview != nil)
        .animation(Motion.layout(reduceMotion: reduceMotion), value: passkeyGuide)
        .animation(Motion.fade, value: busy)
        .animation(Motion.fade, value: errorMessage)
        .fileImporter(isPresented: $picking, allowedContentTypes: [.data]) { result in
            switch result {
            case .success(let url): Task { await load(url) }
            case .failure: break
            }
        }
        .presentationDetents([.large])
        #if os(macOS)
        .frame(width: 620, height: 600)
        #endif
        .onAppear {
            if vaultID.isEmpty { vaultID = defaultVaultID }
        }
        .task(id: credentialExchange) {
            guard let token = credentialExchange else { return }
            await receive(token)
        }
        #if DEBUG
        .task {
            // `-OnePassDebugImport <path>` (`DebugItems`): reads that file as if it had been dropped.
            guard let url = model.debugImportURL else { return }
            model.debugImportURL = nil
            source = .automatic
            await load(url)
            if UserDefaults.standard.bool(forKey: "OnePassDebugImportConfirm"), preview != nil {
                await runImport()
                // `-OnePassDebugPasskeyGuide YES`: screenshots of the guided passkey screen.
                if UserDefaults.standard.bool(forKey: "OnePassDebugPasskeyGuide"), done != nil {
                    passkeyGuide = true
                }
            }
        }
        #endif
        .sheet(item: $restoreRequest) { request in
            RestoreSheet(request: request)
        }
        .onDisappear { buffer.wipe() }
    }

    // MARK: - Shared pieces

    private func header(_ title: LocalizedStringKey, showsCancel: Bool) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(title)
                .font(.title2.weight(.semibold))
                .accessibilityAddTraits(.isHeader)
            Spacer()
            if showsCancel { cancelButton }
        }
        .padding(.horizontal, Theme.Space.lx)
        .padding(.vertical, Theme.Space.l)
    }

    private func step(from edge: Edge) -> AnyTransition {
        reduceMotion ? .opacity : .move(edge: edge).combined(with: .opacity)
    }

    private var cancelButton: some View {
        Button("Annuler") { dismiss() }
            .keyboardShortcut(.cancelAction)
            .accessibilityIdentifier("import.cancel")
    }

    private func sectionTitle(_ title: LocalizedStringKey) -> some View {
        Text(title)
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(.secondary)
            .padding(.leading, Theme.Space.xs)
            .accessibilityAddTraits(.isHeader)
    }

    /// The file could not be read, recognized or imported.
    private func errorNote(_ message: String) -> some View {
        StateNote(Text(message))
            .font(.callout)
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("import.error")
            .transition(.opacity)
    }

    private var busyOverlay: some View {
        ProgressView()
            .controlSize(.large)
            .accessibilityLabel(preview == nil ? Text("settings.readingFile") : Text("settings.importing"))
            .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: - Step 1: source

    private var sourceStep: some View {
        VStack(spacing: 0) {
            header("Importer", showsCancel: true)
            Divider()
            ScrollViewReader { proxy in
                ScrollView {
                    VStack(alignment: .leading, spacing: Theme.Space.xl) {
                        if let errorMessage { errorNote(errorMessage) }
                        // Passkeys an earlier 1PUX import could not bring: their guided screen
                        // stays reachable here while one is left to recreate.
                        PasskeyMigrationEntry(boxed: true) { passkeyGuide = true }
                        dropZone
                        sourcePicker
                        privacyNote
                    }
                    .padding(Theme.Space.lx)
                }
                .onChange(of: selected) { _, new in
                    guard new != nil else { return }
                    // Once the callout is laid out: bring it (and its button) into view.
                    Task { @MainActor in
                        try? await Task.sleep(for: .milliseconds(80))
                        withAnimation(Motion.layout(reduceMotion: reduceMotion)) {
                            proxy.scrollTo(Self.calloutID, anchor: .bottom)
                        }
                    }
                }
            }
        }
        // The whole step takes the drop, the zone lights up.
        .dropDestination(for: URL.self) { urls, _ in
            guard !busy, let url = urls.first(where: \.isFileURL) else { return false }
            source = .automatic
            errorMessage = nil
            Task { await load(url) }
            return true
        } isTargeted: { dropTargeted = $0 }
    }

    /// Dashed zone: drop the export, or press it to choose a file. The format comes from the content.
    private var dropZone: some View {
        Button {
            pickFile(as: .automatic)
        } label: {
            let shape = RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous)
            Label("settings.dropExportHere", systemImage: dropTargeted ? "tray.and.arrow.down.fill" : "tray.and.arrow.down")
                .font(.headline)
                .foregroundStyle(Theme.readableAccent)
                .frame(maxWidth: .infinity)
                .padding(.vertical, Theme.Space.xxl)
                .padding(.horizontal, Theme.Space.lx)
                .background(dropTargeted ? Theme.RX.Palette.accentSoft.color : .clear, in: shape)
                .overlay {
                    shape.strokeBorder(
                        dropTargeted ? Theme.accent : Theme.RX.Palette.textTertiary.color,
                        style: StrokeStyle(lineWidth: 1, dash: [6, 5]))
                }
                .contentShape(shape)
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("import.source.auto")
    }

    private var groups: [ImportSourceGroup] {
        let needle = query.trimmingCharacters(in: .whitespaces)
        guard !needle.isEmpty else { return ImportSourceGroup.all }
        return ImportSourceGroup.all.compactMap { group in
            let sources = group.sources.filter { $0.name.localizedStandardContains(needle) }
            return sources.isEmpty ? nil : ImportSourceGroup(id: group.id, title: group.title, sources: sources)
        }
    }

    private var sourcePicker: some View {
        VStack(alignment: .leading, spacing: Theme.Space.m) {
            Text("settings.orChooseSource").font(.headline)
            HStack(spacing: Theme.Space.s) {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                TextField(ink: "settings.searchSources", text: $query)
                    .textFieldStyle(.plain)
                    .autocorrectionDisabled()
                    .accessibilityIdentifier("import.search")
            }
            .padding(.horizontal, Theme.Space.m)
            .frame(minHeight: Theme.RX.Metrics.minTapTarget)
            .background(Theme.RX.Palette.field.color, in: .capsule)

            if groups.isEmpty {
                ContentUnavailableView.search(text: query).padding(.vertical, Theme.Space.m)
            } else {
                VStack(alignment: .leading, spacing: Theme.Space.l) {
                    ForEach(groups) { group in
                        VStack(alignment: .leading, spacing: Theme.Space.s) {
                            sectionTitle(group.title)
                            LazyVGrid(columns: [GridItem(.adaptive(minimum: 168), spacing: Theme.Space.s)], spacing: Theme.Space.s) {
                                ForEach(group.sources) { s in
                                    ImportSourceTile(source: s, isSelected: selected == s) {
                                        selected = selected == s ? nil : s
                                        errorMessage = nil
                                    }
                                }
                            }
                            // The steps open under the group of the chosen source, not at the bottom.
                            if let selected, group.sources.contains(selected) {
                                exportSteps(selected)
                                    .id(Self.calloutID)
                                    .transition(.opacity)
                            }
                        }
                    }
                }
                .animation(Motion.layout(reduceMotion: reduceMotion), value: selected)
            }
        }
    }

    /// Where the chosen source keeps its export, one step per menu level, then the file picker.
    private func exportSteps(_ s: ImportSource) -> some View {
        let steps = Self.steps(of: s.hint)
        return VStack(alignment: .leading, spacing: Theme.Space.m) {
            Text("settings.exportFrom \(s.name)").font(.subheadline.weight(.semibold))
            VStack(alignment: .leading, spacing: Theme.Space.s) {
                if steps.count == 1 {
                    Text(steps[0])
                        .font(.callout)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    ForEach(Array(steps.enumerated()), id: \.offset) { index, step in
                        NumberedStep(number: index + 1, text: Text(step))
                    }
                }
            }
            if let note = ImportSource.passkeyNote(for: s.id) {
                Text(note)
                    .fixedSize(horizontal: false, vertical: true)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier("import.passkeys.note")
            }
            HStack {
                Spacer()
                Button {
                    pickFile(as: s)
                } label: {
                    Text("settings.chooseFile")
                }
                .buttonStyle(.borderedProminent)
                .tint(Theme.accent)
                .accessibilityIdentifier("import.pick")
            }
        }
        .padding(Theme.Space.l)
        .background(Theme.RX.Palette.field.color, in: .rect(cornerRadius: Theme.Radius.card, style: .continuous))
    }

    private var privacyNote: some View {
        Text("settings.fileReadOnDevice")
            .fixedSize(horizontal: false, vertical: true)
            .font(.footnote)
            .foregroundStyle(.secondary)
            .padding(.horizontal, Theme.Space.xs)
    }

    // MARK: - Step 3: result

    /// What was written, by type, with the warnings of the file: the per-item outcome of the import.
    private func doneStep(_ d: FfiImportSummary) -> some View {
        VStack(spacing: 0) {
            header("Import terminé", showsCancel: false)
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Space.xl) {
                    Text(Self.doneLine(d.items, vault: doneVaultName))
                        .font(.headline)
                        .padding(.horizontal, Theme.Space.xs)
                        .accessibilityIdentifier("import.done")
                    if d.updated > 0 || d.archivedDuplicates > 0 {
                        Text(Self.outcomeLine(d))
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, Theme.Space.xs)
                            .accessibilityIdentifier("import.outcome")
                    }
                    if d.merged + d.skippedDuplicates + d.separate > 0 {
                        Text(Self.duplicatesDoneLine(d))
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, Theme.Space.xs)
                            .accessibilityIdentifier("import.duplicates.done")
                    }
                    if PasskeyMigration.keylessCount(d) > 0 {
                        passkeyCallout(PasskeyMigration.keylessCount(d))
                    }
                    contentSection(d, done: true)
                }
                .padding(Theme.Space.lx)
            }
            Divider()
            HStack {
                Spacer()
                Button {
                    dismiss()
                } label: {
                    Text("common.done").frame(minWidth: 64)
                }
                .buttonStyle(.borderedProminent)
                .tint(Theme.accent)
                .keyboardShortcut(.defaultAction)
                .accessibilityIdentifier("import.finish")
            }
            .padding(.horizontal, Theme.Space.lx)
            .padding(.vertical, Theme.Space.l)
        }
    }

    // MARK: - Step 4: passkeys left in 1Password

    /// After a 1PUX import with keyless passkeys: the count, why, and the button to the guided
    /// screen.
    private func passkeyCallout(_ n: Int) -> some View {
        EditorCard {
            VStack(alignment: .leading, spacing: Theme.Space.m) {
                Text(PasskeyMigrationText.title(n))
                    .font(.headline)
                    .fixedSize(horizontal: false, vertical: true)
                Text("passkeyMigration.callout.body")
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Button("passkeyMigration.callout.action") { passkeyGuide = true }
                    .buttonStyle(.bordered)
                    .accessibilityIdentifier("import.passkeys.guide")
            }
            .padding(Theme.Space.l)
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("import.passkeys")
    }

    /// The guided screen inside the sheet: back to the result (or the sources), or done.
    private var passkeyGuideStep: some View {
        VStack(spacing: 0) {
            HStack(alignment: .firstTextBaseline) {
                Button {
                    passkeyGuide = false
                } label: {
                    Label("common.back", systemImage: "chevron.backward")
                }
                .buttonStyle(.borderless)
                .accessibilityIdentifier("passkeyMigration.back")
                Spacer()
            }
            .padding(.horizontal, Theme.Space.lx)
            .padding(.vertical, Theme.Space.l)
            Divider()
            ScrollView {
                PasskeyMigrationView(
                    importedCount: done.map(PasskeyMigration.keylessCount),
                    identified: done == nil || passkeysIdentified > 0,
                    onLeave: { dismiss() })
                    .padding(Theme.Space.lx)
            }
            Divider()
            HStack {
                Spacer()
                Button {
                    dismiss()
                } label: {
                    Text("common.done").frame(minWidth: 64)
                }
                .buttonStyle(.borderedProminent)
                .tint(Theme.accent)
                .keyboardShortcut(.defaultAction)
                .accessibilityIdentifier("passkeyMigration.finish")
            }
            .padding(.horizontal, Theme.Space.lx)
            .padding(.vertical, Theme.Space.l)
        }
    }

    // MARK: - Step 2: preview

    private func previewStep(_ p: FfiImportSummary, format: String) -> some View {
        VStack(spacing: 0) {
            header("import.preview.title", showsCancel: false)
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Space.xl) {
                    fileCard(format: format)
                    contentSection(p)
                    destinationSection
                    if let into {
                        Text(Self.outcomeLine(into))
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, Theme.Space.xs)
                            .accessibilityIdentifier("import.updates")
                    }
                    if !duplicateChoices.isEmpty {
                        duplicatesSection
                    }
                }
                .padding(Theme.Space.lx)
            }
            // The destination decides what is an update: counted again for each vault.
            .task(id: vaultID) { await countUpdates() }
            if let errorMessage {
                errorNote(errorMessage)
                    .padding(.horizontal, Theme.Space.lx)
                    .padding(.bottom, Theme.Space.m)
            }
            Divider()
            footerBar(p)
        }
    }

    // MARK: Possible duplicates

    /// "3 doublons possibles": each item of the export that matches one of the chosen vault (same
    /// site and username, same TOTP, same card or document number), with what differs and a
    /// Merge / Skip / Import choice; bulk buttons set every row at once.
    private var duplicatesSection: some View {
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            sectionTitle("duplicates.banner.title \(duplicateChoices.count)")
            Text("import.duplicates.subtitle")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, Theme.Space.xs)
            HStack(spacing: Theme.Space.s) {
                Button("import.duplicates.mergeAll") {
                    duplicateChoices.setAll(.merge)
                }
                .disabled(duplicateChoices.all(.merge))
                .accessibilityIdentifier("import.duplicates.mergeAll")
                Button("import.duplicates.skipAll") {
                    duplicateChoices.setAll(.skip)
                }
                .disabled(duplicateChoices.all(.skip))
                .accessibilityIdentifier("import.duplicates.skipAll")
                Spacer(minLength: 0)
                if !duplicateChoices.decisions.isEmpty {
                    Button("import.duplicates.suggested") { duplicateChoices.resetToSuggested() }
                        .buttonStyle(.borderless)
                        .accessibilityIdentifier("import.duplicates.suggested")
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .font(.subheadline)
            EditorCard {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(duplicateChoices.rows.enumerated()), id: \.element.index) { n, row in
                        if n > 0 { CardDivider() }
                        duplicateRow(row)
                    }
                }
            }
            .accessibilityIdentifier("import.duplicates")
            Text(Self.duplicatesPlanLine(duplicateChoices))
                .font(.footnote)
                .foregroundStyle(.secondary)
                .padding(.horizontal, Theme.Space.xs)
                .accessibilityIdentifier("import.duplicates.plan")
        }
    }

    /// The file's item, the vault item it matches, what differs, and the choice.
    private func duplicateRow(_ row: FfiImportDuplicate) -> some View {
        VStack(alignment: .leading, spacing: Theme.Space.m) {
            HStack(alignment: .top, spacing: Theme.Space.m) {
                CategoryTile(category: .of(row.incoming.itemType), size: 30)
                VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                    Text(row.incoming.title.isEmpty ? row.existing.title : row.incoming.title)
                        .font(.headline)
                        .lineLimit(1)
                    if !row.incoming.subtitle.isEmpty {
                        Text(row.incoming.subtitle)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    Text("import.duplicates.inVault \(Self.vaultLine(row))")
                        .lineLimit(1)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
            }
            if row.exact {
                Text("import.duplicates.exact")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } else if !row.differences.isEmpty {
                Text(Self.differencesLine(row.differences))
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Picker("import.duplicates.choice", selection: choiceBinding(row.index)) {
                Text("import.choice.merge").tag(FfiImportChoice.merge)
                Text("import.choice.skip").tag(FfiImportChoice.skip)
                Text("import.choice.import").tag(FfiImportChoice.import)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .accessibilityIdentifier("import.duplicates.choice.\(row.index)")
        }
        .editorRowPadding()
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("import.duplicates.row.\(row.index)")
    }

    private func choiceBinding(_ index: UInt32) -> Binding<FfiImportChoice> {
        Binding(
            get: { duplicateChoices.choice(for: index) },
            set: { duplicateChoices.set($0, for: index) })
    }

    private func fileCard(format: String) -> some View {
        EditorCard {
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                Text(fileName)
                    .font(.headline)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(ImportSource.name(ofFormat: format))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            .editorRowPadding()
        }
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder private func contentSection(_ p: FfiImportSummary, done: Bool = false) -> some View {
        // After the import, the passkeys left in 1Password have their own callout (`passkeyCallout`).
        let notes = (p.passkeys > 0 ? [Self.passkeysLine(p.passkeys)] : [])
            + p.warnings.filter { !done || $0.code != PasskeyMigration.warningCode }.map(Self.warningLine)
            + (p.skipped > 0 ? [Self.skippedLine(p.skipped)] : [])
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            sectionTitle("Contenu")
            if p.byType.isEmpty {
                EditorCard {
                    Text("settings.theresNothingToImport")
                        .foregroundStyle(.secondary)
                        .editorRowPadding()
                }
            } else {
                EditorCard {
                    ForEach(Array(p.byType.enumerated()), id: \.element.itemType) { index, count in
                        if index > 0 { CardDivider() }
                        HStack(spacing: Theme.Space.m) {
                            CategoryTile(category: .of(count.itemType), size: 26)
                            Text(verbatim: Self.typeCount(count.itemType, Int(count.count))).monospacedDigit()
                        }
                        .editorRowPadding()
                    }
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(Self.countsLine(p.byType))
                .accessibilityIdentifier("import.counts")
            }
            if !notes.isEmpty {
                EditorCard {
                    ForEach(Array(notes.enumerated()), id: \.offset) { index, note in
                        if index > 0 { CardDivider() }
                        Text(verbatim: note)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                            .editorRowPadding()
                    }
                }
            }
            // With possible duplicates, their section says what happens to the vault items.
            if !done, duplicateChoices.isEmpty {
                Text("import.preview.nothingReplaced")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, Theme.Space.xs)
            }
        }
    }

    private var destinationSection: some View {
        EditorCard {
            HStack(spacing: Theme.Space.m) {
                Text("term.vault")
                Spacer(minLength: Theme.Space.m)
                Picker("term.vault", selection: $vaultID) {
                    ForEach(model.session.vaults, id: \.id) { vault in
                        Text(vault.meta.name).tag(vault.id)
                    }
                }
                .pickerStyle(.menu)
                .labelsHidden()
                .fixedSize()
                .accessibilityIdentifier("import.vault")
            }
            .editorRowPadding()
        }
    }

    private func footerBar(_ p: FfiImportSummary) -> some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: Theme.Space.m) {
                otherFileButton
                Spacer(minLength: Theme.Space.m)
                cancelButton
                importButton(p)
            }
            // Narrow sheets (iPhone): the main pair on top, the way back under it.
            VStack(spacing: Theme.Space.m) {
                HStack(spacing: Theme.Space.m) {
                    cancelButton.frame(maxWidth: .infinity)
                    importButton(p).frame(maxWidth: .infinity)
                }
                otherFileButton
            }
        }
        .padding(.horizontal, Theme.Space.lx)
        .padding(.vertical, Theme.Space.l)
    }

    private var otherFileButton: some View {
        Button("settings.chooseAnotherFile", systemImage: "arrow.uturn.backward") {
            reset()
            picking = true
        }
    }

    private func importButton(_ p: FfiImportSummary) -> some View {
        Button {
            Task { await runImport() }
        } label: {
            Text("Importer").frame(minWidth: 64)
        }
        .buttonStyle(.borderedProminent)
        .tint(Theme.accent)
        .keyboardShortcut(.return, modifiers: .command)
        .disabled(busy || vaultID.isEmpty || p.items == 0)
        .help("settings.import")
        .accessibilityIdentifier("import.confirm")
    }

    private func pickFile(as s: ImportSource) {
        source = s
        errorMessage = nil
        picking = true
    }

    // MARK: - Actions

    private var defaultVaultID: String {
        if case .vault(let id) = model.selection, model.session.vaults.contains(where: { $0.id == id }) {
            return id
        }
        return model.session.vaults.first?.id ?? ""
    }

    private func reset() {
        buffer.wipe()
        preview = nil
        into = nil
        duplicateChoices = ImportDuplicateChoices()
        format = nil
        fileName = ""
        errorMessage = nil
    }

    /// Reads the chosen file (security-scoped, size capped) off the main actor, detects or resolves
    /// its format, then previews it. Any failure wipes the bytes.
    private func load(_ url: URL) async {
        reset()
        busy = true
        defer { busy = false }
        let max = VaultSession.importMaxBytes
        let read: Result<Data, ImportReadError> = await Task.detached {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
            guard size <= max else { return .failure(.tooLarge) }
            guard let data = try? Data(contentsOf: url, options: [.uncached]) else {
                return .failure(.unreadable)
            }
            guard data.count <= max else {
                var data = data
                VaultSession.wipeImportBuffer(&data)
                return .failure(.tooLarge)
            }
            return .success(data)
        }.value
        let data: Data
        switch read {
        case .success(let d): data = d
        case .failure(let e):
            errorMessage = e.message
            return
        }
        buffer.replace(with: data)
        let name = url.lastPathComponent
        let detected = await VaultSession.detectImportFormat(fileName: name, data: buffer.data)
        if detected == "onepass" {
            // An encrypted Cleon backup or export: restored, not imported. The restore sheet owns
            // the bytes from here (and wipes them); the buffer's copy is wiped now.
            restoreRequest = RestoreRequest(data: buffer.data, fileName: name)
            buffer.wipe()
            return
        }
        if detected == "pdf-text" {
            // A PDF: PDFKit reads its text here, and the core parses that text. The PDF bytes are
            // wiped once the text replaces them.
            let pdf = buffer.data
            let text: Result<Data, PDFImportError> = await Task.detached {
                Result { () throws(PDFImportError) -> Data in try VaultSession.pdfImportText(pdf) }
            }.value
            switch text {
            case .success(let t): buffer.replace(with: t)
            case .failure(let e):
                errorMessage = Self.pdfMessage(e)
                buffer.wipe()
                return
            }
        }
        let chosen: String?
        if detected == "pdf-text" {
            chosen = "pdf-text"
        } else if let source, !source.formats.isEmpty {
            chosen = detected.flatMap { source.formats.contains($0) ? $0 : nil } ?? source.formats.first
        } else {
            chosen = detected
        }
        guard let chosen else {
            errorMessage = String(localized: "settings.unrecognizedFormatChooseWhere")
            buffer.wipe()
            return
        }
        do {
            let summary = try await VaultSession.previewImport(format: chosen, data: buffer.data)
            fileName = name
            format = chosen
            preview = summary
            if vaultID.isEmpty || !model.session.vaults.contains(where: { $0.id == vaultID }) {
                vaultID = defaultVaultID
            }
        } catch {
            errorMessage = VaultError(error).localizedMessage
            buffer.wipe()
        }
    }

    /// Reads the credentials of a Credential Exchange (`CredentialExchangeImport`) and previews them
    /// as CXF. The token works once: a failure leaves the sheet on its sources with the reason.
    private func receive(_ token: UUID) async {
        reset()
        busy = true
        defer { busy = false }
        do {
            buffer.replace(with: try await CredentialExchangeImport.receive(token: token))
            let summary = try await VaultSession.previewImport(format: CredentialExchangeImport.format, data: buffer.data)
            fileName = String(localized: "settings.credentialExchange")
            format = CredentialExchangeImport.format
            preview = summary
            if vaultID.isEmpty || !model.session.vaults.contains(where: { $0.id == vaultID }) {
                vaultID = defaultVaultID
            }
        } catch {
            errorMessage = String(localized: "settings.credentialsSentByOther")
            buffer.wipe()
        }
    }

    /// How many items of the export already sit in the chosen vault from an earlier import.
    private func countUpdates() async {
        guard let format, !vaultID.isEmpty else {
            into = nil
            return
        }
        let summary = try? await model.session.previewImport(format: format, data: buffer.data, vaultID: vaultID)
        into = summary
        duplicateChoices.update(summary?.duplicates ?? [])
    }

    private func runImport() async {
        guard let format, !vaultID.isEmpty else { return }
        busy = true
        defer { busy = false }
        let vaultName = model.session.vaults.first { $0.id == vaultID }?.meta.name ?? ""
        // Passkeys a 1PUX export holds without their key: the entries are read now, while the bytes
        // are still here, and paired with the items once written (`PasskeyMigration`).
        let keyless: [PasskeyMigration.Entry]
        if let preview, PasskeyMigration.keylessCount(preview) > 0 {
            let data = buffer.data
            keyless = await Task.detached { PasskeyMigration.scan(format: format, data: data) }.value
        } else {
            keyless = []
        }
        let before = PasskeyMigration.snapshot(model.session.summaries, vaultID: vaultID)
        do {
            let written = try await model.session.importItems(
                format: format, data: buffer.data, vaultID: vaultID, decisions: duplicateChoices.decisions)
            buffer.wipe()
            if !keyless.isEmpty {
                let vault = vaultID
                let after = model.session.summaries.filter { $0.vaultId == vault }.map(PasskeyMigration.Candidate.init)
                let ids = PasskeyMigration.match(keyless, before: before, after: after)
                passkeysIdentified = ids.count
                PasskeyMigrationTracking.store(model.session)
                    .add(ids.map { PasskeyMigrationStore.Ref(vaultID: vault, itemID: $0) })
            }
            model.showToast(written.updated > 0 || written.archivedDuplicates > 0
                ? Self.outcomeLine(written)
                : Self.doneLine(written.items, vault: vaultName))
            doneVaultName = vaultName
            done = written
        } catch {
            errorMessage = VaultError(error).localizedMessage
        }
    }

    // MARK: - Text

    /// "124 identifiants, 8 cartes, 3 notes".
    static func countsLine(_ counts: [FfiImportTypeCount]) -> String {
        counts.map { typeCount($0.itemType, Int($0.count)) }.joined(separator: ", ")
    }

    private static func typeCount(_ type: FfiItemType, _ n: Int) -> String {
        guard let forms = typeForms(type) else {
            return String(localized: "app.text \(CoreLabels.typeName(type)) \(n)")
        }
        return "\(n) \(n > 1 ? forms.many : forms.one)"
    }

    private static func typeForms(_ type: FfiItemType) -> (one: String, many: String)? {
        switch type {
        case .login: (String(localized: "settings.login"), String(localized: "settings.logins"))
        case .password: (String(localized: "settings.password"), String(localized: "settings.passwords"))
        case .secureNote: (String(localized: "note"), String(localized: "notes"))
        case .creditCard: (String(localized: "settings.card"), String(localized: "settings.cards"))
        case .identity: (String(localized: "settings.identity"), String(localized: "settings.identities"))
        case .bankAccount: (String(localized: "settings.bankAccount"), String(localized: "settings.bankAccounts"))
        case .router: (String(localized: "settings.wiFiNetwork"), String(localized: "settings.wiFiNetworks"))
        case .sshKey: (String(localized: "settings.sshKey"), String(localized: "settings.sshKeys"))
        case .passport: (String(localized: "settings.passport"), String(localized: "settings.passports"))
        case .idCard: (String(localized: "settings.idCard"), String(localized: "settings.idCards"))
        case .driverLicense: (String(localized: "settings.driversLicense"), String(localized: "settings.driversLicense"))
        default: nil
        }
    }

    /// "Fichier > Exporter, puis le format 1PUX" as numbered steps, one per menu level.
    private static func steps(of hint: String) -> [String] {
        let steps = hint.components(separatedBy: " > ")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        return steps.isEmpty ? [hint] : steps
    }

    private static func warningLine(_ w: FfiImportWarningCount) -> String {
        let n = Int(w.count)
        return switch w.code {
        case "field_moved": String(localized: "settings.valuesPlacedInImported \(n)")
        case "login_to_password":
            String(localized: "settings.loginsWithoutUsernameKept \(n)")
        case "to_secure_note": String(localized: "settings.itemsKeptAsSecure \(n)")
        case "totp_moved": String(localized: "settings.oneTimeCodesPlaced \(n)")
        case "attachment_skipped": String(localized: "settings.attachmentsNotImported \(n)")
        case "unsupported_entry": String(localized: "settings.entriesOfUnsupportedType \(n)")
        case "bad_date": String(localized: "settings.unreadableDatesKeptAs \(n)")
        case "passkey_needs_cxf": String(localized: "settings.passkeysNeedCredentialExchange \(n)")
        case "passkey_unsupported": String(localized: "settings.passkeysUnsupported \(n)")
        case "passkey_extension_dropped": String(localized: "settings.passkeysExtensionsDropped \(n)")
        // A warning this version does not know yet: counted, never shown as its raw code.
        default: String(localized: "settings.itemsImportedWithNote \(n)")
        }
    }

    /// "4 mis à jour, 3 créés, 2 convertis depuis une note, 1 doublon archivé, 120 inchangés": the
    /// dry run of an import into the chosen vault, and its result. Items an earlier import of the
    /// same export made are updated in place, never duplicated; nothing is deleted.
    private static func outcomeLine(_ s: FfiImportSummary) -> String {
        String(localized: "settings.importDryRun \(Int(s.fixed)) \(Int(s.added)) \(Int(s.converted)) \(Int(s.archivedDuplicates)) \(Int(s.unchanged))")
    }

    /// "Gmail, alice@example.com": the vault item a file item matches, its subtitle only when it
    /// is not the file item's.
    private static func vaultLine(_ row: FfiImportDuplicate) -> String {
        let s = row.existing
        return s.subtitle.isEmpty || s.subtitle == row.incoming.subtitle ? s.title : "\(s.title), \(s.subtitle)"
    }

    /// "Diffère : mot de passe, sites".
    private static func differencesLine(_ aspects: [FfiDuplicateAspect]) -> String {
        let list = aspects.map(DuplicatesText.aspect).formatted(.list(type: .and, width: .narrow))
        return String(localized: "duplicates.copy.differs \(list)")
    }

    /// "2 à fusionner, 1 à ignorer, 0 gardés à part".
    private static func duplicatesPlanLine(_ c: ImportDuplicateChoices) -> String {
        String(localized: "import.duplicates.plan \(c.count(of: .merge)) \(c.count(of: .skip)) \(c.count(of: .import))")
    }

    private static func duplicatesDoneLine(_ s: FfiImportSummary) -> String {
        String(localized: "import.duplicates.done \(Int(s.merged)) \(Int(s.skippedDuplicates)) \(Int(s.separate))")
    }

    private static func pdfMessage(_ e: PDFImportError) -> String {
        switch e {
        case .unreadable: String(localized: "settings.pdfCantReadOr")
        case .locked: String(localized: "settings.pdfPasswordProtectedOpen")
        case .noText: String(localized: "settings.pdfHasNoReadable")
        }
    }

    private static func passkeysLine(_ n: UInt32) -> String {
        String(localized: "settings.passkeysImported \(Int(n))")
    }

    private static func skippedLine(_ n: UInt32) -> String {
        String(localized: "settings.emptyRowsFoldersOr \(Int(n))")
    }

    private static func doneLine(_ n: UInt32, vault: String) -> String {
        n == 1
            ? String(localized: "settings.n1ItemImportedInto \(vault)")
            : String(localized: "settings.itemsImportedInto \(Int(n)) \(vault)")
    }
}

/// Why the chosen file could not be read (before the core sees it).
private enum ImportReadError: Error {
    case tooLarge, unreadable

    var message: String {
        switch self {
        case .tooLarge: VaultError.importMessage("import file too large") ?? ""
        case .unreadable: String(localized: "app.cantReadFile")
        }
    }
}

/// One step to follow in another app, after its number.
private struct NumberedStep: View {
    let number: Int
    let text: Text

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.Space.s) {
            Text(verbatim: "\(number).").monospacedDigit().foregroundStyle(.secondary)
            text.fixedSize(horizontal: false, vertical: true)
        }
        .font(.callout)
        .accessibilityElement(children: .combine)
    }
}

/// A heading of the source grid and its sources, in the order of `ImportSource.all`.
private struct ImportSourceGroup: Identifiable {
    let id: String
    let title: LocalizedStringKey
    let sources: [ImportSource]

    private static let managers: Set<String> = [
        "apple", "1password", "bitwarden", "nordpass", "dashlane", "lastpass", "protonpass", "keeper", "enpass",
        "roboform", "keepass",
    ]
    private static let browsers: Set<String> = ["safari", "chrome", "edge", "brave", "opera", "arc", "vivaldi", "firefox"]

    /// Anything not listed above (a source added later) lands in "Autres formats".
    static var all: [ImportSourceGroup] { [
        ImportSourceGroup(
            id: "managers", title: "Gestionnaires de mots de passe",
            sources: ImportSource.all.filter { managers.contains($0.id) }),
        ImportSourceGroup(
            id: "browsers", title: "Navigateurs",
            sources: ImportSource.all.filter { browsers.contains($0.id) }),
        ImportSourceGroup(
            id: "other", title: "Autres formats",
            sources: ImportSource.all.filter { !managers.contains($0.id) && !browsers.contains($0.id) }),
    ] }
}

/// The square of a source: a symbol or the first letter of its name, never the vendor's logo.
struct ImportSourceGlyph: View {
    let source: ImportSource
    var size: CGFloat = 28

    private var symbol: String? {
        switch source.id {
        case "apple": "key.fill"
        case "cxf": "arrow.left.arrow.right"
        case "otpauth": "timer"
        case "wifi": "wifi"
        case "onepass": "lock.fill"
        case "pdf": "doc.richtext"
        default: nil
        }
    }

    private var initial: String { source.name.prefix(1).uppercased() }

    var body: some View {
        RoundedRectangle(cornerRadius: size / 4, style: .continuous)
            .fill(Theme.RX.Palette.field.color)
            .frame(width: size, height: size)
            .overlay {
                if let symbol {
                    Image(systemName: symbol)
                        .font(.system(size: size / 2, weight: .semibold))
                } else {
                    Text(verbatim: initial)
                        .font(.system(size: size * 0.55, weight: .semibold))
                }
            }
            .foregroundStyle(Theme.RX.Palette.textPrimary.color)
            .accessibilityHidden(true)
    }
}

/// One source in the grid: its name, highlighted under the pointer and while its export steps show.
private struct ImportSourceTile: View {
    let source: ImportSource
    let isSelected: Bool
    let action: () -> Void
    @State private var hovering = false

    private var fill: Color {
        if isSelected { return Theme.RX.Palette.accentSoft.color }
        return hovering ? Theme.RX.Palette.field.color : .clear
    }

    var body: some View {
        Button(action: action) {
            Text(source.name)
                .foregroundStyle(isSelected ? Theme.readableAccent : .primary)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, minHeight: Theme.RX.Metrics.minTapTarget, alignment: .leading)
                .padding(.horizontal, Theme.Space.m)
                .padding(.vertical, Theme.Space.xs)
                .contentShape(.rect(cornerRadius: Theme.Radius.control))
                .background(fill, in: .rect(cornerRadius: Theme.Radius.control, style: .continuous))
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
        .help(source.hint)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
        // The Mac does not expose the trait of a plain button.
        .accessibilityValue(isSelected ? Text("settings.selected.a11y") : Text(verbatim: ""))
        .accessibilityHint(source.hint)
        .accessibilityIdentifier("import.source.\(source.id)")
    }
}

// MARK: - Passkeys restées dans 1Password

/// Reads and prunes the device's list of items imported with a passkey to recreate
/// (`PasskeyMigrationStore`), for the account of the session shown. One place so the import sheet,
/// the guided screen and any entry point (Watchtower, Réglages) read the same list.
@MainActor
enum PasskeyMigrationTracking {
    static func store(_ session: VaultSession) -> PasskeyMigrationStore {
        PasskeyMigrationStore(accountID: session.environment.settings.accountID)
    }

    /// The items still waiting for a passkey; drops the ones that now hold one on the way.
    static func pending(_ session: VaultSession) -> [FfiItemSummary] {
        let store = store(session)
        store.prune(session.summaries)
        return store.pending(in: session.summaries)
    }
}

/// The counted lines of the passkey screens, typed as keys so a literal never ends up verbatim.
enum PasskeyMigrationText {
    static func title(_ n: Int) -> LocalizedStringKey {
        n == 1 ? "passkeyMigration.title.one" : "passkeyMigration.title.other \(n)"
    }

    static func entry(_ n: Int) -> LocalizedStringKey {
        n == 1 ? "passkeyMigration.entry.one" : "passkeyMigration.entry.other \(n)"
    }

    /// The list is empty: every passkey is back (after an import), or no item could be identified.
    static func empty(identified: Bool) -> LocalizedStringKey {
        identified ? "passkeyMigration.recreate.allDone" : "passkeyMigration.recreate.none"
    }
}

/// "3 passkeys sont restées dans 1Password": why (a 1PUX file never carries a passkey's private
/// key) and the two ways out: the app-to-app export of 1Password (Credential Exchange) to OnePass,
/// which brings the real passkeys, or recreating each passkey on its site. The list under the
/// second way is live: an item leaves it as soon as it holds a real passkey.
///
/// Embedded by the import sheet after a 1PUX import, and by `PasskeyMigrationSheet` for any later
/// entry point. `onLeave` closes what holds the screen before an item opens in the main window.
struct PasskeyMigrationView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openURL) private var openURL
    /// The count the import reported (`passkey_needs_cxf`), shown in the title when the screen
    /// follows an import; nil later, when the title counts the list.
    var importedCount: Int?
    /// False when the import could not tell which items hold the passkeys (none matched): an empty
    /// list then says so instead of "all done".
    var identified = true
    var onLeave: () -> Void = {}
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var pending: [FfiItemSummary] {
        // Read on every change of the summaries (`@Observable`): a passkey saved elsewhere, or a
        // Credential Exchange import, drops its row at once.
        _ = model.session.summariesRevision
        return PasskeyMigrationTracking.pending(model.session)
    }

    var body: some View {
        let list = pending
        let count = importedCount ?? list.count
        VStack(alignment: .leading, spacing: Theme.Space.xl) {
            hero(count: count)
            transferSection
            recreateSection(list)
        }
        .animation(Motion.layout(reduceMotion: reduceMotion), value: list.map(\.id))
    }

    private func hero(count: Int) -> some View {
        VStack(alignment: .leading, spacing: Theme.Space.m) {
            Text(PasskeyMigrationText.title(count))
                .font(.title3.weight(.semibold))
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityAddTraits(.isHeader)
            Text("passkeyMigration.why")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("passkeyMigration.hero")
    }

    /// The first way: 1Password hands the real passkeys over through the system's Credential
    /// Exchange. Worded as a possibility: not every 1Password version offers it.
    private var transferSection: some View {
        let steps: [LocalizedStringKey] = [
            "passkeyMigration.transfer.step1", "passkeyMigration.transfer.step2", "passkeyMigration.transfer.step3",
        ]
        return VStack(alignment: .leading, spacing: Theme.Space.s) {
            sectionTitle("passkeyMigration.transfer.title")
            EditorCard {
                VStack(alignment: .leading, spacing: Theme.Space.m) {
                    ForEach(Array(steps.enumerated()), id: \.offset) { index, step in
                        NumberedStep(number: index + 1, text: Text(step))
                    }
                }
                .padding(Theme.Space.l)
            }
            .accessibilityIdentifier("passkeyMigration.transfer")
            footnote("passkeyMigration.transfer.note")
        }
    }

    private func recreateSection(_ pending: [FfiItemSummary]) -> some View {
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            sectionTitle("passkeyMigration.recreate.title")
            footnote("passkeyMigration.recreate.how")
            EditorCard {
                if pending.isEmpty {
                    Text(PasskeyMigrationText.empty(identified: identified))
                        .font(.callout)
                        .fixedSize(horizontal: false, vertical: true)
                        .editorRowPadding()
                        .accessibilityIdentifier("passkeyMigration.empty")
                } else {
                    LazyVStack(alignment: .leading, spacing: 0) {
                        ForEach(Array(pending.enumerated()), id: \.element.id) { n, item in
                            if n > 0 { CardDivider() }
                            row(item)
                                .transition(.opacity)
                        }
                    }
                }
            }
            .accessibilityIdentifier("passkeyMigration.list")
        }
    }

    /// The item (opens it) and "Ouvrir le site".
    private func row(_ item: FfiItemSummary) -> some View {
        let site = PasskeyMigration.siteURL(item.primaryUrl)
        return HStack(spacing: Theme.Space.m) {
            Button {
                onLeave()
                model.perform(.reveal(ItemRef(vaultID: item.vaultId, itemID: item.id)))
            } label: {
                HStack(spacing: Theme.Space.m) {
                    ItemIconSource(item) { icon in
                        ItemIcon(type: item.itemType, title: item.title, siteIcon: icon, size: 34,
                            domain: ItemIconResolver.registrableDomain(item.primaryUrl))
                    }
                    Text(item.title.isEmpty ? (PasskeyMigration.host(item.primaryUrl) ?? "") : item.title)
                        .font(.headline)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Spacer(minLength: 0)
                }
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityHint(Text("passkeyMigration.openItem.hint"))
            .accessibilityIdentifier("passkeyMigration.item.\(item.id)")
            if let site {
                Button {
                    openURL(site)
                } label: {
                    Text("passkeyMigration.openSite")
                        .lineLimit(1)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .help(site.host() ?? "")
                .accessibilityIdentifier("passkeyMigration.site.\(item.id)")
            }
        }
        .editorRowPadding()
    }

    private func sectionTitle(_ title: LocalizedStringKey) -> some View {
        Text(title)
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(.secondary)
            .padding(.leading, Theme.Space.xs)
            .accessibilityAddTraits(.isHeader)
    }

    private func footnote(_ text: LocalizedStringKey) -> some View {
        Text(text)
            .font(.footnote)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, Theme.Space.xs)
    }
}

/// The guided screen on its own, for an entry point outside the import (Watchtower, Réglages):
/// a navigation stack with "Terminé".
struct PasskeyMigrationSheet: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                PasskeyMigrationView(onLeave: { dismiss() })
                    .padding(Theme.Space.lx)
            }
            .navigationTitle("passkeyMigration.navTitle")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("common.done") { dismiss() }
                        .accessibilityIdentifier("passkeyMigration.done")
                }
            }
        }
        #if os(macOS)
        .frame(width: 560, height: 600)
        #endif
    }
}

/// A row for an entry point ("2 passkeys à recréer"), shown only while the list is not empty.
/// `action` opens the guided screen; without one, the row presents `PasskeyMigrationSheet` itself.
struct PasskeyMigrationEntry: View {
    @Environment(AppModel.self) private var model
    /// Drawn as its own card (the import sheet); false for a row inside a list or card.
    var boxed = false
    var action: (() -> Void)?
    @State private var presenting = false

    var body: some View {
        _ = model.session.summariesRevision
        let count = PasskeyMigrationTracking.pending(model.session).count
        return Group {
            if count > 0 {
                Button {
                    if let action { action() } else { presenting = true }
                } label: {
                    HStack(spacing: Theme.Space.m) {
                        Text(PasskeyMigrationText.entry(count))
                            .font(.headline)
                            .foregroundStyle(.primary)
                        Spacer(minLength: 0)
                        RXChevron()
                    }
                    .contentShape(.rect)
                    .padding(boxed ? Theme.Space.l : 0)
                    .background(
                        boxed ? Theme.RX.Palette.cardBackground.color : .clear, in: .rect(cornerRadius: Theme.Radius.card, style: .continuous))
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("passkeyMigration.entry")
                .sheet(isPresented: $presenting) { PasskeyMigrationSheet() }
            }
        }
    }
}
