import DesignKit
import SwiftUI
import VaultKit

/// The one editor of the 26 types (spec 6.4), in cards (spec 2026-11-13): the header (icon menu,
/// title), the main card, the other template sections, then the movable cards (websites and free
/// sections, ☰ handles), "+ Ajouter plus", notes, places, tags and options. A validation error shows
/// under its field and the form scrolls to it. "Annuler" asks before dropping changes.
struct ItemEditorView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @State private var editor: ItemEditorModel
    @State private var confirmDiscard = false
    /// The generator asked by a password field (presented here, not from the field's row).
    @State private var generatorRequest: GeneratorRequest?
    /// A passkey whose removal waits for "Supprimer la passkey ?" (section id, row key).
    @State private var passkeyRemoval: PasskeyRemoval?
    @FocusState private var titleFocused: Bool
    /// The keyboard chain (iOS): the field that has the keyboard, the field asked to take it, and
    /// where to scroll for it.
    @State private var chainFocus: String?
    @State private var focusRequest: EditorFocusRequest?
    @State private var chainScroll: String?
    @Environment(\.rxCards) private var rxCards
    #if os(macOS)
    @Environment(\.macGlass) private var macGlass
    #endif
    /// "Ajouter un lieu": the place search sheet.
    @State private var searchingPlace = false
    private let onDone: (FfiItem?) -> Void

    init(draft: ItemDraft, isNew: Bool, onDone: @escaping (FfiItem?) -> Void) {
        _editor = State(initialValue: ItemEditorModel(draft: draft, isNew: isNew))
        self.onDone = onDone
    }

    private var item: FfiItem { editor.draft.item }

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: rxCards ? Theme.RX.Space.l : Theme.Space.l) {
                    EditorHeader(editor: editor, titleFocused: $titleFocused)
                    #if os(iOS)
                    // A new card: read it from a screenshot of the bank app instead of typing it.
                    if editor.isNew, editor.draft.item.itemType == .creditCard {
                        CardCaptureCard { card, virtual in
                            editor.draft.apply(card, virtual: virtual)
                            if editor.draft.item.title.trimmingCharacters(in: .whitespaces).isEmpty {
                                editor.draft.item.title = card.suggestedTitle
                            }
                            titleFocused = false
                        }
                    }
                    #endif
                    if let error = editor.generalError {
                        EditorCard {
                            Label(error, systemImage: "exclamationmark.triangle.fill")
                                .foregroundStyle(Theme.RX.Palette.negative.color)
                                .editorRowPadding()
                        }
                    }
                    // The chip section of a passport is the reader's, never edited by hand.
                    ForEach(editor.draft.editableTemplateSections, id: \.id) { section in
                        TemplateSectionCard(editor: editor, section: section) { sectionID, key in
                            passkeyRemoval = PasskeyRemoval(sectionID: sectionID, key: key)
                        }
                    }
                    movableCards
                    AddMoreCard(editor: editor) { searchingPlace = true }
                    notesCard
                    if !item.locations.isEmpty { locationsCard }
                    VStack(alignment: .leading, spacing: Theme.Space.s) {
                        TagEditor(draft: $editor.draft).padding(.horizontal, Theme.Space.l)
                    }
                    optionsCard
                }
                // The rows' own controls stay neutral: the accent is for Enregistrer and the switches.
                .tint(Theme.RX.Palette.textPrimary.color)
                #if os(macOS)
                // The detail's readable column, so editing keeps every card in place.
                .frame(maxWidth: ItemDetailView.macReadableWidth)
                .padding(.horizontal, macGlass ? Theme.Space.l : Theme.Space.xl)
                .padding(.trailing, macGlass ? MacGlass.inset : 0)
                #else
                .padding(.horizontal, Theme.Space.xl)
                .frame(maxWidth: 760)
                #endif
                .padding(.vertical, Theme.Space.xl)
                .frame(maxWidth: .infinity)
                #if os(macOS)
                .textFieldStyle(.plain)
                #endif
            }
            #if !os(visionOS)
            .scrollDismissesKeyboard(.interactively)
            #endif
            #if os(macOS)
            // Fields scrolling up fade out under the toolbar instead of running behind Annuler and
            // Enregistrer (they float without glass of their own). RX: a soft fade, so the
            // title bar stays see-through with no band behind it.
            .scrollEdgeEffectStyle(rxCards ? .soft : .hard, for: .top)
            .scrollIndicators(.never)
            #endif
            .defaultScrollAnchor(.top)
            .groupedScreen()
            .environment(\.requestGenerator) { request in generatorRequest = request }
            .sheet(isPresented: $searchingPlace) {
                LocationSearchSheet(accuracy: item.itemType == .router ? WifiProximity.placeAccuracy : nil) { place in
                    withAnimation(FoldMotion.animation(reduceMotion: reduceMotion)) { editor.draft.item.locations.append(place) }
                }
            }
            .sheet(item: $generatorRequest) { request in
                GeneratorSheet(onUse: { _ in }, onUseWithBits: { text, bits in request.apply(text, bits) })
            }
            .task {
                // On the Mac the notes' text view takes the first responder when the editor
                // appears and scrolls the form down to it: start from the title instead.
                try? await Task.sleep(for: .milliseconds(120))
                proxy.scrollTo(ItemEditorModel.titleAnchor, anchor: .top)
                if editor.isNew { titleFocused = true }
            }
            .onChange(of: chainScroll) { _, anchor in
                guard let anchor else { return }
                withAnimation(Motion.layout(reduceMotion: reduceMotion)) { proxy.scrollTo(anchor, anchor: .center) }
                chainScroll = nil
            }
            .onChange(of: editor.scrollRequest) {
                guard let anchor = editor.errorAnchor else { return }
                withAnimation(Motion.layout(reduceMotion: reduceMotion)) { proxy.scrollTo(anchor, anchor: .center) }
                if anchor == ItemEditorModel.titleAnchor { titleFocused = true }
            }
        }
        #if os(iOS)
        .environment(\.editorFocusRequest, focusRequest)
        .environment(\.editorAdvance) { id in advance(from: id) }
        .environment(\.editorFieldFocused) { id in chainFocus = id }
        .onChange(of: titleFocused) { _, now in if now { chainFocus = EditorKeyboardChain.titleID } }
        #endif
        .navigationTitle(editor.isNew ? Text("Nouvel élément") : Text("item.edit.title"))
        #if os(iOS) || os(visionOS)
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(true)
        #endif
        #if os(iOS)
        // iOS 27 minimizes the navigation bar on scroll: Annuler and Enregistrer slid away as soon as
        // the form scrolled (a Return moving to the next field is enough). The editor keeps its bar,
        // and gives the tab bar's room to the form.
        .modifier(EditorBarStaysPut())
        .toolbar(.hidden, for: .tabBar)
        #endif
        .toolbar {
            #if os(macOS)
            // Right of the detail column: Annuler as quiet text, Enregistrer as one accent capsule. Each
            // item keeps out of the toolbar's shared glass, which fused them into one heavy pill.
            ToolbarSpacer(.flexible)
            ToolbarItem(placement: .primaryAction) {
                cancelButton.buttonStyle(QuietToolbarButtonStyle())
            }
            .sharedBackgroundVisibility(.hidden)
            ToolbarItem(placement: .primaryAction) {
                saveButton.buttonStyle(AccentCapsuleButtonStyle())
            }
            .sharedBackgroundVisibility(.hidden)
            #else
            ToolbarItem(placement: .cancellationAction) { cancelButton.tint(.primary) }
            // The one accent of the page.
            ToolbarItem(placement: .confirmationAction) {
                saveButton.sheetConfirmStyle()
            }
            #endif
            #if os(iOS)
            // Number and phone pads have no Return: the bar above the keyboard moves on or closes it.
            ToolbarItemGroup(placement: .keyboard) {
                Spacer()
                Button("editor.keyboard.next") { advance(from: chainFocus ?? EditorKeyboardChain.titleID) }
                    .tint(.primary)
                    .disabled(nextFocus(after: chainFocus ?? EditorKeyboardChain.titleID) == nil)
                    .accessibilityIdentifier("editor.keyboard.next")
                Button("common.ok") { dismissKeyboard() }
                    .fontWeight(.semibold)
                    .tint(.primary)
                    .accessibilityIdentifier("editor.keyboard.done")
            }
            #endif
        }
        // The same question as every other way out of the editor (`DiscardConfirmation`).
        .confirmationDialog("editor.unsaved.title", isPresented: $confirmDiscard, titleVisibility: .visible) {
            Button("editor.unsaved.save", action: save)
                // On iOS the default action writes black on the accent: Return is the Mac's.
                #if os(macOS)
                .keyboardShortcut(.defaultAction)
                #endif
                .accessibilityIdentifier("discard.save")
            Button("editor.unsaved.discard", role: .destructive) { onDone(nil) }
                .accessibilityIdentifier("discard.confirm")
            Button("app.keepEditing", role: .cancel) {}
                .accessibilityIdentifier("discard.keepEditing")
        } message: {
            Text("browse.changesToItemArent")
        }
        .confirmationDialog(
            "Supprimer la passkey ?",
            isPresented: Binding(get: { passkeyRemoval != nil }, set: { if !$0 { passkeyRemoval = nil } }),
            titleVisibility: .visible, presenting: passkeyRemoval
        ) { removal in
            Button("item.deletePasskey", role: .destructive) {
                if let i = editor.index(of: removal.key, sectionID: removal.sectionID) {
                    editor.removePasskey(sectionID: removal.sectionID, fieldIndex: i)
                }
                passkeyRemoval = nil
            }
            .accessibilityIdentifier("editor.passkey.confirmRemove")
            Button("Annuler", role: .cancel) { passkeyRemoval = nil }
        } message: { _ in
            Text("item.onceSaveWontAble")
        }
        .interactiveDismissDisabled(editor.isDirty)
        // A lock or a navigation asks first while the draft has unsaved changes (`AppModel.perform`).
        .onChange(of: editor.isDirty, initial: true) { _, dirty in model.editorDirty = dirty }
        .onDisappear {
            model.editorDirty = false
            model.editorDisappeared()
            // A removed field's Undo holds its value (a password, a seed): it goes with the editor.
            model.dropToastActions(owner: editor)
        }
        .onChange(of: model.saveRequest) { save() }
        // Typing counts as activity: a long edit does not auto-lock under the user's fingers.
        .onChange(of: editor.draft) { model.session.noteActivity() }
        .task {
            #if DEBUG
            // Captures (`-OnePassDebugLongNote YES`): a 50 000 character note.
            if UserDefaults.standard.bool(forKey: "OnePassDebugLongNote") {
                let line = "The quick brown fox jumps over the lazy dog, again and again.\n"
                editor.draft.item.notes = String(repeating: line, count: 50_000 / line.count)
            }
            if UserDefaults.standard.bool(forKey: "OnePassDebugAutoSave") {
                try? await Task.sleep(for: .milliseconds(600))
                save()
                return
            }
            #endif
            guard editor.isNew else { return }
            try? await Task.sleep(for: .milliseconds(350))
            titleFocused = true
        }
    }

    private var cancelButton: some View {
        Button("Annuler", action: cancel)
            .keyboardShortcut(.cancelAction)
            .accessibilityIdentifier("editor.cancel")
    }

    /// ⌘S is the "Enregistrer" menu command (`BrowseCommands`). While saving, a small spinner
    /// takes the label's place at the same width.
    private var saveButton: some View {
        Button(action: save) {
            ZStack {
                Text("Enregistrer").opacity(editor.saving ? 0 : 1)
                if editor.saving {
                    ProgressView().controlSize(.small)
                }
            }
        }
        .disabled(editor.saving)
        .accessibilityLabel(Text("Enregistrer"))
        .accessibilityIdentifier("editor.save")
    }

    // MARK: - Keyboard chain (iOS)

    /// The typed rows in screen order, after the title: the template cards, then the free sections
    /// in their order. Each with its scroll anchor.
    private var focusOrder: [(id: String, anchor: String)] {
        var order: [(id: String, anchor: String)] = [(EditorKeyboardChain.titleID, ItemEditorModel.titleAnchor)]
        func add(_ section: FfiSection, rows: [(position: Int, key: UUID)]) {
            for row in rows where section.fields.indices.contains(row.position) {
                guard EditorFieldRow.isTyped(section.fields[row.position].kind) else { continue }
                order.append((EditorFieldRow.focusID(sectionID: section.id, key: row.key),
                              ItemEditorModel.anchor(sectionID: section.id, fieldIndex: row.position)))
            }
        }
        for section in editor.draft.editableTemplateSections {
            add(section, rows: editor.shownRows(section))
        }
        for slot in editor.slots {
            guard case .section(let id) = slot, let section = item.sections.first(where: { $0.id == id }) else { continue }
            add(section, rows: editor.shownRows(section))
        }
        return order
    }

    private func nextFocus(after id: String) -> (id: String, anchor: String)? {
        let order = focusOrder
        guard let index = order.firstIndex(where: { $0.id == id }), order.indices.contains(index + 1) else { return nil }
        return order[index + 1]
    }

    /// Return or "Suivant": the next typed row takes the keyboard; after the last one it closes.
    private func advance(from id: String) {
        guard let next = nextFocus(after: id) else {
            dismissKeyboard()
            return
        }
        chainScroll = next.anchor
        if next.id == EditorKeyboardChain.titleID {
            titleFocused = true
        } else {
            titleFocused = false
            focusRequest = EditorFocusRequest(target: next.id, serial: (focusRequest?.serial ?? 0) + 1)
        }
    }

    private func dismissKeyboard() {
        titleFocused = false
        #if os(iOS)
        UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
        #endif
        chainFocus = nil
    }

    // MARK: - Cards

    /// The websites card and the free sections, in their order, each with its ☰ handle.
    private var movableCards: some View {
        ReorderableStack(
            items: editor.slots.map(SlotID.init), spacing: Theme.Space.l,
            accessibilityName: { slot in Text(verbatim: name(of: slot.slot)) },
            handleIdentifier: { slot in
                switch slot.slot {
                case .websites: "editor.reorder.websites"
                case .section(let id): "editor.reorder.\(id)"
                }
            },
            onMove: { from, to in editor.moveSlot(from: from, to: to) }
        ) { slot, handle in
            switch slot.slot {
            case .websites: WebsitesCard(editor: editor, handle: handle)
            case .section(let id): FreeSectionCard(editor: editor, sectionID: id, handle: handle)
            }
        }
    }

    private func name(of slot: EditorSlot) -> String {
        switch slot {
        case .websites: String(localized: "app.website")
        case .section(let id): item.sections.first { $0.id == id }?.label ?? ""
        }
    }

    private struct SlotID: Identifiable {
        let slot: EditorSlot
        var id: EditorSlot { slot }
    }

    /// The item's places (`FfiItem.locations`, read by "À proximité"): a map per place with a remove
    /// button, then the row that adds another. The first one comes from "Ajouter plus".
    private var locationsCard: some View {
        EditorCard {
            ForEach(Array(item.locations.enumerated()), id: \.offset) { index, location in
                PlaceBlock(location: location) {
                    RemoveRowButton {
                        withAnimation(FoldMotion.animation(reduceMotion: reduceMotion)) {
                            guard editor.draft.item.locations.indices.contains(index) else { return }
                            editor.draft.item.locations.remove(at: index)
                        }
                    }
                    .accessibilityLabel(Text("Retirer \(location.label)"))
                    .accessibilityIdentifier("editor.location.remove.\(index)")
                }
                .accessibilityIdentifier("editor.location.\(index)")
                CardDivider()
            }
            AddRowButton(title: String(localized: "item.addPlace")) { searchingPlace = true }
                .accessibilityIdentifier("editor.location")
        }
    }

    private var notesCard: some View {
        EditorCard {
            VStack(alignment: .leading, spacing: Theme.Space.xs) {
                EditorLabel(String(localized: "item.notes")).accessibilityHidden(true)
                NotesEditor(notes: $editor.draft.item.notes) {
                    chainFocus = EditorKeyboardChain.notesID
                    chainScroll = EditorKeyboardChain.notesID
                }
            }
            .editorRowPadding()
        }
        .id(EditorKeyboardChain.notesID)
    }

    /// Where the item lives and how it behaves: vault, favorite, Watch, confirmation.
    private var optionsCard: some View {
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            EditorCard {
                // Side by side at the accessibility sizes, "Coffre" broke mid-word.
                let row = dynamicTypeSize.isAccessibilitySize
                    ? AnyLayout(VStackLayout(alignment: .leading, spacing: Theme.Space.xs)) : AnyLayout(HStackLayout())
                row {
                    Text("term.vault").accessibilityHidden(true)
                    if !dynamicTypeSize.isAccessibilitySize { Spacer() }
                    VaultPicker(vaultID: $editor.targetVaultID).labelsHidden().fixedSize()
                        .accessibilityLabel(Text("term.vault"))
                }
                .editorRowPadding()
                CardDivider()
                OptionToggle(title: "Favori", isOn: $editor.draft.item.favorite)
                    .accessibilityIdentifier("editor.favorite")
                CardDivider()
                OptionToggle(title: "Sur l'Apple Watch", isOn: $editor.draft.item.onWatch)
                    .accessibilityIdentifier("editor.onWatch")
                CardDivider()
                OptionToggle(title: "Confirmer avant d'afficher", isOn: $editor.draft.item.reprompt)
                    .help("item.faceIdTouchId")
                    .accessibilityIdentifier("editor.reprompt")
            }
            // Travel Mode per item (spec 2026-11-02): hidden leaves the device, extra protection asks
            // for the password and biometrics while travelling.
            EditorCard {
                OptionToggle(title: "item.travel.hidden", isOn: $editor.draft.item.travelHidden)
                    .help("item.travel.hidden.help")
                    .accessibilityIdentifier("editor.travelHidden")
                CardDivider()
                OptionToggle(title: "item.travel.guard", isOn: $editor.draft.item.travelGuard)
                    .help("item.travel.guard.help")
                    .disabled(editor.draft.item.travelHidden)
                    .accessibilityIdentifier("editor.travelGuard")
            }
            Text(editor.draft.item.travelHidden
                ? "item.travel.footer.hidden"
                : "item.travel.footer")
                .font(.footnote)
                .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                .padding(.horizontal, Theme.Space.l)
        }
    }

    // MARK: - Bindings and actions

    /// A passkey row waiting for the removal confirmation.
    private struct PasskeyRemoval: Equatable {
        var sectionID: String
        var key: UUID
    }

    private func cancel() {
        if editor.isDirty {
            confirmDiscard = true
        } else {
            onDone(nil)
        }
    }

    private func save() {
        Task {
            let saved = await editor.save(with: model.session)
            if let saved { onDone(saved) }
            // "Enregistrer" of the unsaved changes confirmation: its action follows a saved draft.
            model.editorSaveFinished(saved: saved != nil)
        }
    }
}

/// Picks the control for a field kind (table of spec 6.4).
struct FieldEditor: View {
    let field: FfiField
    let itemType: FfiItemType
    let ownID: String
    @Binding var value: FfiFieldValue

    var body: some View {
        switch field.kind {
        case .text, .email, .phone, .url:
            TextFieldEditor(field: field, value: $value)
        case .concealed, .password, .otp, .mnemonic:
            SecretFieldEditor(field: field, value: $value)
        case .sshKey:
            SshKeyEditor(field: field, value: $value)
        case .date:
            DateFieldEditor(field: field, value: $value)
        case .monthYear:
            MonthYearEditor(field: field, value: $value)
        case .number:
            NumberEditor(field: field, value: $value)
        case .money:
            MoneyEditor(field: field, value: $value)
        case .address:
            AddressEditor(field: field, value: $value)
        case .menu:
            MenuFieldEditor(field: field, itemType: itemType, value: $value)
        case .itemLink:
            ItemLinkPicker(field: field, ownID: ownID, value: $value)
        case .barcode:
            BarcodeEditor(field: field, value: $value)
        case .location:
            LocationEditor(field: field, value: $value)
        case .passkey, .file:
            ReadOnlyFieldView(field: field)
        }
    }
}

/// The note's text area: as tall as its text, up to a height that still fits above the keyboard, then
/// it scrolls inside. Drawn whole, a 50 000 character note froze the page, and the end of a long
/// one ran under the keyboard.
private struct NotesEditor: View {
    @Binding var notes: String
    /// The caret arrived, or the text area grew under it: keep it on screen.
    let onReveal: () -> Void
    @FocusState private var focused: Bool
    @ScaledMetric(relativeTo: .body) private var minHeight: CGFloat = 48
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var sizeClass
    private var maxHeight: CGFloat { sizeClass == .regular ? 320 : 240 }
    #else
    private var maxHeight: CGFloat { 320 }
    #endif

    var body: some View {
        // An invisible copy of the text gives the height; past the limit its opening is enough.
        Text(verbatim: notes.prefix(2_000) + "\u{200B}")
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(Self.insets)
            .hidden()
        .frame(minHeight: minHeight, maxHeight: maxHeight, alignment: .top)
        .clipped()
        .overlay {
            // No inner box: the note reads as part of its card.
            TextEditor(text: $notes)
                .scrollContentBackground(.hidden)
                .scrollIndicators(.never)
                .focused($focused)
                .accessibilityLabel(Text("item.notes"))
                .accessibilityIdentifier("editor.notes")
        }
        .font(.body)
        // The text lines up with the card's label.
        .padding(.horizontal, -Self.insets.leading)
        #if os(iOS)
        .onChange(of: focused) { _, now in
            guard now else { return }
            Task {
                // Once the keyboard is up: before, there was nothing to scroll away from.
                try? await Task.sleep(for: .milliseconds(400))
                if focused { onReveal() }
            }
        }
        .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { _ in
            if focused { onReveal() }
        }
        #endif
    }

    /// The text view's own margins, so the copy wraps where the text does.
    #if os(macOS)
    private static let insets = EdgeInsets(top: 0, leading: 5, bottom: 0, trailing: 5)
    #else
    private static let insets = EdgeInsets(top: 8, leading: 5, bottom: 8, trailing: 5)
    #endif
}

/// A switch row of the options card: the title on the left, the switch on the right.
private struct OptionToggle: View {
    let title: LocalizedStringKey
    @Binding var isOn: Bool

    var body: some View {
        // The name sits on the switch itself (`NamedToggle` says why).
        Toggle(isOn: $isOn) {
            Text(title).frame(maxWidth: .infinity, alignment: .leading).accessibilityHidden(true)
        }
        .accessibilityLabel(Text(title))
        .toggleStyle(.switch)
        .tint(Theme.accent)
        .editorRowPadding()
    }
}

/// Ids of the editor's keyboard chain that are not field rows.
enum EditorKeyboardChain {
    static let titleID = "title"
    static let notesID = "notes"
}

#if os(iOS)
/// The editor's navigation bar never minimizes on scroll (iOS 27 and later).
private struct EditorBarStaysPut: ViewModifier {
    func body(content: Content) -> some View {
        if #available(iOS 27.0, *) {
            content.toolbarMinimizationBehavior(.never, for: .navigationBar)
        } else {
            content
        }
    }
}
#endif
