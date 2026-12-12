import CoreImage
import CoreImage.CIFilterBuiltins
import DesignBridgeKit
import DesignKit
import GlanceKit
import SwiftUI
import VaultKit
#if os(macOS)
import AppKit
#else
import UIKit
#endif

/// Detail of one item, shared by iPhone, iPad and Mac (mockups `PhoneItem` and `Main`): header,
/// non-empty fields by section, websites, tags, Markdown notes, dates, link to previous passwords,
/// and the item menu. Edition replaces the detail in place (`AppModel.editing`). The full item lives
/// in this view's state only (dropped with the view, and the whole tree goes away on lock).
/// A `reprompt` item asks for biometrics or the master password before showing anything.
struct ItemDetailView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openURL) private var openURL
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    private let ref: ItemRef
    /// Shown in its own window ("Ouvrir dans une nouvelle fenêtre"): read only, "Modifier" goes back
    /// to the main window, whose editing state is global.
    private let standalone: Bool

    @State private var item: FfiItem?
    @State private var loadError: DBLoadError?
    /// The item the screen shows now. The Mac split view reuses this view across selections, so a
    /// late Undo or Retry compares against it before it reloads an item that is no longer shown.
    @State private var shownRef: ItemRef?
    /// Where the websites card sits among the free sections (per device, set by the editor).
    @AppStorage(EditorLayout.websitesSlotKey) private var websitesSlot = 0
    /// The RX look (Réglages > Général > Nouveau design): quick actions under the header, RX cards.
    @AppStorage(RXDesign.storageKey, store: AppModel.browseDefaults) private var rxDesign = RXDesign.launchDefault
    #if os(macOS)
    @Environment(\.macGlass) private var macGlass
    #endif
    @State private var actionError: String?
    @State private var confirmDelete = false
    // Reprompt.
    @State private var confirmed = false
    @State private var askPassword = false
    @State private var password = ""
    @State private var repromptError: String?
    @State private var checking = false
    /// Travel Mode extra protection (spec 2026-11-02): each of the two checks passed.
    @State private var presencePassed = false
    @State private var passwordPassed = false
    /// "Modifier" was pressed on a reprompt item: edit once confirmed.
    @State private var editAfterConfirm = false
    /// While editing, a remote change replaced the stored item the editor started from.
    @State private var remoteVersion: FfiItem?
    /// The footer's timeline is shown.
    @State private var showDates = false
    /// Timeline of the footer, loaded with the item (labels and dates only, never a value).
    @State private var timeline: [FfiTimelineEvent] = []
    /// Key-use log of the "Utilisation" section, tagged with its item so a switch never shows the
    /// previous item's log (newest first; labels, clients and devices only, never a value).
    @State private var keyUses: (itemID: String, uses: [FfiKeyUse]) = ("", [])
    /// The item's agent policy ("Agents IA"), loaded with the key-use log.
    @State private var agentPolicy: (itemID: String, policy: FfiAgentPolicy?) = ("", nil)
    /// "Copier en JSON" asks first: the JSON holds every secret of the item.
    @State private var confirmCopyJSON = false
    /// "Fiche d'urgence" (OP-40): which fields of this item the emergency sheet shows.
    @State private var editingEmergency = false
    /// "Partager par lien" (OP-40), while `LinkShareFeature.isEnabled`.
    @State private var sharingByLink = false
    /// The identity color of the item shown (iPhone and iPad), computed once when the header
    /// reports its icon and keyed to the item so a switch never shows the previous tint.
    @State private var identity: (id: String, color: Color)?
    @Environment(\.colorScheme) private var colorScheme
    #if os(iOS) || os(visionOS)
    @Environment(\.horizontalSizeClass) private var sizeClass
    #endif

    /// `preloaded`: the item already read by the caller (the Mac detail column loads the next item
    /// before it swaps views), so the first frame is the item, not a spinner without wash or bar.
    init(ref: ItemRef, standalone: Bool = false, preloaded: FfiItem? = nil) {
        self.ref = ref
        self.standalone = standalone
        _item = State(initialValue: preloaded?.id == ref.itemID ? preloaded : nil)
    }

    private var editingHere: Bool { !standalone && model.editing }

    /// The RX centred header: iPhone, iPad and Mac with the switch on. The Mac's "Verre liquide"
    /// look puts the header on the left, beside the icon, like the mockup.
    private var rxHeader: Bool {
        #if os(macOS)
        rxDesign && !macGlass
        #elseif os(iOS)
        rxDesign
        #else
        false
        #endif
    }

    private var session: VaultSession { model.session }

    var body: some View {
        Group {
            if let item {
                if editingHere, !locked(item) {
                    ItemEditorView(draft: ItemDraft(item: item), isNew: false) { saved in
                        finishEditing(saved)
                    }
                } else {
                    detail(item)
                }
            } else if let loadError {
                DBErrorView(loadError) {
                    Task { await load() }
                }
                .accessibilityIdentifier("item.loadError")
            } else if rxHeader {
                // RX: the page colour while the item reads (a few ms). Skeleton bars flashed inside
                // the zoom from the row, then the content popped in over them (jank audit J11).
                Theme.RX.Palette.pageBackground.color
                    .ignoresSafeArea()
                    .overlay { DBDelayedSpinner() }
            } else {
                // Skeleton rows; the spinner shows only if the load takes more than 400 ms.
                DBLoadingView { DBSkeleton(rows: 4) }
            }
        }
        .task(id: ref) { await load() }
        .onChange(of: model.editRequest) {
            if !standalone, let item, model.selectedItem == ref { startEditing(item) }
        }
        // Leaving the detail ends its editor. Every way out the user takes while the draft has
        // unsaved changes (sidebar, another item, lock, quit) asks first (`AppModel.perform`), so
        // nothing dirty is left here by then.
        .onDisappear { if !standalone { model.editing = false } }
        // A remote change set was applied: show the stored item, or warn the editor (spec 8).
        .onChange(of: model.remoteRevision) {
            Task { await remoteChanged() }
        }
        // Same for a write of the AutoFill extension (a passkey added to this Login, for instance).
        .onChange(of: session.externalChangeRevision) {
            Task { await remoteChanged() }
        }
        // A chip read saved into this passport (Scanner la puce).
        .onChange(of: model.scanRevision) {
            Task { await reload(ref, keepOnFailure: true) }
        }
        .alert(
            "item.changedMeanwhile.title",
            isPresented: Binding(get: { remoteVersion != nil }, set: { if !$0 { remoteVersion = nil } })
        ) {
            Button("item.reload", role: .destructive) {
                if let remoteVersion { item = remoteVersion }
                remoteVersion = nil
                model.editing = false
            }
            Button("app.keepEditing", role: .cancel) { remoteVersion = nil }
        } message: {
            Text("item.ifSaveChangesWill")
        }
    }

    /// Not editing: the detail shows what the store now holds (or "introuvable"). Editing: the draft
    /// is kept, and the user chooses between reloading and overwriting.
    private func remoteChanged() async {
        guard let current = item, session.state == .unlocked else { return }
        let target = ItemRef(vaultID: current.vaultId, itemID: current.id)
        guard editingHere else {
            await reload(target)
            return
        }
        guard let stored = try? await session.loadItem(vaultID: target.vaultID, itemID: target.itemID),
            stored != current
        else { return }
        if editingHere { remoteVersion = stored } else { item = stored }
    }

    private func locked(_ item: FfiItem) -> Bool { guarded(item) && !confirmed }

    /// Asks Face ID, Touch ID or the password before showing anything: "always ask" items, Travel
    /// guarded items, and sensitive items once a Watch tap opened the vault (OP-42).
    private func guarded(_ item: FfiItem) -> Bool {
        item.reprompt || travelGuarded(item) || session.needsLocalAuthAfterWatch(item)
    }

    /// Behind extra protection while travelling: the master password and, when the device has
    /// them, Face ID or Touch ID, both, every time the detail opens.
    private func travelGuarded(_ item: FfiItem) -> Bool { item.travelGuard && session.isTravelling }

    // MARK: - Detail

    #if os(iOS) || os(macOS)
    /// The brand color of a card network, else the icon's average, else the category color.
    private func identityColor(_ item: FfiItem, icon: Data?) -> Color {
        IdentityTint.color(
            brand: item.itemType == .creditCard ? item.cardBrandName : nil,
            siteIcon: icon.flatMap(ItemIcon.filled),
            category: ItemCategory.of(item.itemType).color)
    }

    /// Two soft glows from the top corners (status bar included), in a box 58% of the screen tall.
    /// Flat fallback is no wash at all.
    private func identityWash(_ item: FfiItem) -> some View {
        let color = identity.flatMap { $0.id == item.id ? $0.color : nil } ?? identityColor(item, icon: nil)
        let glows = Theme.Wash.identityGlows(color, dark: colorScheme == .dark)
        return Color.clear
            .containerRelativeFrame(.vertical) { height, _ in height * 0.58 }
            .washBackground(glows.trailing, flat: .clear, in: Rectangle())
            .washBackground(glows.leading, flat: .clear, in: Rectangle())
            .ignoresSafeArea(edges: .top)
            .allowsHitTesting(false)
            .accessibilityHidden(true)
    }
    #endif

    /// Gap between the header, the cards and the footer: the scale's section gap everywhere.
    private static let sectionSpacing: CGFloat = Theme.Space.betweenSections

    /// Mac: the widest the detail's column gets (header and cards), whatever the pane's width.
    /// The editor uses it too, so switching to edit keeps every card in place.
    static let macReadableWidth: CGFloat = 600

    private func detail(_ item: FfiItem) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Self.sectionSpacing) {
                #if os(iOS) || os(macOS)
                ItemHeader(item: item, centered: rxHeader) { icon in
                    // The icon's tint replaces the category's: eased, never a jump.
                    withAnimation(.easeInOut(duration: 0.25)) { identity = (item.id, identityColor(item, icon: icon)) }
                }
                    .id(item.id)
                    .padding(.horizontal, Theme.Space.xs)
                    .padding(.bottom, Theme.Space.xs)
                #else
                ItemHeader(item: item)
                    .padding(.horizontal, Theme.Space.xs)
                    .padding(.bottom, Theme.Space.xs)
                #endif
                #if os(iOS) || os(macOS)
                if rxDesign, rxHeader, !locked(item), item.trashedAt == nil {
                    rxQuickActions(item)
                }
                #endif
                if let actionError {
                    EditorCard {
                        Label(actionError, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .editorRowPadding()
                    }
                }
                if item.trashedAt != nil {
                    banner("Dans Supprimés récemment : effacé définitivement après 30 jours.", systemImage: "trash")
                } else if item.archived {
                    banner("Archivé : n'apparaît plus dans les listes ni dans les suggestions.", systemImage: "archivebox")
                }
                if locked(item) {
                    repromptSection(item)
                } else {
                    if let offer = SiteSetupOffer.offers(for: item, report: model.watchtower.report).first {
                        SiteSetupBanner(offer: offer) { setWatchtowerExclusion(offer.kind.rawValue, excluded: true, item) }
                            .id(offer.kind)
                    }
                    if let warning = tripWarning(item) {
                        TripDocumentBanner(warning: warning)
                    }
                    if item.itemType == .document {
                        ForEach(DocumentCard.attachments(of: item), id: \.id) { attachment in
                            DocumentCard(attachment: attachment)
                        }
                    }
                    // A passport opens as a booklet above its fields (spec 2026-11-21 section 7).
                    if item.itemType == .passport {
                        PassportBooklet(item: item)
                            .id(item.id)
                    }
                    content(item)
                    ItemAttachmentsSection(item: item, editable: item.trashedAt == nil && !standalone) {
                        self.item = $0
                    }
                    if item.trashedAt == nil, !item.archived {
                        ItemWatchtowerSection(item: item, report: model.watchtower.report) { check, excluded in
                            setWatchtowerExclusion(check, excluded: excluded, item)
                        }
                    }
                    SecretRotationSection(
                        item: item,
                        editable: item.trashedAt == nil && !standalone,
                        changed: { await reloadAfterRotation(item) },
                        toast: { showToast($0) }
                    )
                    .id(item.id)
                    usageSections(item)
                }
                footer(item)
            }
            #if os(macOS)
            // One readable column, centred in the pane: the header and every card share it.
            .frame(maxWidth: Self.macReadableWidth)
            .padding(.horizontal, 28)
            #else
            .padding(.horizontal, Theme.Space.gutter(regularWidth: sizeClass == .regular))
            .frame(maxWidth: 760, alignment: .leading)
            #endif
            .padding(.vertical, Theme.Space.xl)
            .frame(maxWidth: .infinity)
        }
        .defaultScrollAnchor(.top)
        #if os(macOS)
        .scrollIndicators(.never)
        #endif
        #if os(iOS) || os(macOS)
        // A soft wash in the item's identity color, fixed at the top like the page's tint. It sits
        // under the content and the navigation bar, and never takes a touch. RX keeps it too: the
        // page takes the item's colour (Tesla red, a card's brand) instead of the generic orb.
        .background(alignment: .top) {
            identityWash(item)
        }
        #endif
        .groupedScreen()
        .environment(\.rxCards, rxDesign)
        .environment(\.openURL, OpenURLAction { url in
            // Links in notes and fields open only on a tap, and only web or mail links.
            ["http", "https", "mailto"].contains(url.scheme?.lowercased() ?? "") ? .systemAction : .discarded
        })
        // Copying the password or the code, opening the website: a use of this item.
        .environment(\.itemUseRef, ItemRef(vaultID: item.vaultId, itemID: item.id))
        .navigationTitle(item.title)
        #if os(iOS) || os(visionOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .toolbar { toolbar(item) }
        .sheet(isPresented: $editingEmergency) { EmergencyMarksSheet(item: item) }
        .sheet(isPresented: $sharingByLink) { LinkShareSheet(item: item) }
        .confirmationDialog(
            "Copier « \(item.title) » en JSON ?", isPresented: $confirmCopyJSON, titleVisibility: .visible
        ) {
            Button("item.copyAsJson") { copyJSON(item) }
                .accessibilityIdentifier("item.copyJSON.confirm")
            Button("Annuler", role: .cancel) {}
        } message: {
            Text("item.jsonContainsAllOf")
        }
        .confirmationDialog(
            "Supprimer définitivement « \(item.title) » ?", isPresented: $confirmDelete, titleVisibility: .visible
        ) {
            Button("item.deletePermanently", role: .destructive) {
                run(clearsSelection: true) {
                    try await session.deletePermanently(itemID: item.id, vaultID: item.vaultId)
                }
            }
            .accessibilityIdentifier("item.delete.confirm")
            Button("Annuler", role: .cancel) {}
        } message: {
            Text("item.cantUndone")
        }
        .simultaneousGesture(TapGesture().onEnded { session.noteActivity() })
    }

    #if os(iOS) || os(macOS)
    /// RX: the quick actions of the mock under the header: open the website, share. Copying the
    /// password or the one-time code is the field row and the code card (one entry point each).
    /// An action the item cannot do is left out.
    @ViewBuilder private func rxQuickActions(_ item: FfiItem) -> some View {
        let site = signInURL(item).flatMap(FieldValueView.openable)
        let ref = ItemRef(vaultID: item.vaultId, itemID: item.id)
        QuickActionRow {
            if DocumentDeadlines.isPaper(item.itemType) {
                Button {
                    model.presentDocument(ref)
                } label: {
                    QuickActionLabel(Text("documents.present.action"), systemImage: "person.text.rectangle")
                }
                .accessibilityIdentifier("rx.item.present")
            }
            if let site {
                Button {
                    model.noteItemUse(ref, action: nil, field: "")
                    openURL(site)
                } label: {
                    QuickActionLabel(Text("rx.item.action.open"), systemImage: "globe")
                }
                .accessibilityIdentifier("rx.item.open")
            }
            ShareLink(item: ItemShare.text(item), subject: Text(item.title)) {
                QuickActionLabel(Text("common.share"), systemImage: "square.and.arrow.up")
            }
            .accessibilityIdentifier("rx.item.share")
        }
        .rxPress()
    }
    #endif

    /// The soonest planned trip this passport or ID card will not do for (spec 2026-12-04
    /// documents-ready, section 3.1). Trips come from Travel Mode's local list only.
    private func tripWarning(_ item: FfiItem) -> TripDocumentWarning? {
        guard item.trashedAt == nil, !item.archived, TripDocumentCheck.types.contains(item.itemType),
            let deadline = DocumentDeadlines.deadline(of: item)
        else { return nil }
        let warnings = TripDocumentCheck.warnings(
            deadlines: [deadline], trips: model.travel.trips, now: .now, calendar: .current)
        return TripDocumentCheck.first(for: item.id, in: warnings)
    }

    private func banner(_ text: LocalizedStringKey, systemImage: String) -> some View {
        Label(text, systemImage: systemImage)
            .font(.callout)
            .foregroundStyle(.secondary)
            .padding(.horizontal, Theme.Space.l)
    }

    /// One section's card: its small capitals label and its filled fields (a login's first card
    /// also carries its sign-in account and "Ajouter une passkey").
    @ViewBuilder private func sectionCard(
        _ section: FfiSection, item: FfiItem, loginCardID: String?, signIn: (provider: String, accountItemID: String)?
    ) -> some View {
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            if !section.label.isEmpty {
                // Small bold capitals above each card ("IDENTIFICATION", "ADRESSE").
                Text(section.displayLabel(itemType: item.itemType).uppercased())
                    .font(.caption.weight(.bold))
                    .tracking(0.6)
                    .foregroundStyle(.secondary)
                    .padding(.leading, Theme.Space.l)
                    .accessibilityAddTraits(.isHeader)
            }
            EditorCard {
                // A Document's files have their own preview card at the top.
                let isLoginCard = section.id == loginCardID
                // A login that signs in through a provider shows that account in place of its username.
                let fields = section.fields.filter {
                    !$0.value.isBlank && !(item.itemType == .document && $0.kind == .file)
                        && !(isLoginCard && signIn != nil && $0.id == "username")
                }
                if isLoginCard, let signIn {
                    SignInWithRow(provider: signIn.provider, accountItemID: signIn.accountItemID)
                }
                ForEach(Array(fields.enumerated()), id: \.offset) { index, field in
                    if index > 0 || (isLoginCard && signIn != nil) { CardDivider() }
                    FieldValueView(field: field, itemType: item.itemType) { showToast($0) }
                }
                // Only for a site known to accept passkeys: elsewhere the row would open a site
                // with nothing to enroll. The editor keeps the row for every login.
                if isLoginCard, item.trashedAt == nil, !item.archived,
                    PasskeySupport.siteAccepts(item, report: model.watchtower.report)
                {
                    if signIn != nil || !fields.isEmpty { CardDivider() }
                    AddPasskeyRow(item: item) { showToast(String(localized: "item.addWebsiteFirst")) }
                }
            }
        }
    }

    /// The websites, in a card like the fields and the notes around it, rows split by hairlines.
    @ViewBuilder private func websitesCard(_ item: FfiItem) -> some View {
        if !item.urls.isEmpty {
            EditorCard {
                ForEach(Array(item.urls.enumerated()), id: \.offset) { index, url in
                    if index > 0 { CardDivider() }
                    WebsiteRow(url: url, index: index, signInItemID: signInItemID(item)) { showToast($0) }
                        .padding(.vertical, Theme.Space.s)
                }
            }
        }
    }

    @ViewBuilder private func content(_ item: FfiItem) -> some View {
        // A login's first card always shows: its sign-in account (and "Ajouter une passkey" when the
        // site accepts passkeys) live there.
        let loginCardID = item.itemType == .login ? item.sections.first?.id : nil
        let signIn = item.signInProvider
        // The rotation sections (OP-26) show as the Rotation card, never as fields.
        let sections = item.sections.filter { !ItemDraft.isRotationSection($0.id) }.filter {
            $0.id == loginCardID
                || $0.fields.contains { !$0.value.isBlank && !(item.itemType == .document && $0.kind == .file) }
        }
        // Template sections first; the websites card and the free sections follow in the editor's
        // order (spec 2026-11-13: the websites card's place is a per-device preference).
        let free = Set(ItemDraft(item: item).freeSectionIDs)
        ForEach(sections.filter { !free.contains($0.id) }, id: \.id) { section in
            sectionCard(section, item: item, loginCardID: loginCardID, signIn: signIn)
        }
        // The join code sits right under the network's fields, before websites, notes and tags.
        if item.itemType == .router, let payload = WifiQR.payload(for: item) {
            WifiQRCard(item: item, ssid: WifiQR.ssid(of: item), payload: payload)
                .frame(maxWidth: .infinity)
                // Slow waves leave the 260 pt code plate (radius 22, see `qrSquare`) in the item's colour.
                .signalAmbience(tint: ItemCategory.of(item.itemType).color, source: CGSize(width: 260, height: 260),
                    sourceRadius: 22)
            if WifiAutoController.canJoinByHand, !standalone {
                WifiJoinButton(itemID: item.id).frame(maxWidth: .infinity)
            }
        }
        // Watch-only balances: what the Crypto screen watches of this wallet, and the derivation.
        if item.itemType == .cryptoWallet, !standalone {
            CryptoWalletWatchCard(item: item) { self.item = $0 }
        }
        let slots = EditorLayout.shownSlots(
            freeSectionIDs: ItemDraft(item: item).freeSectionIDs, shown: Set(sections.map(\.id)),
            websitesSlot: websitesSlot)
        ForEach(slots, id: \.self) { slot in
            switch slot {
            case .websites: websitesCard(item)
            case .section(let id):
                if let section = sections.first(where: { $0.id == id }) {
                    sectionCard(section, item: item, loginCardID: loginCardID, signIn: signIn)
                }
            }
        }
        if !item.notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            EditorCard {
                VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                    EditorLabel(String(localized: "item.notes"))
                    Text(Self.markdown(item.notes))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .accessibilityIdentifier("item.notes")
                }
                .padding(.horizontal, Theme.Space.l)
                .padding(.vertical, Theme.Space.m)
            }
        }
        // A place already shown by a location field of the item is not drawn a second time.
        let fieldPlaces = item.sections.flatMap(\.fields).compactMap { field -> FfiLocation? in
            if case .location(let place) = field.value { place } else { nil }
        }
        let places = item.locations.filter { place in
            !fieldPlaces.contains { abs($0.lat - place.lat) < 1e-6 && abs($0.lon - place.lon) < 1e-6 }
        }
        if !places.isEmpty {
            ItemPlacesCard(locations: places)
        }
        if !item.tags.isEmpty {
            EditorCard {
                VStack(alignment: .leading, spacing: Theme.Space.s) {
                    EditorLabel(String(localized: "item.tags"))
                    FlowLayout(spacing: Theme.Space.s) {
                        ForEach(item.tags, id: \.self) { tag in
                            Text(tag)
                                .font(.footnote.weight(.medium))
                                .padding(.horizontal, Theme.Space.m)
                                .padding(.vertical, Theme.Space.xs)
                                .background(Theme.accent.opacity(0.18), in: Capsule())
                        }
                    }
                    .accessibilityElement(children: .combine)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, Theme.Space.l)
                .padding(.vertical, Theme.Space.m)
            }
        }
    }

    /// "Modifié le ..." with a chevron; open, the item's timeline (newest first, on a vertical line
    /// with dots) and the link to the previous passwords.
    private func footer(_ item: FfiItem) -> some View {
        VStack(alignment: .leading, spacing: Theme.Space.m) {
            Button {
                withAnimation(FoldMotion.animation(reduceMotion: reduceMotion)) { showDates.toggle() }
            } label: {
                HStack(spacing: Theme.Space.s) {
                    Text("item.modified \(FieldDates.timestamp(item.updatedAt))")
                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.bold))
                        .rotationEffect(.degrees(showDates ? 90 : 0))
                }
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("item.dates")
            .accessibilityValue(showDates ? Text("item.expanded") : Text("item.collapsed"))
            if showDates {
                ItemTimelineView(events: timeline.isEmpty ? ItemTimelineView.fallback(item) : timeline)
                    .transition(FoldMotion.transition(reduceMotion: reduceMotion))
                if item.passwordHistoryCount > 0, !locked(item) {
                    NavigationLink {
                        PasswordHistoryView(ref: ItemRef(vaultID: item.vaultId, itemID: item.id))
                    } label: {
                        HStack(spacing: Theme.Space.xs) {
                            Image(systemName: "clock.arrow.circlepath").symbolRenderingMode(.hierarchical)
                            Text("item.viewPreviousVersions")
                            Text(verbatim: "(\(item.passwordHistoryCount))")
                            Image(systemName: "chevron.right").font(.caption2.weight(.bold))
                        }
                        .foregroundStyle(Theme.readableAccent)
                        .contentShape(.rect)
                    }
                    .buttonStyle(.plain)
                    .padding(.leading, Theme.Space.xl)
                    .accessibilityIdentifier("item.history")
                }
            }
        }
        .font(.footnote)
        // Secondary, not tertiary: the "Modifié le" line is a button.
        .foregroundStyle(.secondary)
        .padding(.horizontal, Theme.Space.l)
        .padding(.top, Theme.Space.xs)
        .task(id: TimelineKey(item: item, open: showDates)) {
            guard showDates, !locked(item) else { return }
            timeline = (try? await session.itemTimeline(vaultID: item.vaultId, itemID: item.id)) ?? []
        }
        // The "Utilisation" section's log: same trigger as the timeline, whatever the fold (the
        // section is hidden when the log is empty), and after a remote or extension write.
        .task(id: KeyUsesKey(item: item, unlocked: !locked(item), remote: model.remoteRevision,
                             external: session.externalChangeRevision)) {
            await loadKeyUses(item)
        }
    }

    /// A rotation rewrote the item's secret field and its rotation sections: show the new state.
    private func reloadAfterRotation(_ item: FfiItem) async {
        guard let fresh = try? await session.loadItem(vaultID: item.vaultId, itemID: item.id),
            self.item?.id == fresh.id
        else { return }
        self.item = fresh
    }

    private func loadKeyUses(_ item: FfiItem) async {
        guard !locked(item) else { return }
        let uses = (try? await session.itemKeyUses(vaultID: item.vaultId, itemID: item.id)) ?? []
        keyUses = (item.id, uses)
        let policy = try? await session.itemAgentPolicy(vaultID: item.vaultId, itemID: item.id)
        agentPolicy = (item.id, policy)
    }

    /// "Utilisation" (key-use log) and "Agents IA" (agent policy), split out of the body so the
    /// type checker keeps up with it.
    @ViewBuilder
    private func usageSections(_ item: FfiItem) -> some View {
        KeyUseSection(
            uses: keyUses.itemID == item.id ? keyUses.uses : [],
            editable: item.trashedAt == nil && !standalone,
            reload: { await loadKeyUses(item) },
            clear: { await clearKeyUses(item) }
        )
        .id(item.id)
        if item.trashedAt == nil {
            AgentPolicySection(
                policy: agentPolicy.itemID == item.id ? agentPolicy.policy : nil,
                editable: !standalone,
                agents: pairedAgents,
                save: { await saveAgentPolicy($0, item) },
                revoke: { await revokeAgentAccess(item) }
            )
            .id("agentPolicy-\(item.id)")
        }
    }

    /// Paired agents offered as picks in the agent policy editor: the Mac knows them, other
    /// devices offer none (ids can still be typed).
    private var pairedAgents: [FfiAgent] {
        #if os(macOS)
        model.developerAgents.agents
        #else
        []
        #endif
    }

    private func saveAgentPolicy(_ policy: FfiAgentPolicy, _ item: FfiItem) async {
        do {
            let saved = try await session.setItemAgentPolicy(vaultID: item.vaultId, itemID: item.id, policy: policy)
            agentPolicy = (item.id, saved)
        } catch {
            showToast(VaultError(error).localizedMessage)
        }
    }

    private func revokeAgentAccess(_ item: FfiItem) async {
        do {
            let saved = try await session.revokeItemAgentAccess(vaultID: item.vaultId, itemID: item.id)
            agentPolicy = (item.id, saved)
        } catch {
            showToast(VaultError(error).localizedMessage)
        }
    }

    private func clearKeyUses(_ item: FfiItem) async {
        do {
            try await session.clearKeyUses(vaultID: item.vaultId, itemID: item.id)
        } catch {
            showToast(VaultError(error).localizedMessage)
        }
        await loadKeyUses(item)
    }

    static func historyLabel(_ count: UInt32) -> String {
        count == 1
            ? String(localized: "item.n1PreviousVersion")
            : String(localized: "item.previousVersions \(count)")
    }

    /// Inline Markdown only (bold, italic, code, links); line breaks kept. Never opens anything itself.
    static func markdown(_ text: String) -> AttributedString {
        let options = AttributedString.MarkdownParsingOptions(interpretedSyntax: .inlineOnlyPreservingWhitespace)
        return (try? AttributedString(markdown: text, options: options)) ?? AttributedString(text)
    }

    // MARK: - Reprompt

    private func repromptSection(_ item: FfiItem) -> some View {
        EditorCard {
            VStack(spacing: Theme.Space.l) {
                Image(systemName: "lock.shield")
                    .symbolRenderingMode(.hierarchical)
                    .font(.system(size: 36))
                    .foregroundStyle(.tint)
                Text(travelGuarded(item)
                    ? "item.travel.guard.locked"
                    : "Cet élément demande une confirmation avant d'afficher son contenu.")
                    .multilineTextAlignment(.center)
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier(travelGuarded(item) ? "item.travelGuard.locked" : "item.reprompt.locked")
                if askPassword {
                    // No `.password` content type, emptied as it leaves the screen: iOS must never
                    // offer to save the master password.
                    SecretInputField(
                        title: String(localized: "Mot de passe maître"), text: $password,
                        onSubmit: { verifyPassword() }, bordered: true, identifier: "item.reprompt.password")
                        .privacySensitive()
                    Button("app.confirm") { verifyPassword() }
                        .buttonStyle(.borderedProminent)
                        .disabled(password.isEmpty || checking)
                        .accessibilityIdentifier("item.reprompt.confirm")
                } else {
                    Button("common.show") { Task { await confirmPresence() } }
                        .buttonStyle(.borderedProminent)
                        .accessibilityIdentifier("item.reprompt.show")
                }
                if let repromptError {
                    Text(repromptError).font(.footnote).foregroundStyle(.red)
                }
            }
            .frame(maxWidth: .infinity)
            .padding(Theme.Space.xl)
        }
    }

    private func confirmPresence() async {
        guard let item else { return }
        repromptError = nil
        if await session.confirmUserPresence(prompt: String(localized: "item.show \(item.title)")) {
            presencePassed = true
            if travelGuarded(item), !passwordPassed {
                askPassword = true
            } else {
                unlockReprompt()
            }
        } else {
            askPassword = true
        }
    }

    private func verifyPassword() {
        guard !password.isEmpty, !checking else { return }
        checking = true
        // Emptied on submission (success or not): the password lives on in a wiped buffer only (R5).
        let typed = SecretBytes(utf8: password)
        password = ""
        Task {
            defer {
                typed.wipe()
                checking = false
            }
            do {
                try await session.verifyMasterPassword(typed)
                passwordPassed = true
                if let item, travelGuarded(item), session.canUseBiometrics, !presencePassed {
                    // Extra protection: Face ID too, when the device has it.
                    askPassword = false
                    await confirmPresence()
                    if !presencePassed {
                        repromptError = String(localized: "item.travel.guard.needBiometrics")
                    }
                } else {
                    unlockReprompt()
                }
            } catch {
                repromptError = VaultError(error).localizedMessage
            }
        }
    }

    private func unlockReprompt() {
        confirmed = true
        askPassword = false
        password = ""
        if editAfterConfirm {
            editAfterConfirm = false
            model.editing = true
        }
    }

    // MARK: - Toolbar and actions

    @ToolbarContentBuilder private func toolbar(_ item: FfiItem) -> some ToolbarContent {
        #if os(macOS)
        // Actions on the right of the detail column (the search lives at the top of the list).
        ToolbarSpacer(.flexible)
        #endif
        #if os(macOS)
        // The vault as quiet text, then one glass group of same-size icons: Partager, Modifier,
        // Actions (separate glass pills of mixed sizes looked heavy and uneven).
        if item.trashedAt == nil {
            ToolbarItem(placement: .primaryAction) {
                VaultToolbarMenu(currentVaultID: item.vaultId) { vault in move(item, to: vault) }
            }
            .sharedBackgroundVisibility(.hidden)
        }
        // No glass pill: three quiet round icon buttons, the same weight as the vault label, each
        // with a soft circle under the pointer.
        if item.trashedAt == nil {
            ToolbarItem(placement: .primaryAction) {
                ShareLink(item: ItemShare.text(item), subject: Text(item.title)) {
                    Image(systemName: "square.and.arrow.up")
                }
                .buttonStyle(QuietIconButtonStyle())
                .help("common.share")
                .accessibilityLabel(Text("common.share"))
                .accessibilityIdentifier("item.share")
            }
            .sharedBackgroundVisibility(.hidden)
        }
        // A vault shared with this account in Read: nothing to edit (sharing spec 10.2).
        if item.trashedAt == nil, !isReadOnly(item) {
            ToolbarItem(placement: .primaryAction) {
                // ⌘E is the "Modifier" menu command (`BrowseCommands`).
                Button { startEditing(item) } label: { Image(systemName: "pencil") }
                    .buttonStyle(QuietIconButtonStyle())
                    .help("item.editE")
                    .accessibilityLabel(Text("common.edit"))
                    .accessibilityIdentifier("item.edit")
            }
            .sharedBackgroundVisibility(.hidden)
        }
        ToolbarItem(placement: .primaryAction) {
            Menu {
                menuContent(item)
            } label: {
                Image(systemName: "ellipsis")
            }
            .menuStyle(.button)
            .buttonStyle(QuietIconButtonStyle())
            .menuIndicator(.hidden)
            .help("app.actions")
            .accessibilityLabel(Text("app.actions"))
            .accessibilityIdentifier("item.menu")
        }
        .sharedBackgroundVisibility(.hidden)
        #else
        // The big header already names the item: no second title in the bar.
        ToolbarItem(placement: .principal) { Color.clear.frame(width: 1, height: 1) }
        // iPhone and iPad: three icons in one group. The vault is already under the title (its
        // badge), and "Déplacer…" sits in the actions menu. RX: Partager is a quick action under
        // the header, so the bar does not repeat it (one entry point per action).
        if item.trashedAt == nil, !(rxDesign && !locked(item)) {
            ToolbarItem(placement: .primaryAction) {
                ShareLink(item: ItemShare.text(item), subject: Text(item.title)) {
                    Label("common.share", systemImage: "square.and.arrow.up")
                }
                .accessibilityIdentifier("item.share")
            }
        }
        // Modifier stays in the bar in every look: only Partager moves to the quick actions in RX.
        if item.trashedAt == nil, !isReadOnly(item) {
            ToolbarItem(placement: .primaryAction) {
                Button("common.edit", systemImage: "pencil") { startEditing(item) }
                    .accessibilityIdentifier("item.edit")
            }
        }
        ToolbarItem(placement: .primaryAction) {
            Menu {
                menuContent(item)
            } label: {
                Label("app.actions", systemImage: "ellipsis")
            }
            .menuIndicator(.hidden)
            .accessibilityIdentifier("item.menu")
        }
        #endif
    }

    @ViewBuilder private func menuContent(_ item: FfiItem) -> some View {
        if item.trashedAt != nil {
            Button("app.restore", systemImage: "arrow.uturn.backward") {
                run { try await session.restoreItem(itemID: item.id, vaultID: item.vaultId) }
            }
            .accessibilityIdentifier("item.restore")
            Button("item.deletePermanently", systemImage: "trash.slash", role: .destructive) {
                confirmDelete = true
            }
            .accessibilityIdentifier("item.delete")
        } else {
            #if os(macOS)
            if !standalone {
                Button("item.openInNewWindow", systemImage: "macwindow.on.rectangle") {
                    openWindow(id: ItemWindow.id, value: ItemWindow.key(item))
                }
                .accessibilityIdentifier("item.openWindow")
                Divider()
            }
            #endif
            #if os(iOS)
            // A passport's chip read again: fills what is blank, keeps what the user typed (spec 6.1).
            if item.itemType == .passport, !isReadOnly(item), !locked(item), !standalone,
                UIDevice.current.userInterfaceIdiom == .phone
            {
                Button("scan.detail.scanChip", systemImage: "wave.3.right") { model.scanChip(of: item) }
                    .accessibilityIdentifier("item.scanChip")
                Divider()
            }
            #endif
            if DocumentDeadlines.isPaper(item.itemType), !locked(item) {
                Button("documents.present.action", systemImage: "person.text.rectangle") {
                    model.presentDocument(ItemRef(vaultID: item.vaultId, itemID: item.id))
                }
                .accessibilityIdentifier("item.present")
                Divider()
            }
            if let itemID = signInItemID(item), let site = signInURL(item) {
                Button("item.openAndSignIn", systemImage: "person.badge.key") {
                    WebsiteRow.openAndSignIn(itemID: itemID, rawURL: site, openURL: openURL) { showToast($0) }
                }
                .accessibilityIdentifier("item.openAndSignIn")
                Divider()
            }
            Button(
                item.favorite ? "Retirer des favoris" : "Ajouter aux favoris",
                systemImage: item.favorite ? "star.slash" : "star"
            ) {
                run { try await session.setFavorite(!item.favorite, itemID: item.id, vaultID: item.vaultId) }
            }
            .accessibilityIdentifier("item.favorite")
            MoveToVaultMenu(currentVaultID: item.vaultId, title: "Déplacer…") { vault in move(item, to: vault) }
            Button("item.duplicate", systemImage: "plus.square.on.square") { duplicate(item) }
                .accessibilityIdentifier("item.duplicate")
            Button("emergency.menu", systemImage: item.emergency ? "cross.case.fill" : "cross.case") {
                editingEmergency = true
            }
            .disabled(isReadOnly(item) || locked(item))
            .accessibilityIdentifier("item.emergency")
            if LinkShareFeature.isEnabled {
                Button("linkShare.menu", systemImage: "link.badge.plus") { sharingByLink = true }
                    .disabled(locked(item))
                    .accessibilityIdentifier("item.shareByLink")
            }
            Divider()
            Button("item.copyPrivateLink", systemImage: "link") {
                copyPlain(OnePassLink.item(vaultID: item.vaultId, itemID: item.id).url.absoluteString,
                          toast: String(localized: "item.privateLinkCopied"))
            }
            .accessibilityIdentifier("item.copyLink")
            Button("item.copyItemId", systemImage: "number") {
                copyPlain(item.id, toast: String(localized: "item.idCopied"))
            }
            .accessibilityIdentifier("item.copyID")
            Button("item.copyAsJson", systemImage: "curlybraces") { confirmCopyJSON = true }
                .disabled(locked(item))
                .accessibilityIdentifier("item.copyJSON")
            Divider()
            ShareLink(item: ItemShare.text(item), subject: Text(item.title)) {
                Label("item.share", systemImage: "square.and.arrow.up")
            }
            .accessibilityIdentifier("item.shareMenu")
            if item.archived {
                Button("app.unarchive", systemImage: "archivebox") {
                    run(success: String(localized: "root.unarchived \(item.title)"),
                        undo: { try await session.archive(itemID: item.id, vaultID: item.vaultId) }) {
                        try await session.unarchive(itemID: item.id, vaultID: item.vaultId)
                    }
                }
                .accessibilityIdentifier("item.unarchive")
            } else {
                Button("common.archive", systemImage: "archivebox") {
                    run(success: String(localized: "root.archived \(item.title)"),
                        undo: { try await session.unarchive(itemID: item.id, vaultID: item.vaultId) }) {
                        try await session.archive(itemID: item.id, vaultID: item.vaultId)
                    }
                }
                .accessibilityIdentifier("item.archive")
            }
            Button("common.delete", systemImage: "trash", role: .destructive) {
                run(clearsSelection: true, success: String(localized: "item.movedToRecentlyDeleted"),
                    undo: { try await session.restoreItem(itemID: item.id, vaultID: item.vaultId) }) {
                    try await session.trash(itemID: item.id, vaultID: item.vaultId)
                }
            }
            .accessibilityIdentifier("item.trash")
        }
    }

    private func move(_ item: FfiItem, to vault: FfiVault) {
        run(movedTo: vault.id, success: String(localized: "app.movedTo \(vault.meta.name)")) {
            try await session.move(itemID: item.id, from: item.vaultId, to: vault.id)
        }
    }

    private func copyPlain(_ text: String, toast: String) {
        session.copy(text, concealed: false)
        model.showToast(toast, kind: .info)
    }

    /// Every field, secrets included, through the concealed clipboard (local only, cleared after 90 s).
    private func copyJSON(_ item: FfiItem) {
        guard !locked(item), let json = ItemJSON.string(item) else { return }
        session.copy(json, concealed: true)
        // Secrets handed out: a key use (never a use of the item for its counter).
        model.noteItemKeyUse(ItemRef(vaultID: item.vaultId, itemID: item.id), action: .copied, field: "JSON")
        model.showToast(String(localized: "item.jsonCopiedClearedIn"))
    }

    /// A new item (new id from the new-item path) with the fields copied and " (copie)" after the
    /// title, saved, then shown. Passkeys and files are not copied: a passkey belongs to one item.
    private func duplicate(_ item: FfiItem) {
        Task {
            do {
                let fresh = try session.newItem(type: item.itemType, vaultID: item.vaultId)
                var copy = item
                copy.id = fresh.id
                copy.title = String(localized: "item.copy \(item.title)")
                copy.createdAt = fresh.createdAt
                copy.updatedAt = fresh.updatedAt
                copy.trashedAt = nil
                copy.archived = false
                copy.passwordHistoryCount = 0
                for s in copy.sections.indices {
                    for f in copy.sections[s].fields.indices {
                        switch copy.sections[s].fields[f].value {
                        case .passkey, .file: copy.sections[s].fields[f].value = .empty
                        default: break
                        }
                    }
                }
                copy.loginMethods.removeAll { $0 == .passkey }
                let saved = try await session.save(copy)
                model.selectedItem = ItemRef(vaultID: saved.vaultId, itemID: saved.id)
                model.showToast(String(localized: "item.created2 \(saved.title)"))
            } catch {
                model.showToast(VaultError(error).localizedMessage, kind: .error)
            }
        }
    }

    /// "Ignorer" (site setup banner, Watchtower section) or "Rétablir": the check is excluded for this
    /// item, or no longer, saved like an edit. The next report follows.
    private func setWatchtowerExclusion(_ check: String, excluded: Bool, _ item: FfiItem) {
        var changed = item
        WatchtowerExclusions.set(check, excluded: excluded, in: &changed.watchtowerExclusions)
        guard changed.watchtowerExclusions != item.watchtowerExclusions else { return }
        Task {
            do {
                self.item = try await session.save(changed)
            } catch {
                model.showToast(VaultError(error).localizedMessage, kind: .error)
            }
        }
    }

    /// The item sits in a vault shared with this account in Read (sharing spec 10.2).
    private func isReadOnly(_ item: FfiItem) -> Bool {
        model.session.sharedRole(of: item.vaultId) == .read
    }

    private func startEditing(_ item: FfiItem) {
        guard !isReadOnly(item) else { return }
        if standalone {
            // The editor lives in the main window (one editing state for the app).
            model.selectedItem = ref
            openWindow(id: "main")
            Task {
                try? await Task.sleep(for: .milliseconds(300))
                model.editRequest += 1
            }
            return
        }
        guard item.trashedAt == nil, !model.editing else { return }
        if locked(item) {
            editAfterConfirm = true
            Task { await confirmPresence() }
        } else {
            model.editing = true
        }
    }

    /// Runs an item operation, then reloads the item (or leaves the detail, or follows a move).
    /// `undo` reverses it from the success toast's Undo button.
    private func run(
        clearsSelection: Bool = false, movedTo vaultID: String? = nil, success: String? = nil,
        undo: (@MainActor @Sendable () async throws -> Void)? = nil,
        _ op: @escaping () async throws -> Void
    ) {
        Task {
            do {
                try await op()
                actionError = nil
                if let success {
                    if let undo {
                        model.showToast(success, action: .undo { undoAction(undo) })
                    } else {
                        showToast(success)
                    }
                }
                if clearsSelection {
                    // Leaves the detail; if it stays on screen it shows the new state (or "introuvable").
                    if !standalone, model.selectedItem == ref { model.selectedItem = nil }
                    await reload(ref, keepOnFailure: true)
                } else if let vaultID {
                    let moved = ItemRef(vaultID: vaultID, itemID: ref.itemID)
                    if !standalone, model.selectedItem == ref { model.selectedItem = moved }
                    await reload(moved, keepOnFailure: true)
                } else {
                    await reload(ref, keepOnFailure: true)
                }
            } catch {
                actionError = VaultError(error).localizedMessage
                model.showToast(VaultError(error).localizedMessage, kind: .error)
            }
        }
    }

    /// The Undo of an archive or a trash: reverses it, then shows the item as stored.
    private func undoAction(_ undo: @escaping @MainActor @Sendable () async throws -> Void) {
        let target = ref
        Task {
            do {
                try await undo()
                // The user may have opened another item since the toast: leave that one on screen.
                if shownRef == target { await reload(target, keepOnFailure: true) }
            } catch {
                model.showToast(VaultError(error).localizedMessage, kind: .error)
            }
        }
    }

    private func finishEditing(_ saved: FfiItem?) {
        model.editing = false
        guard let saved else { return }
        item = saved
        let savedRef = ItemRef(vaultID: saved.vaultId, itemID: saved.id)
        shownRef = savedRef
        if savedRef != ref, model.selectedItem == ref { model.selectedItem = savedRef }
        showToast(String(localized: "item.saved"))
        model.documents.paperSaved(saved, session: model.primarySession)
    }

    private func load() async {
        // Another item in a reused view: the reprompt and Travel checks of the last one do not carry over.
        if shownRef?.itemID != ref.itemID {
            confirmed = false
            presencePassed = false
            passwordPassed = false
            editAfterConfirm = false
        }
        await reload(ref)
        if let item, guarded(item), !confirmed { await confirmPresence() }
        // Profil > "Modifier l'identité" or "Modifier la carte": the editor opens once loaded.
        if !standalone, model.editOnOpen == ref {
            model.editOnOpen = nil
            if let item { startEditing(item) }
        }
    }

    /// `keepOnFailure`: after an action, a failed read keeps the item on screen and says so in a
    /// toast with Retry, instead of replacing valid content with an error.
    private func reload(_ target: ItemRef, keepOnFailure: Bool = false) async {
        do {
            item = try await session.loadItem(vaultID: target.vaultID, itemID: target.itemID)
            shownRef = target
            loadError = nil
        } catch {
            let message = VaultError(error).localizedMessage
            if keepOnFailure, item != nil {
                model.showToast(message, kind: .error, action: .retry {
                    Task { if shownRef == target { await reload(target, keepOnFailure: true) } }
                })
            } else {
                item = nil
                shownRef = target
                loadError = DBLoadError(title: String(localized: "item.itemUnavailable"), message: message)
            }
        }
    }

    // MARK: - Toast

    private func showToast(_ text: String) {
        model.showToast(text)
    }

    /// Open and sign in applies to a login in use (not in the trash), by its id.
    private func signInItemID(_ item: FfiItem) -> String? {
        item.itemType == .login && item.trashedAt == nil ? item.id : nil
    }

    /// The website "Ouvrir et se connecter" opens from the actions menu: the primary one, else the
    /// first that is a web page.
    private func signInURL(_ item: FfiItem) -> String? {
        let pages = item.urls.filter { FieldValueView.openable($0.url) != nil }
        return (pages.first(where: \.primary) ?? pages.first)?.url
    }
}

// MARK: - Wi-Fi QR code

/// The standard `WIFI:` join string of a router item (what a phone camera reads to join the
/// network), built from its SSID, password, security and hidden flag. Nil without an SSID.
enum WifiQR {
    static func ssid(of item: FfiItem) -> String { value("ssid", in: item) }

    static func payload(for item: FfiItem) -> String? {
        let ssid = value("ssid", in: item)
        guard !ssid.isEmpty else { return nil }
        let password = value("wifi_password", in: item)
        let security = value("security", in: item).uppercased()
        let type: String =
            if password.isEmpty || security == "OUVERT" { "nopass" }
            else if security == "WEP" { "WEP" }
            else { "WPA" }
        // "Réseau masqué" is a yes/no menu.
        let hidden = ["oui", "yes", "true"].contains(value("hidden", in: item).lowercased())
        var parts = "WIFI:T:\(type);S:\(escape(ssid));"
        if type != "nopass" { parts += "P:\(escape(password));" }
        if hidden { parts += "H:true;" }
        return parts + ";"
    }

    private static func value(_ id: String, in item: FfiItem) -> String {
        item.sections.flatMap(\.fields).first { $0.id == id }?.value.text ?? ""
    }

    /// Backslash before the characters the format reserves.
    private static func escape(_ s: String) -> String {
        var out = ""
        for c in s {
            if "\\;,:\"".contains(c) { out.append("\\") }
            out.append(c)
        }
        return out
    }

    /// Dark navy of the QR modules, on white.
    static var ink: CIColor { CIColor(red: 0.07, green: 0.12, blue: 0.27) }

    /// The QR code as a crisp image, navy on white, high error correction ("H") so the item icon
    /// laid over its center still scans. No smoothing when scaled.
    static func image(for payload: String) -> CGImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(payload.utf8)
        filter.correctionLevel = "H"
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 12, y: 12)) else {
            return nil
        }
        let colors = CIFilter.falseColor()
        colors.inputImage = output
        colors.color0 = ink
        colors.color1 = CIColor(red: 1, green: 1, blue: 1)
        guard let tinted = colors.outputImage else { return nil }
        return CIContext().createCGImage(tinted, from: output.extent)
    }
}

/// "Rejoindre ce réseau" (iPhone, iPad): installs this one network in iOS now, switch or not,
/// near or not (the user asked), and says what iOS answered. Never a loop: one tap, one try.
private struct WifiJoinButton: View {
    @Environment(AppModel.self) private var model
    let itemID: String
    @State private var working = false
    @State private var outcome: WifiInstallOutcome?

    var body: some View {
        VStack(spacing: Theme.Space.s) {
            Button {
                Task { await join() }
            } label: {
                Label("item.wifi.join", systemImage: "wifi")
            }
            .buttonStyle(.bordered)
            .disabled(working)
            .accessibilityIdentifier("item.wifi.join")
            if let message {
                Text(message)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .accessibilityIdentifier("item.wifi.joinResult")
            }
        }
        .onChange(of: itemID) { outcome = nil }
    }

    private var message: LocalizedStringKey? {
        switch outcome {
        case .installed: "item.wifi.joined"
        case .declined: "item.wifi.declined"
        case .rejected: "item.wifi.rejected"
        case .failed: "item.wifi.failed"
        case nil: nil
        }
    }

    private func join() async {
        working = true
        defer { working = false }
        outcome = await model.wifi.join(itemID: itemID, session: model.session) ?? .rejected
    }
}

/// "Rejoindre le réseau", like the reference: a white rounded square centered under the fields,
/// navy QR with the item icon in its middle, and a menu on its right (Copier l'image, Afficher en
/// grand, Imprimer). Hidden behind a tap and masked again after 30 s, on lock and when the scene
/// leaves the foreground, and kept masked while the screen is captured: it carries the password.
private struct WifiQRCard: View {
    @Environment(AppModel.self) private var model
    #if os(iOS) || os(visionOS)
    @Environment(\.isSceneCaptured) private var captured
    #else
    private let captured = false
    #endif
    let item: FfiItem
    let ssid: String
    let payload: String
    @State private var shown = false
    @State private var large = false

    var body: some View {
        VStack(spacing: Theme.Space.m) {
            HStack(alignment: .top, spacing: Theme.Space.s) {
                // Same width on the left as the menu, so the square stays centered.
                Color.clear.frame(width: 28, height: 28)
                qrSquare
                Menu {
                    Button("item.copyImage", systemImage: "doc.on.doc") { copyImage() }
                        .accessibilityIdentifier("item.wifiQR.copy")
                    Button("item.showLarge", systemImage: "arrow.up.left.and.arrow.down.right") {
                        shown = true
                        large = true
                    }
                    .accessibilityIdentifier("item.wifiQR.large")
                    Button("item.print", systemImage: "printer") { printImage() }
                        .accessibilityIdentifier("item.wifiQR.print")
                } label: {
                    Image(systemName: "ellipsis")
                        .font(.body.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 28, height: 28)
                        // 28 pt drawn (the square keeps its room on a 375 pt screen), 44 pt to touch.
                        .contentShape(Rectangle().inset(by: -8))
                }
                .menuStyle(.button)
                .buttonStyle(.borderless)
                .menuIndicator(.hidden)
                .fixedSize()
                .accessibilityLabel(Text("item.qrCodeActions"))
                .accessibilityIdentifier("item.wifiQR.menu")
            }
            Text(shown ? "Scanne ce code pour rejoindre « \(ssid) »." : "Touche le code pour l'afficher.")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .task(id: shown) {
            // Same rule as a revealed password: masked again after 30 s.
            guard shown else { return }
            try? await Task.sleep(for: .seconds(30))
            if !Task.isCancelled { shown = false }
        }
        .onDisappear { conceal() }
        // Lock, or the scene left the foreground (`VaultSession.concealGeneration`).
        .onChange(of: model.session.concealGeneration) { conceal() }
        // Screen captured (iOS, visionOS): masked now, and still masked once the capture ends.
        .onChange(of: captured) { _, now in if now { conceal() } }
        .sheet(isPresented: Binding(get: { large && visible }, set: { large = $0 })) {
            VStack(spacing: Theme.Space.l) {
                Text(ssid).font(.title2.weight(.semibold))
                QRSquare(item: item, payload: payload, side: 420)
                Button("Fermer") { large = false }.keyboardShortcut(.cancelAction)
            }
            .padding(28)
        }
    }

    /// Shown and not captured.
    private var visible: Bool { shown && !captured }

    private func conceal() {
        shown = false
        large = false
    }

    private var qrSquare: some View {
        ZStack {
            QRSquare(item: item, payload: payload, side: 260)
                .blur(radius: visible ? 0 : 16)
                .privacySensitive()
            if !visible {
                Image(systemName: "eye.slash").font(.title).foregroundStyle(Color(red: 0.07, green: 0.12, blue: 0.27))
            }
        }
        // QRSquare's own plate: the same radius and the same continuous curve, so the blur
        // never shows a corner of another shape.
        .clipShape(.rect(cornerRadius: QRSquare.radius(side: 260), style: .continuous))
        .contentShape(.rect)
        .onTapGesture { withAnimation(.easeOut(duration: 0.2)) { shown.toggle() } }
        .accessibilityAddTraits(.isButton)
        .accessibilityLabel(Text("item.qrCodeForNetwork \(ssid)"))
        .accessibilityValue(visible ? Text("item.shown") : Text("item.hidden2"))
        .accessibilityIdentifier("item.wifiQR")
    }

    /// Rendered with the icon, for the clipboard and the printer.
    @MainActor private func rendered() -> CGImage? {
        let renderer = ImageRenderer(content: QRSquare(item: item, payload: payload, side: 520))
        renderer.scale = 2
        return renderer.cgImage
    }

    /// The image holds the password: through the session clipboard, like a copied secret (local only,
    /// concealed, cleared after 90 s and on lock or quit).
    @MainActor private func copyImage() {
        guard let image = rendered() else { return }
        #if os(macOS)
        let rep = NSBitmapImageRep(cgImage: image)
        rep.size = NSSize(width: 260, height: 260)
        guard let png = rep.representation(using: .png, properties: [:]) else { return }
        #else
        guard let png = UIImage(cgImage: image).pngData() else { return }
        #endif
        model.session.copyImage(png: png)
    }

    @MainActor private func printImage() {
        guard let image = rendered() else { return }
        #if os(macOS)
        let view = NSImageView(image: NSImage(cgImage: image, size: NSSize(width: 360, height: 360)))
        view.frame = NSRect(x: 0, y: 0, width: 360, height: 360)
        NSPrintOperation(view: view).run()
        #elseif os(iOS)
        let controller = UIPrintInteractionController.shared
        controller.printingItem = UIImage(cgImage: image)
        controller.present(animated: true)
        #endif
    }
}

/// White rounded square with the navy QR and the item icon over its center.
private struct QRSquare: View {
    let item: FfiItem
    let payload: String
    let side: CGFloat

    /// The plate's corner, in proportion to its side.
    static func radius(side: CGFloat) -> CGFloat { side * 0.085 }

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: Self.radius(side: side), style: .continuous).fill(.white)
            if let image = WifiQR.image(for: payload) {
                Image(decorative: image, scale: 1)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .padding(side * 0.07)
            }
            ItemIcon(type: item.itemType, title: item.title, siteIcon: nil, size: side * 0.18)
                .padding(side * 0.02)
                .background(.white, in: .rect(cornerRadius: side * 0.05, style: .continuous))
                .accessibilityHidden(true)
        }
        .frame(width: side, height: side)
        .environment(\.colorScheme, .light)
    }
}

/// The item's places in the detail: map card, label and address, the distance when the position
/// is already known (never asked from here), and "Ouvrir dans Plans".
private struct ItemPlacesCard: View {
    let locations: [FfiLocation]

    var body: some View {
        let here = LocationAccess.shared.knownLocation
        EditorCard {
            ForEach(Array(locations.enumerated()), id: \.offset) { index, location in
                if index > 0 { CardDivider() }
                PlaceBlock(location: location) {
                    if let here {
                        let point = GeoPoint(latitude: location.lat, longitude: location.lon)
                        let origin = GeoPoint(latitude: here.coordinate.latitude, longitude: here.coordinate.longitude)
                        if point.isPlaced {
                            Text(LocationIndex.distanceLabel(LocationIndex.distance(origin, point)))
                                .font(.callout)
                                .foregroundStyle(.secondary)
                                .accessibilityIdentifier("item.location.distance.\(index)")
                        }
                    }
                }
                Button {
                    location.openInMaps()
                } label: {
                    Label("item.openInMaps", systemImage: "map")
                        .font(.callout.weight(.medium))
                        .foregroundStyle(Theme.readableAccent)
                }
                .buttonStyle(.borderless)
                .padding(.horizontal, Theme.Space.l)
                .padding(.bottom, Theme.Space.m)
                .accessibilityIdentifier("item.location.open.\(index)")
            }
        }
        .accessibilityIdentifier("item.locations")
    }
}

// MARK: - Timeline

/// Reloads the key-use log when the item changes, is unlocked, or a remote or extension write lands.
private struct KeyUsesKey: Equatable {
    let id: String
    let vaultID: String
    let updatedAt: Int64
    let unlocked: Bool
    let remote: Int
    let external: Int

    init(item: FfiItem, unlocked: Bool, remote: Int, external: Int) {
        id = item.id
        vaultID = item.vaultId
        updatedAt = item.updatedAt
        self.unlocked = unlocked
        self.remote = remote
        self.external = external
    }
}

/// Reloads the timeline when the item changes or the footer opens.
private struct TimelineKey: Equatable {
    let id: String
    let vaultID: String
    let updatedAt: Int64
    let open: Bool

    init(item: FfiItem, open: Bool) {
        id = item.id
        vaultID = item.vaultId
        updatedAt = item.updatedAt
        self.open = open
    }
}

/// The item's history like 1Password's footer: a vertical line with a dot per event, newest first,
/// an icon and a sentence, the relative date (full date as tooltip). Labels only, never a value.
struct ItemTimelineView: View {
    let events: [FfiTimelineEvent]

    /// Before the core answers (or if it fails): creation and last change from the item itself.
    static func fallback(_ item: FfiItem) -> [FfiTimelineEvent] {
        var out = [FfiTimelineEvent(kind: "created", at: item.createdAt, detail: "")]
        if item.updatedAt > item.createdAt + 1 {
            out.insert(FfiTimelineEvent(kind: "modified", at: item.updatedAt, detail: ""), at: 0)
        }
        return out
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(Array(events.enumerated()), id: \.offset) { index, event in
                row(event, first: index == 0, last: index == events.count - 1)
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("item.timeline")
    }

    private func row(_ event: FfiTimelineEvent, first: Bool, last: Bool) -> some View {
        let date = Date(timeIntervalSince1970: TimeInterval(event.at))
        return HStack(alignment: .top, spacing: Theme.Space.m) {
            VStack(spacing: 0) {
                Rectangle().fill(first ? .clear : Color.secondary.opacity(0.35)).frame(width: 1, height: 7)
                Circle()
                    .fill(first ? Theme.readableAccent : Color.secondary.opacity(0.7))
                    .frame(width: 7, height: 7)
                Rectangle().fill(last ? .clear : Color.secondary.opacity(0.35)).frame(width: 1)
                    .frame(maxHeight: .infinity)
            }
            .frame(width: 12)
            // The 3 pt top offsets set the first line level with the dot (7 pt line, 7 pt dot).
            Image(systemName: Self.icon(event.kind))
                .symbolRenderingMode(.hierarchical)
                .frame(width: 16)
                .padding(.top, 3)
                .accessibilityHidden(true)
            Text(Self.sentence(event))
                .foregroundStyle(.primary.opacity(0.85))
                .padding(.top, 3)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            Text(date, format: .relative(presentation: .named))
                .padding(.top, 3)
                .help(FieldDates.timestamp(event.at))
        }
        .padding(.bottom, last ? 0 : Theme.Space.s)
        .fixedSize(horizontal: false, vertical: true)
        .accessibilityElement(children: .combine)
    }

    static func icon(_ kind: String) -> String {
        switch kind {
        case "created": "plus.circle"
        case "imported": "square.and.arrow.down"
        case "field_added": "plus.square"
        case "field_removed": "minus.square"
        case "password_changed": "key"
        case "title_changed": "textformat"
        case "website_added", "website_removed": "globe"
        case "moved": "folder"
        case "favorited": "star"
        case "unfavorited": "star.slash"
        case "archived", "unarchived": "archivebox"
        case "trashed": "trash"
        case "restored": "arrow.uturn.backward"
        case "passkey_added", "passkey_removed": "person.badge.key"
        case "attachment_added": "paperclip"
        default: "pencil"
        }
    }

    static func sentence(_ e: FfiTimelineEvent) -> String {
        let d = e.detail
        switch e.kind {
        case "created": return String(localized: "item.itemCreated")
        case "imported":
            return d.isEmpty ? String(localized: "item.imported") : String(localized: "item.importedFrom \(d)")
        case "field_added": return String(localized: "item.fieldAdded \(d)")
        case "field_removed": return String(localized: "item.fieldRemoved \(d)")
        case "field_changed":
            switch d {
            case "notes": return String(localized: "item.notesChanged")
            case "tags": return String(localized: "item.tagsChanged")
            default: return String(localized: "item.changed \(d)")
            }
        case "password_changed": return String(localized: "item.passwordChanged")
        case "title_changed": return String(localized: "item.titleChanged")
        case "website_added": return String(localized: "item.websiteAdded \(d)")
        case "website_removed": return String(localized: "item.websiteRemoved \(d)")
        case "moved": return String(localized: "app.movedTo \(d)")
        case "favorited": return String(localized: "app.addedToFavorites")
        case "unfavorited": return String(localized: "item.removedFromFavorites")
        case "archived": return String(localized: "item.archived")
        case "unarchived": return String(localized: "item.unarchived")
        case "trashed": return String(localized: "item.movedToRecentlyDeleted2")
        case "restored": return String(localized: "item.restored")
        case "passkey_added": return String(localized: "item.passkeyAddedFor \(d)")
        case "passkey_removed": return String(localized: "item.passkeyRemovedFor \(d)")
        case "attachment_added": return String(localized: "item.attachmentAdded \(d)")
        default: return String(localized: "item.modified")
        }
    }
}

// MARK: - Share, link, JSON

/// What "Partager" hands to the share sheet: the title and the website, never a secret.
enum ItemShare {
    static func text(_ item: FfiItem) -> String {
        let url = (item.urls.first(where: \.primary) ?? item.urls.first)?.url ?? ""
        return url.isEmpty ? item.title : "\(item.title)\n\(url)"
    }
}

/// "Copier en JSON": the whole item, secrets included (the caller asks first and copies concealed).
/// Passkey private keys never reach the app, so they cannot appear here.
enum ItemJSON {
    static func string(_ item: FfiItem) -> String? {
        let object: [String: Any] = [
            "id": item.id,
            "vault_id": item.vaultId,
            "type": String(describing: item.itemType),
            "title": item.title,
            "favorite": item.favorite,
            "tags": item.tags,
            "notes": item.notes,
            "urls": item.urls.map { ["label": $0.label, "url": $0.url, "primary": $0.primary] },
            "sections": item.sections.map { section in
                [
                    "id": section.id,
                    "label": section.label,
                    "fields": section.fields.filter { !$0.value.isBlank }.map { field in
                        [
                            "id": field.id,
                            "label": field.label,
                            "type": String(describing: field.kind),
                            "value": value(field.value),
                        ] as [String: Any]
                    },
                ] as [String: Any]
            },
            "created_at": iso(item.createdAt),
            "updated_at": iso(item.updatedAt),
        ]
        guard let data = try? JSONSerialization.data(
            withJSONObject: object, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private static func iso(_ seconds: Int64) -> String {
        Date(timeIntervalSince1970: TimeInterval(seconds)).ISO8601Format()
    }

    private static func value(_ v: FfiFieldValue) -> Any {
        switch v {
        case .text(let s), .concealed(let s), .password(let s), .url(let s), .email(let s), .phone(let s),
            .menu(let s), .otp(let s), .mnemonic(let s):
            return s
        case .date(let d): return String(format: "%04d-%02d-%02d", d.year, d.month, d.day)
        case .monthYear(let year, let month): return String(format: "%04d-%02d", year, month)
        case .number(let n): return n
        case .money(let minor, let currency): return ["minor_units": minor, "currency": currency]
        case .address(let a):
            return ["line1": a.line1, "line2": a.line2, "city": a.city, "postal_code": a.postalCode,
                    "region": a.region, "country": a.country]
        case .passkey(let p): return ["rp_id": p.rpId, "user_name": p.userName]
        case .sshKey(let k):
            return ["private_key": k.privatePem, "public_key": k.publicOpenssh,
                    "fingerprint": k.fingerprintSha256]
        case .file(let a): return ["name": a.name, "size": a.size, "mime": a.mime]
        case .location(let l):
            return ["label": l.label, "address": l.address ?? "", "lat": l.lat, "lon": l.lon]
        case .barcode(let value, let format): return ["value": value, "format": String(describing: format)]
        case .itemLink(let id): return id
        case .empty: return NSNull()
        }
    }
}

/// "Watchtower" in an item's detail: what the last report flagged for this item, each with "Ignorer
/// pour cet élément", and the checks ignored for it, each with "Rétablir". Hidden when both are empty.
struct ItemWatchtowerSection: View {
    let item: FfiItem
    let report: FfiWatchtowerReport?
    let onSet: (_ check: String, _ excluded: Bool) -> Void

    private var flagged: [String] {
        guard let report else { return [] }
        // The report may predate an exclusion just saved: an ignored check is listed once, as ignored.
        return WatchtowerExclusions.checks(of: item.id, in: report).filter {
            WatchtowerCard.of(check: $0) != nil && !item.watchtowerExclusions.contains($0)
        }
    }

    var body: some View {
        let ignored = item.watchtowerExclusions.filter { WatchtowerCard.of(check: $0) != nil }
        if !flagged.isEmpty || !ignored.isEmpty {
            VStack(alignment: .leading, spacing: Theme.Space.s) {
                Text("item.watchtower")
                    .font(.caption.weight(.bold))
                    .tracking(0.6)
                    .foregroundStyle(.secondary)
                    .padding(.leading, Theme.Space.l)
                    .accessibilityAddTraits(.isHeader)
                EditorCard {
                    let rows = flagged.map { ($0, false) } + ignored.map { ($0, true) }
                    ForEach(Array(rows.enumerated()), id: \.offset) { index, row in
                        if index > 0 { CardDivider() }
                        line(check: row.0, ignored: row.1)
                    }
                }
            }
            // A container: the identifier names the section, its buttons keep their own.
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("item.watchtower")
        }
    }

    /// The card's line, or for check 18 the advice of this item's row.
    private func message(check: String, card: WatchtowerCard) -> String {
        guard check == "transport", let report,
            let advice = WatchtowerCard.transportAdvice(itemID: item.id, in: report)
        else { return card.message }
        return advice
    }

    @ViewBuilder private func line(check: String, ignored: Bool) -> some View {
        if let card = WatchtowerCard.of(check: check) {
            HStack(spacing: Theme.Space.m) {
                WatchtowerArtwork(card: card, size: 26).saturation(ignored ? 0 : 1)
                VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                    Text(card.title).font(.subheadline.weight(.medium))
                    Text(ignored ? String(localized: "item.ignoredForItem") : message(check: check, card: card))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 8)
                Button(ignored ? LocalizedStringKey("Rétablir") : "Ignorer") { onSet(check, !ignored) }
                    .buttonStyle(.borderless)
                    .accessibilityIdentifier("item.watchtower.\(ignored ? "restore" : "ignore").\(check)")
            }
            .editorRowPadding()
        }
    }
}

/// The folds of the detail (dates, site setup offer, document preview). iPhone and iPad take the
/// shared critically damped spring and a fade under Reduce Motion; the Mac keeps its snappy fold.
enum FoldMotion {
    static func animation(reduceMotion: Bool) -> Animation {
        #if os(iOS)
        Motion.fold(reduceMotion: reduceMotion)
        #else
        .snappy
        #endif
    }

    static func transition(reduceMotion: Bool) -> AnyTransition {
        #if os(iOS)
        Motion.reveal(reduceMotion: reduceMotion)
        #else
        .opacity
        #endif
    }
}

// MARK: - Document preview

/// Top of a Document: file icon and name centered, a collapsible "Aperçu" row, then the size.
/// Attachment contents are not stored in the vault yet (milestone 5), so the preview says so
/// instead of showing anything.
struct DocumentCard: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let attachment: FfiAttachment
    @State private var preview = false

    static func attachments(of item: FfiItem) -> [FfiAttachment] {
        item.sections.flatMap(\.fields).compactMap {
            if case .file(let a) = $0.value { a } else { nil }
        }
    }

    var body: some View {
        EditorCard {
            VStack(spacing: Theme.Space.s) {
                Image(systemName: "doc.fill")
                    .font(.system(size: 44))
                    .foregroundStyle(Theme.readableAccent)
                Text(attachment.name).font(.headline).multilineTextAlignment(.center)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, Theme.Space.xl)
            CardDivider()
            Button {
                withAnimation(FoldMotion.animation(reduceMotion: reduceMotion)) { preview.toggle() }
            } label: {
                HStack {
                    Text("item.preview")
                    Spacer()
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.bold))
                        .rotationEffect(.degrees(preview ? 90 : 0))
                }
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .editorRowPadding()
            .accessibilityIdentifier("item.document.preview")
            if preview {
                Text("item.previewUnavailableAttachmentContents")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .editorRowPadding()
            }
            CardDivider()
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                EditorLabel(String(localized: "item.fileSize"))
                Text(ByteCountFormatter.string(fromByteCount: Int64(clamping: attachment.size), countStyle: .file))
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .editorRowPadding()
        }
        .accessibilityIdentifier("item.document")
    }
}

// MARK: - Passport booklet

/// A passport's booklet in the detail (iPhone, iPad, Mac): the DesignKit `PassportFace` closed, a
/// touch opens it, a drag to the right closes it; the chip badge and a reveal button under it. The
/// number and the MRZ follow the secrets' rules of `ValueRow`: masked by default, masked again
/// after 30 s, on lock and when the scene leaves the foreground (`concealGeneration`), and while
/// the screen is captured. No share, export, drag or print on the rendering (spec section 4): only
/// the fields below share, as they always did.
struct PassportBooklet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.itemUseRef) private var itemUseRef
    #if os(iOS) || os(visionOS)
    @Environment(\.isSceneCaptured) private var captured
    #else
    private let captured = false
    #endif
    let item: FfiItem

    private let autoHideAfter: TimeInterval = 30
    @State private var isOpen = false
    @State private var revealed = false
    @State private var revealedAt: Date?
    /// The chip portrait, tagged with its attachment so a switch never shows another item's photo.
    @State private var portrait: (id: String, image: Image)?

    private static func field(_ id: String, in item: FfiItem) -> FfiFieldValue? {
        item.sections.lazy.flatMap(\.fields).first { $0.id == id }?.value
    }

    private static func text(_ id: String, in item: FfiItem) -> String {
        switch field(id, in: item) {
        case .text(let v), .concealed(let v), .menu(let v): v.trimmingCharacters(in: .whitespacesAndNewlines)
        case .date(let d): FieldDates.long(d)
        default: ""
        }
    }

    /// The sex menu as the one letter of the data page.
    static func sexLetter(_ value: String) -> String {
        switch value {
        case "Féminin": "F"
        case "Masculin": "M"
        case "Autre": "X"
        default: value
        }
    }

    static func family(of item: FfiItem) -> DocumentFamily {
        DocumentFamily.passport(issuingCountry: text("issuing_country", in: item))
    }

    static func portraitAttachment(of item: FfiItem) -> FfiAttachment? {
        if case .file(let a) = field("portrait", in: item) { a } else { nil }
    }

    static func data(of item: FfiItem, portrait: Image?) -> PassportData {
        var readOn: Date?
        if case .date(let d) = field("chip_read_on", in: item) { readOn = FieldDates.date(d) }
        return PassportData(
            surname: text("last_name", in: item), givenNames: text("first_names", in: item),
            number: text("number", in: item), nationality: text("nationality", in: item),
            birthDate: text("birth_date", in: item), expiryDate: text("expiry", in: item),
            sex: sexLetter(text("sex", in: item)), mrz: text("mrz", in: item), portrait: portrait,
            status: ChipBadge.Status(coreLabel: text("chip_status", in: item)), readOn: readOn)
    }

    private var attachment: FfiAttachment? { Self.portraitAttachment(of: item) }

    private var data: PassportData {
        let image = portrait.flatMap { $0.id == attachment?.id ? $0.image : nil }
        return Self.data(of: item, portrait: image)
    }

    /// The colour of the item's vault: a generic booklet takes it (spec 2026-11-21 section 7.1).
    private var vaultAccent: Color? {
        model.session.allVaults.first { $0.id == item.vaultId }.map { VaultBadge.color(named: $0.meta.color) }
    }

    private var hasSecrets: Bool { !data.number.isEmpty || !data.mrz.isEmpty }

    var body: some View {
        let data = data
        VStack(spacing: Theme.Space.m) {
            PassportFace(
                family: Self.family(of: item), data: data, isOpen: $isOpen,
                secretsRevealed: revealed && !captured)
                .documentAccent(vaultAccent)
                .frame(maxWidth: 440)
                .accessibilityIdentifier("item.passport.booklet")
            if isOpen || data.status != nil {
                HStack(alignment: .top, spacing: Theme.Space.m) {
                    if let status = data.status, let readOn = data.readOn {
                        ChipBadge(status: status, readOn: readOn)
                    } else {
                        Spacer(minLength: 0)
                    }
                    if isOpen, hasSecrets, !captured {
                        Button(revealed ? "Masquer" : "Révéler", systemImage: revealed ? "eye.slash" : "eye") {
                            setRevealed(!revealed)
                            noteReveal(shown: revealed)
                        }
                        .buttonStyle(.bordered)
                        .accessibilityIdentifier("item.passport.reveal")
                    }
                }
                .frame(maxWidth: 440)
            }
        }
        .frame(maxWidth: .infinity)
        .task(id: attachment?.id) { await loadPortrait() }
        .task(id: revealedAt) {
            guard let at = revealedAt else { return }
            try? await Task.sleep(for: .seconds(autoHideAfter))
            if !Task.isCancelled, revealed, Date().timeIntervalSince(at) >= autoHideAfter { setRevealed(false) }
        }
        .onChange(of: model.session.concealGeneration) { if revealed { setRevealed(false) } }
        // Captured: masked now, and still masked once the capture ends.
        .onChange(of: captured) { _, now in if now, revealed { setRevealed(false) } }
        // Closing the booklet masks it too.
        .onChange(of: isOpen) { _, open in if !open, revealed { setRevealed(false) } }
        .onDisappear { if revealed { setRevealed(false) } }
    }

    private func setRevealed(_ on: Bool) {
        revealed = on
        revealedAt = on ? Date() : nil
    }

    /// As a secret `ValueRow` does: the touch is activity (it pushes back the auto-lock), and an
    /// unmasking is a key use of each secret it shows (number, MRZ), never a use of the item.
    private func noteReveal(shown: Bool) {
        model.session.noteActivity()
        guard shown, let itemUseRef else { return }
        for id in Self.secretFieldIDs {
            guard let field = item.sections.lazy.flatMap(\.fields).first(where: { $0.id == id }),
                !Self.text(id, in: item).isEmpty
            else { continue }
            model.noteItemKeyUse(itemUseRef, action: .revealed, field: field.displayLabel)
        }
    }

    /// The fields the booklet masks until "Révéler".
    static let secretFieldIDs = ["number", "mrz"]

    /// The portrait attachment (JPEG from the chip), read once per attachment. A missing or
    /// unreadable file leaves the silhouette.
    private func loadPortrait() async {
        guard let attachment else {
            portrait = nil
            return
        }
        guard let bytes = try? await model.session.attachmentData(
            itemID: item.id, vaultID: item.vaultId, attachmentID: attachment.id) else { return }
        #if os(macOS)
        guard let image = NSImage(data: bytes) else { return }
        portrait = (attachment.id, Image(nsImage: image))
        #else
        guard let image = UIImage(data: bytes) else { return }
        portrait = (attachment.id, Image(uiImage: image))
        #endif
    }
}

// MARK: - Item window

/// "Ouvrir dans une nouvelle fenêtre" (Mac): one window per item, keyed by "vault/item".
enum ItemWindow {
    static let id = "item"

    static func key(_ item: FfiItem) -> String { "\(item.vaultId)/\(item.id)" }

    static func ref(_ key: String?) -> ItemRef? {
        guard let parts = key?.split(separator: "/"), parts.count == 2 else { return nil }
        return ItemRef(vaultID: String(parts[0]), itemID: String(parts[1]))
    }
}

/// Root of an item window: the detail while unlocked, nothing of the item once locked.
struct ItemWindowRoot: View {
    @Environment(AppModel.self) private var model
    let key: String?

    var body: some View {
        Group {
            if model.session.state == .unlocked, let ref = ItemWindow.ref(key) {
                NavigationStack { ItemDetailView(ref: ref, standalone: true) }
            } else {
                EmptyState(title: String(localized: "Cleon est verrouillé"), systemImage: "lock",
                           message: String(localized: "item.unlockOnepassInMain"))
            }
        }
        .frame(minWidth: 480, minHeight: 520)
    }
}

/// "Se connecter avec": the login signs in through another account (Apple, Google...). The card shows
/// that account as its own row (site icon, favorite star, title, username) and opens it on a click.
/// When the account item is gone, the provider's mark and name stand in.
private struct SignInWithRow: View {
    @Environment(AppModel.self) private var model
    let provider: String
    let accountItemID: String
    @State private var hovering = false

    private var account: FfiItemSummary? {
        model.session.summaries.first { $0.id == accountItemID && $0.trashedAt == nil }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.s) {
                EditorLabel(String(localized: "item.signInWith").detailLabelCase)
                if let account {
                    Button {
                        model.selectedItem = ItemRef(vaultID: account.vaultId, itemID: account.id)
                    } label: {
                        HStack(spacing: 0) {
                            ItemListRow(summary: account, vaultName: nil)
                            Image(systemName: "chevron.right")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.tertiary)
                                .opacity(hovering ? 1 : 0)
                        }
                        .contentShape(.rect)
                    }
                    .buttonStyle(.plain)
                    .onHover { hovering = $0 }
                    .help("Ouvrir \(account.title)")
                    .accessibilityIdentifier("item.signInWith.account")
                } else {
                    HStack(spacing: Theme.Space.m) {
                        ProviderMark(provider: LoginProvider(rawValue: provider), size: 34)
                        Text(verbatim: LoginProvider.displayName(provider))
                            .font(.body.weight(.semibold))
                    }
                    .accessibilityIdentifier("item.signInWith.provider")
                }
        }
        .editorRowPadding()
    }
}
