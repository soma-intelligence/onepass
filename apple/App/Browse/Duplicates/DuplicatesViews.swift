import DesignKit
import SwiftUI
import VaultKit

/// Possible duplicates (specs 2026-11-03-duplicates and 2026-11-08-duplicates-review): the home
/// banner (iPhone) and the review screen. The review is shared: an iPhone tab pushes it, the Mac, iPad
/// and Vision Pro sidebar opens it as a full page (`DuplicatesReviewView.Layout.page`). The core
/// finds the groups, says what differs and how sure a merge is, merges, and refuses any write to a
/// read-only shared copy; this file only shows and asks.
@MainActor
@Observable
final class DuplicatesLoader {
    private(set) var groups: [FfiDuplicateGroup] = []
    private(set) var loaded = false

    func load(_ session: VaultSession) async {
        guard session.state == .unlocked else {
            groups = []
            return
        }
        if let found = try? await session.duplicateGroups() {
            groups = found
            loaded = true
        }
    }
}

enum DuplicatesText {
    static func aspect(_ a: FfiDuplicateAspect) -> String {
        switch a {
        case .title: String(localized: "duplicates.aspect.title")
        case .username: String(localized: "duplicates.aspect.username")
        case .password: String(localized: "duplicates.aspect.password")
        case .websites: String(localized: "duplicates.aspect.websites")
        case .totp: String(localized: "duplicates.aspect.totp")
        case .passkeys: String(localized: "duplicates.aspect.passkeys")
        case .notes: String(localized: "duplicates.aspect.notes")
        case .fields: String(localized: "duplicates.aspect.fields")
        case .attachments: String(localized: "duplicates.aspect.attachments")
        case .tags: String(localized: "duplicates.aspect.tags")
        }
    }

    /// "Personnel, modifié il y a 3 jours": what tells two copies apart.
    static func place(_ copy: FfiDuplicateCopy) -> String {
        let date = Date(timeIntervalSince1970: TimeInterval(copy.summary.updatedAt))
        return String(localized: "duplicates.copy.place \(copy.vaultName) \(date.formatted(.relative(presentation: .named)))")
    }
}

// MARK: - Home banner

#if os(iOS)

/// Accueil, under the search and above the Tous les éléments and Favoris tiles: "N doublons
/// possibles" and a chevron. Hidden at zero, and once closed until a group appears that was not on
/// screen then.
struct DuplicatesBanner: View {
    @AppStorage("onepass.home.duplicatesClosed", store: AppModel.browseDefaults) private var closedStored = ""
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    /// Owned and loaded by the home screen (this view is empty when hidden).
    let loader: DuplicatesLoader

    private var rule: DuplicateBannerRule { DuplicateBannerRule(stored: closedStored) }

    var body: some View {
        let count = rule.visibleCount(of: loader.groups.map(\.id))
        Group {
            if count > 0 {
                HStack(spacing: 0) {
                    NavigationLink(value: PhoneRoute.duplicates) {
                        HStack(spacing: Theme.Space.m) {
                            Text("duplicates.banner.title \(count)")
                                .foregroundStyle(.primary)
                                .multilineTextAlignment(.leading)
                                .fixedSize(horizontal: false, vertical: true)
                            Spacer(minLength: Theme.Space.xs)
                            RXChevron()
                        }
                        .padding(.leading, Theme.Space.l)
                        .padding(.vertical, Theme.Space.s)
                        .frame(minHeight: 44)
                        .contentShape(.rect)
                    }
                    .buttonStyle(RowHighlightButtonStyle())
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("home.duplicates")
                    Button {
                        var r = rule
                        r.close(loader.groups.map(\.id))
                        withAnimation(Motion.layout(reduceMotion: reduceMotion)) { closedStored = r.stored }
                    } label: {
                        Image(systemName: "xmark")
                            .font(.footnote.weight(.semibold))
                            .foregroundStyle(.secondaryInk)
                            .frame(width: 44, height: 44)
                            .contentShape(.rect)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(Text("duplicates.banner.close"))
                    .accessibilityIdentifier("home.duplicates.close")
                }
                .phoneCard()
                .transition(.opacity)
            }
        }
    }
}
#endif

// MARK: - Review screen

/// The review (spec 2026-11-08-duplicates-review), in two parts the core decides:
///
/// - Fusion sûre: groups whose copies only add to one another (a website, a tag, a code, a note one
///   holds). Each says what the merge adds; one button merges the ticked ones, the core checking each
///   again before it writes.
/// - À vérifier: groups with a real conflict (two passwords, two usernames…), one at a time, with
///   the question to answer and a table of the lines that differ, one column per copy.
struct DuplicatesReviewView: View {
    /// Where the review sits: pushed in an iPhone tab, or a full page right of the sidebar.
    enum Layout {
        case phone, page
    }

    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var loader = DuplicatesLoader()
    /// Sure groups the user unticked: left out of the batch.
    @State private var excluded: Set<String> = []
    /// Answers per group id: subject to the item id of the copy whose value wins ("" keeps both notes).
    @State private var answers: [String: [String: String]] = [:]
    @State private var position = 0
    @State private var trashing: FfiDuplicateGroup?
    @State private var busy: Set<String> = []
    @State private var batchBusy = false
    @State private var confirmsBatch = false
    var layout: Layout = .phone

    private var sure: [FfiDuplicateGroup] { loader.groups.filter { $0.confidence == .sure } }
    private var toReview: [FfiDuplicateGroup] { loader.groups.filter { $0.confidence == .review } }
    private var ticked: [FfiDuplicateGroup] {
        sure.filter { !excluded.contains($0.id) && $0.copies.first?.writable == true }
    }

    var body: some View {
        content
            .navigationTitle("duplicates.title")
            .task(id: model.session.summariesRevision) {
                await loader.load(model.session)
            }
            .confirmationDialog(
                "duplicates.trash.title", isPresented: Binding(
                    get: { trashing != nil }, set: { if !$0 { trashing = nil } }),
                titleVisibility: .visible, presenting: trashing
            ) { group in
                Button("duplicates.action.trashOthers", role: .destructive) {
                    run(group) { try await model.session.trashDuplicates(others(group)) }
                }
                .accessibilityIdentifier("duplicates.trash.confirm")
                Button("common.cancel", role: .cancel) {}
            } message: { _ in
                Text("duplicates.trash.body")
            }
            .confirmationDialog(
                "duplicates.sure.confirm.title \(ticked.count)", isPresented: $confirmsBatch, titleVisibility: .visible
            ) {
                Button("duplicates.sure.confirm.merge") { mergeSure() }
                    .accessibilityIdentifier("duplicates.sure.confirm")
                Button("common.cancel", role: .cancel) {}
            } message: {
                Text("duplicates.sure.confirm.body")
            }
    }

    @ViewBuilder private var content: some View {
        #if os(iOS)
        if layout == .phone {
            ScrollView {
                sections
                    .padding(.horizontal, 16)
                    .padding(.vertical, 12)
            }
            .background(PhoneBackground())
            .navigationBarTitleDisplayMode(.inline)
        } else {
            // The page header carries the title: no large navigation title above it.
            page.navigationBarTitleDisplayMode(.inline)
        }
        #else
        page
        #endif
    }

    /// Mac, iPad and Vision Pro: the page title of Watchtower, then the two parts.
    private var page: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Space.xl) {
                Text("duplicates.title")
                    .font(.largeTitle.bold())
                    .foregroundStyle(Theme.RX.Palette.textPrimary.color)
                    .accessibilityAddTraits(.isHeader)
                sections
            }
            .frame(maxWidth: 960, alignment: .leading)
            .padding(.horizontal, Theme.Space.xxl)
            .padding(.vertical, Theme.Space.xl)
            .frame(maxWidth: .infinity)
            .environment(\.rxCards, true)
        }
        .background { Theme.page.ignoresSafeArea() }
    }

    private var sections: some View {
        VStack(alignment: .leading, spacing: Theme.Space.xl) {
            if loader.loaded && loader.groups.isEmpty {
                ContentUnavailableView("duplicates.empty.title", systemImage: "square.on.square")
                    .frame(maxWidth: .infinity)
                    .padding(.top, Theme.Space.xxxl)
            }
            if !sure.isEmpty { sureSection }
            if !toReview.isEmpty { reviewSection }
        }
        .animation(Motion.layout(reduceMotion: reduceMotion), value: loader.groups.map(\.id))
    }

    // MARK: Fusion sûre

    private var sureSection: some View {
        VStack(alignment: .leading, spacing: Theme.Space.m) {
            DuplicatesHeading(title: String(localized: "duplicates.sure.title"), layout: layout) {
                if layout == .page { mergeAllButton }
            }
            VStack(spacing: 0) {
                ForEach(Array(sure.enumerated()), id: \.element.id) { index, group in
                    if index > 0 { Divider().padding(.horizontal, Theme.Space.l) }
                    SureGroupRow(
                        group: group, layout: layout, busy: busy.contains(group.id) || batchBusy,
                        included: Binding(
                            get: { !excluded.contains(group.id) },
                            set: { if $0 { excluded.remove(group.id) } else { excluded.insert(group.id) } }),
                        actions: actions(group))
                }
            }
            .padding(.vertical, Theme.Space.xs)
            .modifier(DuplicateCardSurface(layout: layout))
            if layout == .phone { mergeAllButton.frame(maxWidth: .infinity) }
        }
        // Without it, the identifier replaces the one of every control inside.
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("duplicates.sure")
    }

    private var mergeAllButton: some View {
        Button {
            confirmsBatch = true
        } label: {
            HStack(spacing: Theme.Space.s) {
                if batchBusy { ProgressView().controlSize(.small) }
                Text("duplicates.sure.mergeAll \(ticked.count)")
            }
            .frame(maxWidth: layout == .phone ? .infinity : nil)
        }
        .buttonStyle(.glassProminent).tint(Theme.accent)
        .controlSize(layout == .phone ? .large : .regular)
        .disabled(ticked.isEmpty || batchBusy)
        .accessibilityIdentifier("duplicates.sure.mergeAll")
    }

    // MARK: À vérifier

    private var reviewSection: some View {
        let list = toReview
        let index = min(position, list.count - 1)
        let group = list[index]
        return VStack(alignment: .leading, spacing: Theme.Space.m) {
            DuplicatesHeading(title: String(localized: "duplicates.review.title"), layout: layout) {
                if list.count > 1 { stepper(index: index, count: list.count) }
            }
            ConflictCard(
                group: group, layout: layout, busy: busy.contains(group.id),
                answer: { answer(group, $0) },
                choose: { row, id in answers[group.id, default: [:]][row.subject] = id },
                filled: sure.isEmpty,
                merge: { mergeReviewed(group) },
                actions: actions(group))
            .id(group.id)
            .transition(.opacity)
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("duplicates.review")
    }

    private func stepper(index: Int, count: Int) -> some View {
        HStack(spacing: Theme.Space.s) {
            Button {
                position = (index + count - 1) % count
            } label: {
                Image(systemName: "chevron.backward")
                    .frame(minWidth: Theme.RX.Metrics.minTapTarget, minHeight: Theme.RX.Metrics.minTapTarget)
                    .contentShape(.rect)
            }
            .accessibilityLabel(Text("duplicates.review.previous"))
            Text("duplicates.review.position \(index + 1) \(count)")
                .font(.callout.monospacedDigit())
                .foregroundStyle(.secondaryInk)
            Button {
                position = (index + 1) % count
            } label: {
                Image(systemName: "chevron.forward")
                    .frame(minWidth: Theme.RX.Metrics.minTapTarget, minHeight: Theme.RX.Metrics.minTapTarget)
                    .contentShape(.rect)
            }
            .accessibilityLabel(Text("duplicates.review.next"))
        }
        .buttonStyle(.plain)
    }

    // MARK: Answers and actions

    /// The id of the copy whose value `row` keeps: the user's answer, else the core's default ("" for
    /// two notes kept together).
    private func answer(_ group: FfiDuplicateGroup, _ row: FfiDuplicateRow) -> String {
        if let chosen = answers[group.id]?[row.subject] { return chosen }
        guard let w = row.winner, Int(w) < group.copies.count else { return "" }
        return group.copies[Int(w)].summary.id
    }

    private func choices(_ group: FfiDuplicateGroup) -> [FfiDuplicateChoice] {
        group.rows.filter { !$0.subject.isEmpty }.compactMap { row in
            let id = answer(group, row)
            if id.isEmpty { return row.subject == "notes" ? FfiDuplicateChoice(subject: row.subject, fromItemId: nil) : nil }
            return FfiDuplicateChoice(subject: row.subject, fromItemId: id)
        }
    }

    private func actions(_ group: FfiDuplicateGroup) -> DuplicateGroupActions {
        DuplicateGroupActions(
            canChangeOthers: group.copies.dropFirst().contains(where: \.writable),
            archive: { run(group) { try await model.session.archiveDuplicates(others(group)) } },
            trash: { trashing = group },
            dismiss: { run(group) { try await model.session.dismissDuplicates(group.copies.map(\.key)) } })
    }

    private func mergeReviewed(_ group: FfiDuplicateGroup) {
        guard let primary = group.copies.first else { return }
        let picks = choices(group)
        let titleFrom = picks.first { $0.subject == "title" }?.fromItemId
        let title = group.copies.first { $0.summary.id == titleFrom }?.summary.title ?? primary.summary.title
        run(group) {
            try await model.session.mergeDuplicates(
                primary: primary.key, others: group.copies.dropFirst().map(\.key), answers: picks,
                primaryTitle: title)
            merged(1)
        }
    }

    /// Says where the other copies went. The page has the list of Archives beside it: a button opens it.
    private func merged(_ count: Int) {
        let model = model
        model.showToast(
            String(localized: "duplicates.sure.merged \(count)"),
            action: layout == .phone ? nil : ToastAction(
                kind: .other, title: String(localized: "duplicates.merged.showArchive")) { model.showItems(.archive) })
    }

    private func mergeSure() {
        let ids = ticked.map(\.id)
        batchBusy = true
        Task {
            defer { batchBusy = false }
            do {
                let done = try await model.session.mergeSureDuplicates(ids)
                merged(done.count)
            } catch {
                model.showToast(VaultError(error).localizedMessage, kind: .error)
            }
        }
    }

    /// Every writable copy but the suggested primary (the first).
    private func others(_ group: FfiDuplicateGroup) -> [FfiItemKey] {
        group.copies.dropFirst().filter(\.writable).map(\.key)
    }

    private func run(_ group: FfiDuplicateGroup, _ op: @escaping () async throws -> Void) {
        busy.insert(group.id)
        Task {
            defer { busy.remove(group.id) }
            do {
                try await op()
            } catch {
                model.showToast(VaultError(error).localizedMessage, kind: .error)
            }
        }
    }
}

extension FfiDuplicateGroup: @retroactive Identifiable {}

/// The rarer actions of a group, in its "…" menu.
struct DuplicateGroupActions {
    let canChangeOthers: Bool
    let archive: () -> Void
    let trash: () -> Void
    let dismiss: () -> Void
}

/// Title of a part of the review, and what merging does when it needs saying.
private struct DuplicatesHeading<Trailing: View>: View {
    let title: String
    let layout: DuplicatesReviewView.Layout
    @ViewBuilder var trailing: Trailing

    var body: some View {
        HStack(alignment: .center, spacing: Theme.Space.l) {
            Text(title)
                .font(layout == .phone ? .headline : .title2.weight(.semibold))
                .accessibilityAddTraits(.isHeader)
                .frame(maxWidth: .infinity, alignment: .leading)
            trailing
        }
        .accessibilityElement(children: .contain)
    }
}

/// The card's surface: the iPhone card, or the page card of the Mac and iPad (Watchtower's).
private struct DuplicateCardSurface: ViewModifier {
    let layout: DuplicatesReviewView.Layout

    func body(content: Content) -> some View {
        #if os(iOS)
        if layout == .phone {
            content.phoneCard()
        } else {
            EditorCard { content }
        }
        #else
        EditorCard { content }
        #endif
    }
}

/// What the group is: the kept copy's icon and title, then its username.
private struct DuplicateGroupHeader: View {
    @Environment(AppModel.self) private var model
    let group: FfiDuplicateGroup
    var iconSize: CGFloat = 40

    @Environment(\.dynamicTypeSize) private var typeSize

    private var primary: FfiDuplicateCopy? { group.copies.first }

    var body: some View {
        if let primary {
            // At the accessibility sizes the icon goes above: beside it an address had no room.
            let layout = typeSize.isAccessibilitySize
                ? AnyLayout(VStackLayout(alignment: .leading, spacing: Theme.Space.s))
                : AnyLayout(HStackLayout(spacing: Theme.Space.m))
            layout {
                ItemIconSource(primary.summary) { icon in
                    ItemIcon(
                        type: primary.summary.itemType, title: primary.summary.title, siteIcon: icon,
                        size: iconSize, brand: primary.summary.cardBrand,
                        domain: ItemIconResolver.registrableDomain(primary.summary.primaryUrl))
                }
                VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                    Text(primary.summary.title)
                        .font(.body.weight(.semibold))
                    Text(verbatim: DuplicatesText.describe(group))
                        .font(.callout)
                        .foregroundStyle(.secondaryInk)
                }
                .lineLimit(typeSize.isAccessibilitySize ? nil : 2)
                .fixedSize(horizontal: false, vertical: true)
            }
            .accessibilityElement(children: .combine)
        }
    }
}

/// One sure group: tick to merge it with the others, what it is, what the merge adds, then the copies
/// side by side on demand and "Garder séparés".
private struct SureGroupRow: View {
    let group: FfiDuplicateGroup
    let layout: DuplicatesReviewView.Layout
    let busy: Bool
    @Binding var included: Bool
    let actions: DuplicateGroupActions
    @State private var compares = false
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.m) {
            HStack(alignment: .top, spacing: Theme.Space.m) {
                tick
                VStack(alignment: .leading, spacing: Theme.Space.s) {
                    DuplicateGroupHeader(group: group, iconSize: layout == .phone ? 34 : 40)
                    Text(verbatim: DuplicatesText.additions(group))
                        .font(.callout)
                        .foregroundStyle(.secondaryInk)
                        .fixedSize(horizontal: false, vertical: true)
                    choices
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                DuplicateActionsMenu(actions: actions)
            }
            if compares {
                DuplicateDiffTable(
                    group: group, layout: layout, answer: { _ in group.copies.first?.summary.id ?? "" },
                    choose: { _, _ in })
            }
        }
        .padding(.horizontal, Theme.Space.l)
        .padding(.vertical, Theme.Space.m)
        .disabled(busy)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("duplicates.sure.group")
    }

    private var choices: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: Theme.Space.m))
            : AnyLayout(HStackLayout(spacing: Theme.Space.l))
        return layout {
            Button(compares ? "duplicates.sure.compare.hide" : "duplicates.sure.compare") { compares.toggle() }
                .accessibilityIdentifier("duplicates.sure.compare")
            Button(action: actions.dismiss) { Text("duplicates.sure.keepSeparate").multilineTextAlignment(.leading) }
                .accessibilityIdentifier("duplicates.sure.keepSeparate")
        }
        .buttonStyle(.borderless)
        .font(.callout.weight(.medium))
        .tint(Theme.RX.Palette.accentText.color)
    }

    private var tick: some View {
        Button {
            included.toggle()
        } label: {
            Image(systemName: included ? "checkmark.circle.fill" : "circle")
                .font(.title3)
                .foregroundStyle(included ? Theme.readableAccent : Theme.RX.Palette.textSecondary.color)
                .frame(width: Theme.RX.Metrics.minTapTarget, height: Theme.RX.Metrics.minTapTarget)
                .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .disabled(group.copies.first?.writable != true)
        .accessibilityLabel(Text("duplicates.sure.include"))
        .accessibilityValue(Text(included ? "duplicates.sure.included" : "duplicates.sure.excluded"))
        .accessibilityIdentifier("duplicates.sure.tick")
    }
}

private struct DuplicateActionsMenu: View {
    let actions: DuplicateGroupActions

    var body: some View {
        Menu {
            Button("duplicates.action.archiveOthers", systemImage: "archivebox", action: actions.archive)
                .disabled(!actions.canChangeOthers)
            Button("duplicates.action.trashOthers", systemImage: "trash", role: .destructive, action: actions.trash)
                .disabled(!actions.canChangeOthers)
        } label: {
            Image(systemName: "ellipsis")
                .font(.body)
                .frame(minWidth: Theme.RX.Metrics.minTapTarget, minHeight: Theme.RX.Metrics.minTapTarget)
                .contentShape(.rect)
        }
        .menuIndicator(.hidden)
        .menuStyle(.button)
        .buttonStyle(.plain)
        .foregroundStyle(.secondaryInk)
        .fixedSize()
        .accessibilityLabel(Text("duplicates.action.more"))
        .accessibilityIdentifier("duplicates.more")
    }
}

/// One group with a conflict: what it is, the question, the lines that differ, the answers.
private struct ConflictCard: View {
    let group: FfiDuplicateGroup
    let layout: DuplicatesReviewView.Layout
    let busy: Bool
    let answer: (FfiDuplicateRow) -> String
    let choose: (FfiDuplicateRow, String) -> Void
    /// Whether the merge is the page's filled button: not beside the one of "Fusion sûre".
    let filled: Bool
    let merge: () -> Void
    let actions: DuplicateGroupActions

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.l) {
            HStack(alignment: .top) {
                DuplicateGroupHeader(group: group, iconSize: 40)
                Spacer(minLength: Theme.Space.s)
                DuplicateActionsMenu(actions: actions)
            }
            Text(verbatim: DuplicatesText.question(group))
                .font(.headline)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("duplicates.question")
            DuplicateDiffTable(group: group, layout: layout, answer: answer, choose: choose)
            Text("duplicates.review.footer")
                .font(.footnote)
                .foregroundStyle(.secondaryInk)
                .fixedSize(horizontal: false, vertical: true)
            buttons
        }
        .padding(Theme.Space.l)
        .modifier(DuplicateCardSurface(layout: layout))
        .disabled(busy)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("duplicates.group")
    }

    @ViewBuilder private var buttons: some View {
        let merge = Button(action: merge) {
            Text("duplicates.action.mergeChoices").frame(maxWidth: layout == .phone ? .infinity : nil)
        }
        .mainActionStyle(filled: filled)
        .disabled(!actions.canChangeOthers)
        .accessibilityIdentifier("duplicates.merge")
        let keep = Button(action: actions.dismiss) {
            Text("duplicates.action.keepBoth").frame(maxWidth: layout == .phone ? .infinity : nil)
        }
        .neutralGlass()
        .accessibilityIdentifier("duplicates.dismiss")
        if layout == .phone {
            VStack(spacing: Theme.Space.s) {
                merge
                keep
            }
            .controlSize(.large)
        } else {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: Theme.Space.s) {
                    merge.fixedSize()
                    keep.fixedSize()
                }
                VStack(alignment: .leading, spacing: Theme.Space.s) {
                    merge
                    keep
                }
            }
            .lineLimit(1)
            .controlSize(.large)
        }
    }
}

// MARK: - Diff table

/// The lines that differ, one column per copy (Mac, iPad), or each line with its copies under it
/// (iPhone). A conflict line lets the user pick; an addition says what joins the kept copy.
private struct DuplicateDiffTable: View {
    let group: FfiDuplicateGroup
    let layout: DuplicatesReviewView.Layout
    let answer: (FfiDuplicateRow) -> String
    let choose: (FfiDuplicateRow, String) -> Void

    /// Conflicts first, then what is kept or added.
    private var rows: [FfiDuplicateRow] {
        group.rows.filter { $0.kind == .conflict } + group.rows.filter { $0.kind != .conflict }
    }

    var body: some View {
        if layout == .phone { stacked } else { grid }
    }

    private var grid: some View {
        Grid(alignment: .topLeading, horizontalSpacing: Theme.Space.l, verticalSpacing: 0) {
            GridRow {
                Color.clear.frame(width: 1, height: 1).gridCellUnsizedAxes([.horizontal, .vertical])
                ForEach(group.copies, id: \.summary.id) { copy in
                    CopyHeading(copy: copy)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(.bottom, Theme.Space.s)
            ForEach(Array(rows.enumerated()), id: \.offset) { _, row in
                Divider().gridCellUnsizedAxes(.horizontal)
                GridRow(alignment: .firstTextBaseline) {
                    RowLabel(row: row)
                        .frame(width: 150, alignment: .leading)
                    ForEach(Array(group.copies.enumerated()), id: \.element.summary.id) { index, copy in
                        cell(row, index, copy)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .padding(.vertical, Theme.Space.s)
                if row.kind == .conflict, row.subject == "notes" {
                    GridRow {
                        Color.clear.frame(width: 1, height: 1)
                        bothNotes(row).gridCellColumns(group.copies.count)
                    }
                    .padding(.bottom, Theme.Space.s)
                }
            }
        }
    }

    private var stacked: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(Array(rows.enumerated()), id: \.offset) { index, row in
                if index > 0 { Divider().padding(.vertical, Theme.Space.s) }
                VStack(alignment: .leading, spacing: Theme.Space.s) {
                    RowLabel(row: row)
                    ForEach(Array(group.copies.enumerated()), id: \.element.summary.id) { i, copy in
                        VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                            Text(verbatim: DuplicatesText.place(copy))
                                .font(.footnote)
                                .foregroundStyle(.secondaryInk)
                            cell(row, i, copy)
                        }
                    }
                    if row.kind == .conflict, row.subject == "notes" { bothNotes(row) }
                }
            }
        }
    }

    @ViewBuilder
    private func cell(_ row: FfiDuplicateRow, _ index: Int, _ copy: FfiDuplicateCopy) -> some View {
        let value = index < row.values.count ? row.values[index] : nil
        let isWinner = answer(row) == copy.summary.id
        if row.kind == .conflict, !row.subject.isEmpty {
            Button {
                choose(row, copy.summary.id)
            } label: {
                HStack(alignment: .firstTextBaseline, spacing: Theme.Space.s) {
                    Image(systemName: isWinner ? "largecircle.fill.circle" : "circle")
                        .foregroundStyle(isWinner ? Theme.readableAccent : Theme.RX.Palette.textSecondary.color)
                        .accessibilityHidden(true)
                    DuplicateValueView(value: value, concealed: row.concealed, row: row, copy: copy, type: group.copies.first?.summary.itemType)
                }
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .disabled(value == nil)
            .accessibilityAddTraits(isWinner ? .isSelected : [])
            .accessibilityIdentifier("duplicates.choice.\(row.subject).\(index)")
        } else {
            HStack(alignment: .firstTextBaseline, spacing: Theme.Space.s) {
                DuplicateValueView(value: value, concealed: row.concealed, row: row, copy: copy, type: group.copies.first?.summary.itemType)
                if let tag = tag(row, index, isWinner: isWinner, hasValue: value != nil) {
                    Text(tag)
                        .font(.footnote)
                        .foregroundStyle(.secondaryInk)
                        .fixedSize()
                }
            }
        }
    }

    /// "gardé" on the value a kept line keeps, "ancien" on an older password, "ajouté" on what a copy
    /// brings to the kept one.
    private func tag(_ row: FfiDuplicateRow, _ index: Int, isWinner: Bool, hasValue: Bool) -> LocalizedStringKey? {
        guard hasValue else { return nil }
        switch row.kind {
        case .kept:
            if isWinner { return "duplicates.row.kept" }
            return row.aspect == .password ? "duplicates.row.older" : nil
        case .added:
            if row.subject.isEmpty { return index > 0 ? "duplicates.row.added" : nil }
            return isWinner && index > 0 ? "duplicates.row.added" : nil
        case .conflict:
            return nil
        }
    }

    private func bothNotes(_ row: FfiDuplicateRow) -> some View {
        let both = answer(row).isEmpty
        return Button {
            choose(row, "")
        } label: {
            HStack(spacing: Theme.Space.s) {
                Image(systemName: both ? "largecircle.fill.circle" : "circle")
                    .foregroundStyle(both ? Theme.readableAccent : Theme.RX.Palette.textSecondary.color)
                Text("duplicates.row.bothNotes")
            }
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(both ? .isSelected : [])
        .accessibilityIdentifier("duplicates.choice.notes.both")
    }
}

/// Column title: the copy's title, then its vault and last edit, what tells two copies apart.
private struct CopyHeading: View {
    let copy: FfiDuplicateCopy

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.xxs) {
            HStack(spacing: Theme.Space.s) {
                Text(copy.summary.title).font(.callout.weight(.semibold))
                if !copy.writable {
                    Image(systemName: "lock.fill").font(.footnote).foregroundStyle(.secondaryInk)
                        .accessibilityLabel(Text("duplicates.copy.readOnly"))
                }
            }
            Text(verbatim: DuplicatesText.place(copy))
                .font(.footnote)
                .foregroundStyle(.secondaryInk)
        }
        .fixedSize(horizontal: false, vertical: true)
        .accessibilityElement(children: .combine)
    }
}

/// The name of a line. The question's lines, the ones with a choice, are in the primary ink.
private struct RowLabel: View {
    let row: FfiDuplicateRow

    var body: some View {
        Text(verbatim: DuplicatesText.rowLabel(row).capitalizedFirst)
            .font(.callout)
            .foregroundStyle(row.kind == .conflict ? Theme.RX.Palette.textPrimary.color : Theme.RX.Palette.textSecondary.color)
    }
}

/// One value of a line: text, or bullets for a secret with an eye to show it (never for an item that
/// asks to confirm the user first). Masked again after 30 s, on lock and when the session masks all.
private struct DuplicateValueView: View {
    @Environment(AppModel.self) private var model
    let value: FfiFieldValue?
    let concealed: Bool
    let row: FfiDuplicateRow
    let copy: FfiDuplicateCopy
    let type: FfiItemType?
    @State private var shown = false

    var body: some View {
        if let value {
            let text = DuplicatesText.value(value)
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                if concealed && !shown {
                    Text(verbatim: hidden(text))
                        .font(.callout.monospaced())
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .fixedSize()
                } else {
                    // A note reads as in the detail: bold, not asterisks.
                    Text(row.aspect == .notes ? DuplicatesText.note(text) : AttributedString(text))
                        .font(concealed ? .callout.monospaced() : .callout)
                        .lineLimit(row.aspect == .notes ? 4 : 3)
                        .textSelection(.enabled)
                }
                if concealed && !copy.reprompt {
                    Button {
                        shown.toggle()
                        if shown { model.session.noteActivity() }
                    } label: {
                        Image(systemName: shown ? "eye.slash" : "eye")
                            .foregroundStyle(.secondaryInk)
                            .frame(minWidth: Theme.RX.Metrics.minTapTarget)
                            .contentShape(.rect)
                    }
                    .buttonStyle(.plain)
                    .help(Text(shown ? "duplicates.secret.hide" : "duplicates.secret.show"))
                    .accessibilityLabel(Text(shown ? "duplicates.secret.hide" : "duplicates.secret.show"))
                }
            }
            .privacySensitive(concealed)
            .onChange(of: model.session.concealGeneration) { shown = false }
            .task(id: shown) {
                guard shown else { return }
                try? await Task.sleep(for: .seconds(30))
                shown = false
            }
        } else {
            Text(verbatim: "–")
                .font(.callout)
                .foregroundStyle(.secondaryInk)
                .accessibilityLabel(Text("duplicates.value.none"))
        }
    }

    private func hidden(_ text: String) -> String {
        if type == .creditCard, row.subject == "number", let masked = CardMask.text(forNumber: text) { return masked }
        return "••••••••"
    }
}

private extension String {
    var capitalizedFirst: String { prefix(1).uppercased() + dropFirst() }
}

// MARK: - Texts of the review

extension DuplicatesText {
    /// The username of the copies, else the vaults that hold them.
    static func describe(_ group: FfiDuplicateGroup) -> String {
        if let user = group.copies.first?.summary.listSubtitle, !user.isEmpty { return user }
        var vaults: [String] = []
        for c in group.copies where !vaults.contains(c.vaultName) { vaults.append(c.vaultName) }
        return vaults.formatted(.list(type: .and, width: .narrow))
    }

    /// A note with its inline Markdown, its links left as words: this screen only compares.
    static func note(_ text: String) -> AttributedString {
        var note = ItemDetailView.markdown(text)
        note.link = nil
        return note
    }

    /// The name of a line: the aspect, or the field's own label.
    static func rowLabel(_ row: FfiDuplicateRow) -> String {
        if row.aspect == .fields, !row.label.isEmpty {
            return CoreLabels.fieldLabel(FfiField(
                id: row.subject, label: row.label, kind: .text, value: .empty, required: false,
                repeatable: false, autofill: false))
        }
        return aspect(row.aspect)
    }

    /// The question of a group with conflicts.
    static func question(_ group: FfiDuplicateGroup) -> String {
        let conflicts = group.rows.filter { $0.kind == .conflict }
        guard conflicts.count == 1, let row = conflicts.first else {
            return String(localized: "duplicates.question.many")
        }
        switch row.aspect {
        case .password: return String(localized: "duplicates.question.password")
        case .username: return String(localized: "duplicates.question.username")
        case .totp: return String(localized: "duplicates.question.totp")
        case .notes: return String(localized: "duplicates.question.notes")
        default: return String(localized: "duplicates.question.field \(rowLabel(row))")
        }
    }

    /// What merging a sure group adds to the kept copy: "Ajoute : site mail.google.com, étiquette
    /// Famille". Never a secret.
    static func additions(_ group: FfiDuplicateGroup) -> String {
        var parts: [String] = []
        for row in group.rows where row.kind != .conflict {
            switch (row.aspect, row.kind) {
            case (.websites, _), (.tags, _), (.attachments, _), (.passkeys, _):
                let base = Set(lines(row.values.first ?? nil))
                var extra: [String] = []
                for v in row.values.dropFirst() {
                    for line in lines(v) where !base.contains(line) && !extra.contains(line) { extra.append(line) }
                }
                for e in extra {
                    switch row.aspect {
                    case .websites: parts.append(String(localized: "duplicates.add.website \(e)"))
                    case .tags: parts.append(String(localized: "duplicates.add.tag \(e)"))
                    case .attachments: parts.append(String(localized: "duplicates.add.file \(e)"))
                    default: parts.append(String(localized: "duplicates.add.passkey \(e)"))
                    }
                }
            case (.title, _):
                continue
            case (.password, .kept):
                parts.append(String(localized: row.winner == 0 ? "duplicates.add.olderPassword" : "duplicates.add.newerPassword"))
            default:
                // A field or a note one copy holds: named, its value never shown here.
                if let w = row.winner, w > 0 { parts.append(rowLabel(row)) }
            }
        }
        guard !parts.isEmpty else { return String(localized: "duplicates.add.none") }
        return String(localized: "duplicates.adds \(parts.formatted(.list(type: .and, width: .narrow)))")
    }

    private static func lines(_ v: FfiFieldValue?) -> [String] {
        guard case .text(let t)? = v else { return [] }
        return t.split(separator: "\n").map(String.init)
    }

    /// A value as text, as the detail shows it.
    @MainActor static func value(_ v: FfiFieldValue) -> String {
        switch v {
        case .text(let s), .url(let s), .email(let s), .phone(let s): s
        case .password(let s), .concealed(let s), .otp(let s), .mnemonic(let s): s
        case .menu(let s): CoreLabels.menuOption(s)
        case .date(let d): FieldDates.long(d)
        case .monthYear(let year, let month): FieldDates.monthYear(year: year, month: month)
        case .number(let n): String(n)
        case .money(let minor, let currency): Money.formatted(minorUnits: minor, currency: currency)
        case .address(let a): AddressEditor.lines(a)
        case .location(let l): l.address.flatMap { $0.isEmpty ? nil : $0 } ?? LocationEditor.coordinates(l)
        case .sshKey(let k): k.fingerprintSha256
        case .barcode(let value, _): value
        case .passkey(let p): p.rpId
        case .file(let f): f.name
        case .itemLink, .empty: ""
        }
    }
}

// MARK: - Merge two picked items (Mac list)

/// Two rows the user picked in the Mac list, merged through the same review as a found group:
/// which item stays ("Garder"), the lines that differ with a choice on each conflict, then the core's
/// merge (the other copy archived intact with its note).
struct MergePickSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let refs: [ItemRef]
    var onMerged: () -> Void = {}

    @State private var group: FfiDuplicateGroup?
    /// The id of the item that stays; nil until the core's suggestion arrives.
    @State private var keptID: String?
    /// Subject to the item id of the copy whose value wins ("" keeps both notes).
    @State private var answers: [String: String] = [:]
    @State private var busy = false

    private var keys: [FfiItemKey] { refs.map { FfiItemKey(vaultId: $0.vaultID, itemId: $0.itemID) } }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.l) {
            Text("merge.pick.title")
                .font(.title2.weight(.semibold))
                .accessibilityAddTraits(.isHeader)
            if let group {
                content(group)
            } else {
                ProgressView().frame(maxWidth: .infinity, minHeight: 160)
            }
        }
        .padding(Theme.Space.xl)
        .frame(minWidth: 620, idealWidth: 720)
        .task(id: keptID) { await load() }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("merge.pick")
    }

    @ViewBuilder private func content(_ group: FfiDuplicateGroup) -> some View {
        Picker("merge.pick.keep", selection: Binding(
            get: { keptID ?? group.copies.first?.summary.id ?? "" },
            set: { keptID = $0 })
        ) {
            ForEach(group.copies.filter(\.writable), id: \.summary.id) { copy in
                Text(verbatim: copy.summary.title.isEmpty ? copy.vaultName : copy.summary.title)
                    .tag(copy.summary.id)
            }
        }
        .pickerStyle(.segmented)
        .disabled(busy)
        .accessibilityIdentifier("merge.pick.keep")
        DuplicateGroupHeader(group: group, iconSize: 40)
        if group.rows.contains(where: { $0.kind == .conflict }) {
            Text(verbatim: DuplicatesText.question(group))
                .font(.headline)
                .fixedSize(horizontal: false, vertical: true)
        } else {
            Text(verbatim: DuplicatesText.additions(group))
                .font(.callout)
                .foregroundStyle(.secondaryInk)
                .fixedSize(horizontal: false, vertical: true)
        }
        ScrollView {
            DuplicateDiffTable(
                group: group, layout: .page, answer: { answer(group, $0) },
                choose: { row, id in answers[row.subject] = id })
        }
        .frame(maxHeight: 420)
        Text("duplicates.review.footer")
            .font(.footnote)
            .foregroundStyle(.secondaryInk)
            .fixedSize(horizontal: false, vertical: true)
        HStack {
            Spacer()
            Button("common.cancel", role: .cancel) { dismiss() }
                .keyboardShortcut(.cancelAction)
            Button {
                merge(group)
            } label: {
                HStack(spacing: 6) {
                    if busy { ProgressView().controlSize(.small) }
                    Text("merge.pick.merge")
                }
            }
            .buttonStyle(.glassProminent).tint(Theme.accent)
            .keyboardShortcut(.defaultAction)
            .disabled(busy || group.copies.first?.writable != true)
            .accessibilityIdentifier("merge.pick.merge")
        }
        .controlSize(.large)
    }

    private func load() async {
        let primary = keys.first { $0.itemId == keptID }
        do {
            let found = try await model.session.duplicateGroup(for: keys, primary: primary)
            // Answers name item ids: they stay right whichever copy is kept.
            group = found
            if keptID == nil { keptID = found.copies.first?.summary.id }
        } catch {
            model.showToast(VaultError(error).localizedMessage, kind: .error)
            dismiss()
        }
    }

    /// The user's answer, else the core's default ("" for two notes kept together).
    private func answer(_ group: FfiDuplicateGroup, _ row: FfiDuplicateRow) -> String {
        if let chosen = answers[row.subject] { return chosen }
        guard let w = row.winner, Int(w) < group.copies.count else { return "" }
        return group.copies[Int(w)].summary.id
    }

    private func merge(_ group: FfiDuplicateGroup) {
        guard let primary = group.copies.first else { return }
        let picks: [FfiDuplicateChoice] = group.rows.filter { !$0.subject.isEmpty }.compactMap { row in
            let id = answer(group, row)
            if id.isEmpty { return row.subject == "notes" ? FfiDuplicateChoice(subject: row.subject, fromItemId: nil) : nil }
            return FfiDuplicateChoice(subject: row.subject, fromItemId: id)
        }
        let titleFrom = picks.first { $0.subject == "title" }?.fromItemId
        let title = group.copies.first { $0.summary.id == titleFrom }?.summary.title ?? primary.summary.title
        busy = true
        Task {
            defer { busy = false }
            do {
                try await model.session.mergeDuplicates(
                    primary: primary.key, others: group.copies.dropFirst().filter(\.writable).map(\.key),
                    answers: picks, primaryTitle: title)
                model.showToast(String(localized: "merge.pick.done \(title)"))
                onMerged()
                dismiss()
            } catch {
                model.showToast(VaultError(error).localizedMessage, kind: .error)
            }
        }
    }
}
