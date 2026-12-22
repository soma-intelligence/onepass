import DesignKit
import SwiftUI
import VaultKit

/// "Pour ce site" (strict matches, with the passkeys the request accepts) first, then "Autres
/// éléments" (every other Login), folded until an explicit gesture or a search (spec 5 and 8: a
/// choice outside the matches always takes a gesture). Rows as in the app: site icon or category
/// artwork, title, username, and "Passkey" on the rows that sign in with one.
///
/// Without any service (an app without associated domain, G8) there is nothing to match: the list
/// opens on the search, focused, with the Logins used last first. "Nouveau login" creates, saves and
/// fills a Login with a generated password (MACAPP-03). With several accounts, a menu switches the
/// account (MACAPP-06). On the Mac, the arrows move a selection and Return fills it (MACAPP-08).
///
/// A Login picked from the other items while an app asks (its App ID came with the request) is
/// offered once to be kept for that app: "Always use for this app" writes the App ID into the
/// Login, which is then a match there; "Just this once" only fills. Never bound without the tap.
/// The dialog names the app and shows its App ID, the only part the app does not choose freely.
struct CandidateListView: View {
    let model: AutoFillModel
    let session: VaultSession
    let matches: [FfiAutofillCandidate]
    let others: [FfiAutofillCandidate]
    /// A one-time code list: a row fills the current code instead of the password.
    let oneTimeCode: Bool
    /// The site or app asking, for the heading ("Pour exemple.fr").
    var site: String?
    var accounts: AutoFillAccounts?
    var switchAccount: (@MainActor (String) -> Void)?

    @State private var query = ""
    @State private var showOthers = false
    @State private var busy = false
    @State private var creating = false
    @FocusState private var searchFocused: Bool
    /// The keyboard selection (Mac): an index in `keyboardRows`.
    @State private var selection = 0
    /// A Login picked from the other items that the asking app can remember.
    @State private var bindOffer: BindOffer?

    private struct BindOffer {
        let candidate: FfiAutofillCandidate
        let app: AutoFillService
    }
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        AutoFillScaffold(title: oneTimeCode ? Text("views.verificationCodes") : Text("views.chooseAccount"), model: model) {
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 8) {
                        if let accounts, accounts.accounts.count > 1 {
                            accountMenu(accounts)
                        }
                        SessionErrorText(session: session)
                            .padding(.horizontal, 16)
                        if model.listWithoutService {
                            newLoginCard
                        } else {
                            matchesSection
                            if shownMatches.isEmpty && model.canCreateLogin { newLoginCard }
                        }
                        if !others.isEmpty {
                            othersSection
                                .padding(.top, 16)
                        }
                        if !shownMatches.isEmpty && !model.listWithoutService && model.canCreateLogin {
                            newLoginCard
                                .padding(.top, 16)
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 8)
                    .padding(.bottom, 24)
                }
                .scrollDismissesKeyboard(.immediately)
                .searchable(text: $query, prompt: Text("views.searchOnepass"))
                .searchFocused($searchFocused)
                // Return in a search the user typed fills the first row it shows.
                .onSubmit(of: .search) { if !query.isEmpty { fillSelection() } }
                #if os(macOS)
                .onKeyPress(.downArrow) { moveSelection(1, proxy) }
                .onKeyPress(.upArrow) { moveSelection(-1, proxy) }
                .onKeyPress(.return) {
                    fillSelection()
                    return .handled
                }
                .background {
                    // Command-F: the search field.
                    Button("views.searchOnepass") { searchFocused = true }
                        .keyboardShortcut("f", modifiers: .command)
                        .hidden()
                }
                #endif
                .onChange(of: query) { selection = 0 }
                .disabled(busy)
            }
            .navigationDestination(isPresented: $creating) {
                NewLoginView(model: model, session: session, site: site)
            }
        }
        .onAppear {
            // No service: every Login is a manual choice, the search is where to start (G8).
            if model.listWithoutService {
                showOthers = true
                searchFocused = true
            }
        }
        .confirmationDialog(
            Text("views.alwaysUse.title \(bindOffer?.app.shownName ?? "")"),
            isPresented: Binding(get: { bindOffer != nil }, set: { if !$0 { bindOffer = nil } }),
            titleVisibility: .visible, presenting: bindOffer
        ) { offer in
            Button("views.alwaysUse.confirm") {
                act { await model.choose(offer.candidate, alwaysForApp: true) }
            }
            .accessibilityIdentifier("autofill.alwaysUse.confirm")
            Button("views.alwaysUse.once") {
                act { await model.choose(offer.candidate) }
            }
            .accessibilityIdentifier("autofill.alwaysUse.once")
            Button("common.cancel", role: .cancel) {}
        } message: { offer in
            // The App ID as the system gave it, under the name the app chose for itself: a
            // look-alike name cannot pass for another app.
            Text("views.alwaysUse.detail \(offer.app.identifier)")
        }
    }

    /// Fills `candidate`, after asking whether the app should remember it when it can.
    private func pick(_ candidate: FfiAutofillCandidate) {
        if let app = model.rememberableApp(for: candidate) {
            bindOffer = BindOffer(candidate: candidate, app: app)
        } else {
            act { await model.choose(candidate) }
        }
    }

    // MARK: - Account switcher (MACAPP-06)

    private func accountMenu(_ accounts: AutoFillAccounts) -> some View {
        let current = accounts.accounts.first { $0.slot == accounts.current }
        return Menu {
            ForEach(accounts.accounts) { account in
                Button {
                    guard account.slot != accounts.current else { return }
                    switchAccount?(account.slot)
                } label: {
                    if account.slot == accounts.current {
                        Label(AutoFillAccounts.name(account), systemImage: "checkmark")
                    } else {
                        Label(AutoFillAccounts.name(account), systemImage: account.symbol)
                    }
                }
                .accessibilityIdentifier("autofill.account.\(account.slot)")
            }
        } label: {
            HStack(spacing: 4) {
                Text("views.accountMenu \(current.map(AutoFillAccounts.name) ?? "")")
                Image(systemName: "chevron.up.chevron.down")
                    .font(.caption.weight(.semibold))
                    .accessibilityHidden(true)
            }
            .font(.subheadline.weight(.medium))
            .foregroundStyle(.actionInk)
            #if os(iOS)
            .frame(minHeight: 44)
            #else
            .frame(minHeight: 28)
            #endif
            .contentShape(Rectangle())
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .padding(.horizontal, 16)
        .accessibilityIdentifier("autofill.accounts")
    }

    // MARK: - New Login (MACAPP-03)

    @ViewBuilder private var newLoginCard: some View {
        if model.canCreateLogin {
            Button {
                creating = true
            } label: {
                actionRow {
                    Text("views.newLogin")
                    Spacer(minLength: 8)
                    Image(systemName: "plus").accessibilityHidden(true)
                }
            }
            .buttonStyle(AutoFillRowStyle())
            .autofillCard()
            .accessibilityIdentifier("autofill.newLogin")
        }
    }

    /// A row that is one action, in the accent.
    private func actionRow<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        HStack(spacing: 0) { content() }
            .font(.body.weight(.medium))
            .foregroundStyle(.actionInk)
            .padding(.horizontal, 16)
            .frame(minHeight: AutoFillMetrics.row)
            .contentShape(Rectangle())
    }

    // MARK: - Sections

    @ViewBuilder private var matchesSection: some View {
        if let site {
            AutoFillLabel("views.forSite \(site)")
        } else {
            AutoFillLabel("views.forThisSite")
        }
        if shownMatches.isEmpty {
            AutoFillEmptyText(query.isEmpty ? "views.noItems" : "views.noResults")
        } else {
            AutoFillCardRows {
                ForEach(shownMatches, id: \.key) { candidate in
                    rows(for: candidate)
                }
            }
        }
    }

    @ViewBuilder private var othersSection: some View {
        if othersVisible {
            AutoFillLabel(model.listWithoutService ? "views.recentItems" : "views.otherItems")
            if shownOthers.isEmpty {
                AutoFillEmptyText("views.noResults")
            } else {
                AutoFillCardRows {
                    ForEach(shownOthers, id: \.key) { candidate in
                        rows(for: candidate)
                    }
                }
            }
        } else {
            Button {
                withAnimation(AutoFillMotion.layout(reduceMotion: reduceMotion)) { showOthers = true }
            } label: {
                actionRow {
                    Text("views.otherItems")
                    Spacer(minLength: 8)
                    Image(systemName: "chevron.down").accessibilityHidden(true)
                }
            }
            .buttonStyle(AutoFillRowStyle())
            .autofillCard()
            .accessibilityLabel(Text("views.showMoreItems \(others.count)"))
            .accessibilityIdentifier("autofill.others")
        }
    }

    // MARK: - Rows

    private func fillsSecret(_ candidate: FfiAutofillCandidate) -> Bool {
        oneTimeCode ? candidate.hasTotp : (candidate.hasPassword || candidate.passkeys.isEmpty)
    }

    @ViewBuilder private func rows(for candidate: FfiAutofillCandidate) -> some View {
        let fillsSecret = fillsSecret(candidate)
        if fillsSecret {
            Button {
                pick(candidate)
            } label: {
                row(candidate, detail: candidate.user, passkey: false)
                    .background(selectedKey == candidate.key ? Theme.accent.opacity(0.14) : .clear)
            }
            // The title of the list says it to the eye, each row says it to VoiceOver.
            .accessibilityValue(oneTimeCode ? Text("views.verificationCode") : Text(verbatim: ""))
            .buttonStyle(AutoFillRowStyle())
            .id(candidate.key)
            .accessibilityIdentifier(autofillIdentifier("candidate", candidate.title))
        }
        ForEach(Array(candidate.passkeys.enumerated()), id: \.offset) { index, ref in
            Button {
                act { await model.choosePasskey(ref, in: candidate) }
            } label: {
                row(candidate, detail: ref.userName.isEmpty ? candidate.user : ref.userName, passkey: true)
            }
            .buttonStyle(AutoFillRowStyle())
            .accessibilityIdentifier(
                !fillsSecret && index == 0
                    ? autofillIdentifier("candidate", candidate.title)
                    : autofillIdentifier("passkey", candidate.title) + (index == 0 ? "" : ".\(index)"))
        }
    }

    private func row(_ candidate: FfiAutofillCandidate, detail: String, passkey: Bool) -> some View {
        AutoFillRow(
            type: .login, title: candidate.title, detail: detail.isEmpty ? (candidate.url ?? "") : detail,
            url: candidate.url, custom: session.customIconKey(itemID: candidate.itemId, vaultID: candidate.vaultId)
        ) {
            if passkey {
                Text("term.passkey")
                    .font(.subheadline)
                    .foregroundStyle(.secondaryInk)
            }
        }
    }

    private func act(_ action: @escaping @MainActor () async -> Void) {
        guard !busy else { return }
        busy = true
        session.lastError = nil
        Task {
            await action()
            busy = false
        }
    }

    // MARK: - Keyboard (Mac, MACAPP-08)

    /// The rows the arrows walk: the matches, then the others once shown.
    private var keyboardRows: [FfiAutofillCandidate] {
        shownMatches + (othersVisible ? shownOthers : [])
    }

    /// The selected row; none on iOS (touch has no selection).
    private var selectedKey: String? {
        #if os(macOS)
        let rows = keyboardRows
        return rows.indices.contains(selection) ? rows[selection].key : nil
        #else
        return nil
        #endif
    }

    private func moveSelection(_ step: Int, _ proxy: ScrollViewProxy) -> KeyPress.Result {
        let rows = keyboardRows
        guard !rows.isEmpty else { return .ignored }
        selection = min(max(selection + step, 0), rows.count - 1)
        proxy.scrollTo(rows[selection].key)
        return .handled
    }

    /// Return (or the search's submit): fills the selected row (the first one when nothing moved),
    /// its first offered passkey for a passkey-only Login.
    private func fillSelection() {
        let rows = keyboardRows
        guard rows.indices.contains(selection) else { return }
        let candidate = rows[selection]
        if fillsSecret(candidate) {
            pick(candidate)
        } else if let ref = candidate.passkeys.first {
            act { await model.choosePasskey(ref, in: candidate) }
        }
    }

    // MARK: - Search

    private var othersVisible: Bool { showOthers || !query.isEmpty }
    private var shownMatches: [FfiAutofillCandidate] { matches.filter(matchesQuery) }
    private var shownOthers: [FfiAutofillCandidate] { others.filter(matchesQuery) }

    private func matchesQuery(_ candidate: FfiAutofillCandidate) -> Bool {
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !needle.isEmpty else { return true }
        return [candidate.title, candidate.user, candidate.url ?? ""]
            .contains { $0.localizedStandardContains(needle) }
    }
}

extension FfiAutofillCandidate {
    /// Unique per item across vaults.
    var key: String { "\(vaultId):\(itemId)" }
}
