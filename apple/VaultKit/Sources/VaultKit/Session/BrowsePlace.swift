import Foundation

/// Where the user was when the system locked the vault, brought back by the next unlock of the same
/// account. Identifiers and the text typed in a search field only, in memory: no value of an item, no
/// open editor and nothing revealed. `Page` is the app's own page type.
public struct BrowsePlace<Page: Hashable & Sendable>: Equatable, Sendable {
    /// The list a Watchtower card opened ("Voir les éléments"): its label, never an item's title.
    public struct FlaggedList: Equatable, Sendable {
        public var title: String
        public var itemIDs: Set<String>
        public var check: String?

        public init(title: String, itemIDs: Set<String>, check: String?) {
            self.title = title
            self.itemIDs = itemIDs
            self.check = check
        }
    }

    public struct Item: Hashable, Sendable {
        public var vaultID: String
        public var itemID: String

        public init(vaultID: String, itemID: String) {
            self.vaultID = vaultID
            self.itemID = itemID
        }
    }

    public var page: Page
    public var filter: ItemFilter
    public var item: Item?
    /// The item list's search field, and Home's.
    public var listSearch: String
    public var homeSearch: String
    public var flagged: FlaggedList?

    public init(
        page: Page, filter: ItemFilter = .all, item: Item? = nil, listSearch: String = "", homeSearch: String = "",
        flagged: FlaggedList? = nil
    ) {
        self.page = page
        self.filter = filter
        self.item = item
        self.listSearch = listSearch
        self.homeSearch = homeSearch
        self.flagged = flagged
    }

    /// The place as `session` can still show it: what left the vault, was hidden on this device or
    /// went with Travel Mode is dropped, and a filter with nothing behind it gives the whole list.
    @MainActor
    public func stillShown(in session: VaultSession) -> BrowsePlace {
        var place = self
        place.filter = session.stillShows(filter) ? filter : .all
        if let item, !session.stillShows(item: item.itemID, vault: item.vaultID) { place.item = nil }
        if var list = flagged {
            list.itemIDs = session.shownItemIDs(list.itemIDs)
            place.flagged = list.itemIDs.isEmpty ? nil : list
        }
        return place
    }
}

extension VaultSession {
    /// The item is in the open vault, and not in a vault hidden on this device.
    public func stillShows(item itemID: String, vault vaultID: String) -> Bool {
        !hiddenVaultIDs.contains(vaultID) && summaries.contains { $0.id == itemID && $0.vaultId == vaultID }
    }

    /// Whether `filter` still names something: a vault on screen, a tag in use.
    public func stillShows(_ filter: ItemFilter) -> Bool {
        switch filter {
        case .vault(let id): vaults.contains { $0.id == id }
        case .tag: summaries.contains { !hiddenVaultIDs.contains($0.vaultId) && filter.matches($0) }
        case .all, .favorites, .nearby, .passkeys, .category, .archive, .trash: true
        }
    }

    func shownItemIDs(_ ids: Set<String>) -> Set<String> {
        ids.intersection(summaries.filter { !hiddenVaultIDs.contains($0.vaultId) }.map(\.id))
    }
}
