import Foundation
import OnePassCore

/// The vault steps of "Changer pour moi" (spec 2026-12-04, 4.2): each one core call, saved and
/// synced like any edit.
extension VaultSession {
    /// Saves `next` as the login's password before the site sees it; the old one goes to history
    /// and the item gets `onepass:pending-change`.
    public func changeBegin(vaultID: String, itemID: String, next: String) async throws {
        _ = try await write { try $0.changeBegin(vaultId: vaultID, itemId: itemID, next: next) }
    }

    /// The site took the new password: drops the pending tag.
    public func changeConfirm(vaultID: String, itemID: String) async throws {
        _ = try await write { try $0.changeConfirm(vaultId: vaultID, itemId: itemID) }
    }

    /// The site refused the new password: the old one is current again.
    public func changeRollback(vaultID: String, itemID: String) async throws {
        _ = try await write { try $0.changeRollback(vaultId: vaultID, itemId: itemID) }
    }
}

/// What "Changer pour moi" reads from a login item.
public struct ChangeForMeItem: Sendable, Equatable {
    /// Set on an item whose new password waits for the site (`PENDING_CHANGE_TAG`).
    public static let pendingTag = "onepass:pending-change"

    public let vaultID: String
    public let itemID: String
    public let username: String
    public let password: String
    public let url: String
    /// The item's TOTP secret or `otpauth://` URI, when it has one.
    public let totpSecret: String?
    public let pending: Bool

    /// Nil unless the item is a login with a username, a password and an https website.
    public init?(_ item: FfiItem) {
        guard item.itemType == .login, item.trashedAt == nil else { return nil }
        let fields = item.sections.flatMap(\.fields)
        func value(_ id: String) -> FfiFieldValue? { fields.first { $0.id == id }?.value }
        var username = ""
        switch value("username") {
        case .text(let v)?, .email(let v)?: username = v
        default: break
        }
        guard case .password(let password)? = value("password"), !password.isEmpty, !username.isEmpty else {
            return nil
        }
        let pages = item.urls.map(\.url).filter { $0.lowercased().hasPrefix("https://") }
        guard let url = item.urls.first(where: { $0.primary && $0.url.lowercased().hasPrefix("https://") })?.url
            ?? pages.first
        else { return nil }
        var secret: String?
        if case .otp(let s)? = value("totp"), !s.isEmpty { secret = s }
        self.vaultID = item.vaultId
        self.itemID = item.id
        self.username = username
        self.password = password
        self.url = url
        self.totpSecret = secret
        self.pending = item.tags.contains(Self.pendingTag)
    }

    /// The current TOTP code, when the item holds a secret.
    public func totpCode(at date: Date = Date()) -> String? {
        guard let totpSecret else { return nil }
        return try? totpNow(secretOrUri: totpSecret, unixSeconds: UInt64(max(0, date.timeIntervalSince1970))).code
    }

    /// A new password: 20 characters with symbols, then 16 letters and digits after a rejection.
    public static func newPassword(attempt: Int) -> String? {
        let recipe = FfiPasswordRecipe.characters(
            length: attempt == 1 ? 20 : 16, digits: true, symbols: attempt == 1, avoidAmbiguous: true)
        return try? passwordFromRules(rules: [], fallback: recipe)
    }
}

extension ChangeForMeItem: Identifiable {
    public var id: String { itemID }
}
