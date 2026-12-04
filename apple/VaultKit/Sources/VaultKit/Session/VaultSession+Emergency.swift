import Foundation
import OnePassCore

/// The emergency sheet (OP-40, spec 2026-12-04): items marked "Urgence" with only the fields
/// their owner chose. A view of the unlocked vault: never a widget, a notification or a lock
/// screen. Hidden vaults are excluded.
extension VaultSession {
    public func emergencySheet() async throws -> [FfiCompanionEntry] {
        let excluded = Array(hiddenVaultIDs)
        return try await read { try $0.emergencySheet(excludedVaultIds: excluded) }
    }

    /// Puts the item on the sheet (or takes it off) with the fields `fieldIDs` shown there.
    public func setEmergency(_ on: Bool, fieldIDs: [String], itemID: String, vaultID: String) async throws {
        try await write { try $0.setEmergency(vaultId: vaultID, itemId: itemID, on: on, fieldIds: fieldIDs) }
    }
}

/// Which fields of an item can be marked for the emergency sheet or put in a share link: the
/// filled, showable ones (never a passkey, SSH key, file, item link, place or one-time code).
public enum EmergencyFields {
    public static func candidates(of item: FfiItem) -> [FfiField] {
        var seen = Set<String>()
        return item.sections.flatMap(\.fields).filter { field in
            guard isShowable(field.value), seen.insert(field.id).inserted else { return false }
            return true
        }
    }

    public static func isShowable(_ value: FfiFieldValue) -> Bool {
        switch value {
        case .text(let s), .concealed(let s), .password(let s), .url(let s), .email(let s), .phone(let s),
            .menu(let s), .mnemonic(let s):
            return !s.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        case .barcode(let value, _):
            return !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        case .date, .monthYear, .number, .money, .address:
            return true
        default:
            return false
        }
    }
}

extension VaultSession {
    /// The account the links of `LinkShareCenter` are filed under (`LinkShareStore.forAccount`).
    public var linkShareAccountID: String? { settings.accountID }
}
