import SwiftUI

/// Red banner shown when the core refused tampered storage data.
public struct IntegrityBanner: View {
    private let kind: String
    private let showsTitle: Bool

    /// `showsTitle` false: the page is already titled "Données refusées", the banner says what happened.
    public init(kind: String, showsTitle: Bool = true) {
        self.kind = kind
        self.showsTitle = showsTitle
    }

    nonisolated static var fallback: String {
        String(localized: "integrityBanner.storageReturnedTamperedData", bundle: DesignKitStrings.bundle)
    }

    /// Text for a core `Integrity { kind }`.
    public nonisolated static func message(for kind: String) -> String {
        switch kind {
        case "account_missing": String(localized: "integrityBanner.accountDisappearedFromStorage", bundle: DesignKitStrings.bundle)
        case "vault_missing": String(localized: "integrityBanner.vaultDisappearedFromStorage", bundle: DesignKitStrings.bundle)
        case "manifest_rollback": String(localized: "integrityBanner.oldVersionOfData", bundle: DesignKitStrings.bundle)
        case "manifest_missing_item": String(localized: "integrityBanner.itemWasHeldBack", bundle: DesignKitStrings.bundle)
        case "manifest_unexpected_item": String(localized: "integrityBanner.unknownItemWasAdded", bundle: DesignKitStrings.bundle)
        case "manifest_item_mismatch": String(localized: "integrityBanner.itemDoesntMatchVaults", bundle: DesignKitStrings.bundle)
        case "commitment", "aead": String(localized: "integrityBanner.encryptedDataWasModified", bundle: DesignKitStrings.bundle)
        case "signature", "params_unsigned": String(localized: "integrityBanner.signatureInvalid", bundle: DesignKitStrings.bundle)
        case "params_downgrade": String(localized: "integrityBanner.accountsSecuritySettingsWere", bundle: DesignKitStrings.bundle)
        case "wrong_kind", "wrong_context": String(localized: "integrityBanner.recordWasMovedOr", bundle: DesignKitStrings.bundle)
        default: fallback
        }
    }

    private static let tint = Theme.RX.Palette.negative.color
    private static let fill = tint.opacity(0.12)

    public var body: some View {
        HStack(alignment: .top, spacing: Theme.Space.s) {
            Image(systemName: "exclamationmark.shield.fill")
                .foregroundStyle(Self.tint)
                // Said first, then the title and the message: a label on the whole banner hid them.
                .accessibilityLabel(Text("integrityBanner.integrityAlert", bundle: DesignKitStrings.bundle))
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                if showsTitle {
                    Text("integrityBanner.dataRefused", bundle: DesignKitStrings.bundle).font(.headline)
                }
                Text(Self.message(for: kind)).font(showsTitle ? .subheadline : .headline)
                    .foregroundStyle((showsTitle ? Theme.RX.Palette.textSecondary : Theme.RX.Palette.textPrimary).color)
            }
            Spacer(minLength: 0)
        }
        .padding(Theme.Space.inCard)
        .washBackground(
            Theme.Wash.alert(Self.fill), flat: Self.fill,
            in: RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous))
        .accessibilityElement(children: .combine)
    }
}

#Preview("IntegrityBanner") {
    VStack {
        IntegrityBanner(kind: "manifest_rollback")
        IntegrityBanner(kind: "autre")
    }
    .padding()
}
