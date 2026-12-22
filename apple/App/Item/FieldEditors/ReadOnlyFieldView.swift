import DesignKit
import SwiftUI
import VaultKit

/// Passkeys (created by the AutoFill extension) and files are read only.
struct ReadOnlyFieldView: View {
    let field: FfiField

    var body: some View {
        Text(verbatim: Self.describe(field.value))
            .foregroundStyle(Theme.RX.Palette.textSecondary.color)
            .accessibilityIdentifier("editor.field.\(field.id)")
    }

    static func describe(_ value: FfiFieldValue) -> String {
        switch value {
        case .passkey(let p):
            let who = [p.userName, p.rpId].filter { !$0.isEmpty }.joined(separator: ", ")
            return who.isEmpty ? FieldDates.day(p.createdAt) : who
        case .file(let f):
            return "\(f.name), \(ByteCountFormatter.string(fromByteCount: Int64(clamping: f.size), countStyle: .file))"
        default:
            return String(localized: "app.none")
        }
    }
}
