import DesignKit
import SwiftUI
import VaultKit

/// The current one-time code ("123 456") and its countdown (a ring in the editor, a ring pill in
/// the detail), refreshed every second. The secret itself is never shown here.
struct TotpCodeView: View {
    let secret: String
    var compact = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        classicBody
    }

    private var classicBody: some View {
        // Every frame while shown, so the ring drains smoothly; once a second with Reduce Motion.
        TimelineView(.animation(minimumInterval: reduceMotion ? 1.0 : 1.0 / 30)) { context in
            if let code = Self.code(secret, at: context.date) {
                HStack(spacing: Theme.Space.m) {
                    Text(verbatim: Self.grouped(code.code))
                        .font(compact ? .callout.monospacedDigit() : .title3.monospacedDigit())
                        .contentTransition(reduceMotion ? .identity : .numericText())
                        .animation(reduceMotion ? nil : Motion.control(reduceMotion: false), value: code.code)
                        .accessibilityLabel(Text("term.oneTimeCode"))
                        .accessibilityValue(Text(verbatim: code.code))
                    if compact {
                        TotpRing(remaining: Int(code.remaining), period: Int(code.period), exact: reduceMotion ? nil : Self.exactRemaining(period: code.period, at: context.date))
                    } else {
                        TotpCountdown(remaining: Int(code.remaining), period: Int(code.period), exact: reduceMotion ? nil : Self.exactRemaining(period: code.period, at: context.date))
                    }
                }
            } else {
                Text("item.invalidSecretPasteBase32")
                    .font(.footnote)
                    .foregroundStyle(Theme.RX.Palette.textSecondary.color)
            }
        }
    }

    /// Seconds left in the current period, with their fraction.
    static func exactRemaining(period: UInt32, at date: Date) -> Double {
        let length = Double(max(period, 1))
        return length - date.timeIntervalSince1970.truncatingRemainder(dividingBy: length)
    }

    /// Cheap core call (HMAC), fine on the main actor.
    static func code(_ secret: String, at date: Date) -> FfiTotpCode? {
        try? totpNow(secretOrUri: secret, unixSeconds: UInt64(max(0, date.timeIntervalSince1970)))
    }

    /// "123456" gives "123 456"; other lengths are split in two halves.
    static func grouped(_ code: String) -> String {
        guard code.count >= 6 else { return code }
        let half = code.index(code.startIndex, offsetBy: code.count / 2)
        return "\(code[..<half]) \(code[half...])"
    }
}

/// Detail row of a one-time code field, built like the password row: label, live code ("677 282"),
/// then the seconds left and a small ring at the trailing edge, then the actions (Copier le code).
/// A tap on the row copies the current code. While the screen is captured (iOS, visionOS) the code
/// is drawn as bullets; Copier still works.
struct TotpFieldView: View {
    @Environment(\.rxCards) private var rxCards
    let field: FfiField
    var captured = false
    let onCopy: (String) -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    /// A bare "TOTP" or "OTP" label (an import, an older item) reads "Code de vérification" in both
    /// looks; any other label stays as typed.
    private var label: String {
        Self.label(of: field)
    }

    static func label(of field: FfiField) -> String {
        let shown = field.displayLabel
        if shown.caseInsensitiveCompare("TOTP") == .orderedSame || shown.caseInsensitiveCompare("OTP") == .orderedSame {
            return String(localized: "rx.item.verificationCode").detailLabelCase
        }
        return shown.detailLabelCase
    }

    var body: some View {
        // Every frame while shown, so the ring drains smoothly; once a second with Reduce Motion.
        TimelineView(.animation(minimumInterval: reduceMotion ? 1.0 : 1.0 / 30)) { context in
            let code = TotpCodeView.code(field.value.text, at: context.date)
            let copyAction: (() -> Void)? = code == nil ? nil : { copyCurrent() }
            DetailRow(
                label: label, copyIdentifier: "field.copy.\(field.id)",
                copyLabel: Text("Copier le code"), copyShortcut: "⌘⇧C", onCopy: copyAction, showsMenu: false
            ) {
                value(code)
            } accessory: {
                if let code, !captured {
                    TotpSecondsBadge(
                        remaining: Int(code.remaining), period: Int(code.period),
                        exact: reduceMotion ? nil : TotpCodeView.exactRemaining(period: code.period, at: context.date))
                }
            } menu: {
                EmptyView()
            }
            // The invalid secret's message has no name of its own.
            .namingValue(captured || code != nil)
        }
    }

    @ViewBuilder private func value(_ code: FfiTotpCode?) -> some View {
        if captured {
            Text(verbatim: FieldRow.mask)
                .font(.body.monospacedDigit())
                .accessibilityLabel(Text(label))
                .accessibilityValue(Text("item.hidden2"))
        } else if let code {
            Text(verbatim: TotpCodeView.grouped(code.code))
                .font(rxCards ? .title2.weight(.semibold).monospacedDigit() : .body.monospacedDigit())
                .contentTransition(reduceMotion ? .identity : .numericText())
                .animation(reduceMotion ? nil : Motion.control(reduceMotion: false), value: code.code)
                .accessibilityLabel(Text(label))
                .accessibilityValue(Text(verbatim: code.code))
        } else {
            Text("item.invalidSecretPasteBase32")
                .font(.footnote)
                .foregroundStyle(Theme.RX.Palette.textSecondary.color)
        }
    }

    private func copyCurrent() {
        if let code = TotpCodeView.code(field.value.text, at: Date()) { onCopy(code.code) }
    }
}
