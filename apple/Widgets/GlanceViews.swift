import GlanceKit
import SwiftUI
import WidgetKit

extension ShapeStyle where Self == Color {
    /// The second line of a widget. The system's `.secondary` stays under 4.5:1 on a light widget.
    static var glanceSecondary: Color { .primary.opacity(0.65) }

    /// `Theme.accent`: DesignKit is not linked in this extension.
    static var glanceAccent: Color { Color(red: 0x58 / 255, green: 0x56 / 255, blue: 0xD6 / 255) }
}

/// A neutral state: no title, no code (locked device, stale or empty snapshot).
struct GlanceMessage: View {
    let text: LocalizedStringKey
    @Environment(\.widgetFamily) private var family

    init(_ text: LocalizedStringKey) { self.text = text }

    var body: some View {
        if family == .accessoryRectangular {
            Text(text)
                .font(.caption)
                .lineLimit(2)
                .frame(maxWidth: .infinity, alignment: .leading)
        } else {
            Text(text)
                .font(.subheadline)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
    }

    static let locked = GlanceMessage("glanceViews.unlockIphone")
    static let stale = GlanceMessage("widgets.openOnepassToRefresh")
}

enum CodeFormat {
    /// "123456" reads "123 456" (even lengths of 6 and more are split in two halves).
    static func grouped(_ code: String) -> String {
        guard code.count >= 6, code.count.isMultiple(of: 2) else { return code }
        let half = code.index(code.startIndex, offsetBy: code.count / 2)
        return "\(code[..<half]) \(code[half...])"
    }
}

/// One favorite's current code and the seconds left. No code for this date (past the
/// precomputed window): a refresh is needed, no code is guessed.
struct CodeRow: View {
    let codes: GlanceCodes
    let date: Date
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 0)) : AnyLayout(HStackLayout(spacing: 12))
        layout {
            Text(codes.item.title)
                .font(.subheadline)
                .lineLimit(1)
                .privacySensitive()
                .frame(maxWidth: .infinity, alignment: .leading)
            if let code = codes.code(at: date) {
                HStack(spacing: 8) {
                    Text(CodeFormat.grouped(code.code))
                        .font(.title3.monospacedDigit().weight(.semibold))
                        .lineLimit(1)
                        .privacySensitive()
                    Text(timerInterval: date...code.end, countsDown: true)
                        .font(.footnote.monospacedDigit())
                        .foregroundStyle(.glanceSecondary)
                        .multilineTextAlignment(.trailing)
                        .frame(width: 40, alignment: .trailing)
                }
            } else {
                Text("widgets.openOnepassToRefresh")
                    .font(.footnote)
                    .foregroundStyle(.glanceSecondary)
            }
        }
        .contentShape(Rectangle())
    }
}

/// One favorite: its category and title.
struct FavoriteRow: View {
    let item: GlanceItem

    var body: some View {
        HStack(spacing: 8) {
            GlanceSymbol(item: item)
                .font(.subheadline)
                .frame(width: 24)
            Text(item.title)
                .font(.subheadline)
                .lineLimit(1)
                .privacySensitive()
            Spacer(minLength: 0)
        }
        .contentShape(Rectangle())
    }
}

/// The category of an item.
struct GlanceSymbol: View {
    let item: GlanceItem

    var body: some View {
        Image(systemName: item.symbol)
            .foregroundStyle(.glanceSecondary)
            .accessibilityHidden(true)
    }
}
