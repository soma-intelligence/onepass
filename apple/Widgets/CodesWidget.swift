import GlanceKit
import SwiftUI
import WidgetKit

/// "Codes": the TOTP codes of the favorites, computed in advance by the app (spec 7).
struct CodesWidget: Widget {
    static let kind = "me.somalabs.onepass.widget.codes"

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: Self.kind, provider: GlanceProvider()) { entry in
            CodesWidgetView(entry: entry)
                .containerBackground(.fill.tertiary, for: .widget)
        }
        .configurationDisplayName("codesWidget.codes")
        .description("codesWidget.oneTimeCodesFrom")
        .supportedFamilies([.systemSmall, .systemMedium, .systemLarge, .accessoryRectangular])
    }
}

struct CodesWidgetView: View {
    let entry: GlanceEntry
    @Environment(\.widgetFamily) private var family
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        switch entry.state {
        case .locked:
            GlanceMessage.locked
        case .stale:
            GlanceMessage.stale
        case .available(let snapshot) where snapshot.codes.isEmpty:
            GlanceMessage("codesWidget.addFavoriteWithCode")
        case .available(let snapshot):
            content(snapshot.codes)
        }
    }

    private var capacity: Int {
        switch family {
        case .systemLarge: typeSize.isAccessibilitySize ? 3 : 6
        case .systemMedium: typeSize.isAccessibilitySize ? 1 : 3
        default: 1
        }
    }

    @ViewBuilder private func content(_ all: [GlanceCodes]) -> some View {
        let shown = Array(all.prefix(capacity))
        switch family {
        case .accessoryRectangular:
            if let first = shown.first { accessory(first) }
        case .systemSmall:
            if let first = shown.first { CodeSmallView(codes: first, date: entry.date) }
        default:
            VStack(alignment: .leading, spacing: 0) {
                ForEach(shown) { codes in
                    Link(destination: codes.item.link.url) {
                        CodeRow(codes: codes, date: entry.date)
                            .frame(minHeight: 40, maxHeight: typeSize.isAccessibilitySize ? nil : 48)
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        }
    }

    private func accessory(_ codes: GlanceCodes) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(codes.item.title)
                .font(.caption)
                .lineLimit(1)
                .privacySensitive()
            if let code = codes.code(at: entry.date) {
                HStack(alignment: .firstTextBaseline) {
                    Text(CodeFormat.grouped(code.code))
                        .font(.headline.monospacedDigit())
                        .widgetAccentable()
                        .privacySensitive()
                    Spacer(minLength: 4)
                    Text(timerInterval: entry.date...code.end, countsDown: true)
                        .font(.caption.monospacedDigit())
                        .multilineTextAlignment(.trailing)
                        .frame(width: 36, alignment: .trailing)
                }
            } else {
                Text("widgets.openOnepassToRefresh").font(.caption2)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .widgetURL(codes.item.link.url)
    }
}

/// The small widget: the title, the code, the time left.
struct CodeSmallView: View {
    let codes: GlanceCodes
    let date: Date

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(codes.item.title)
                .font(.subheadline)
                .lineLimit(1)
                .privacySensitive()
            Spacer(minLength: 0)
            if let code = codes.code(at: date) {
                Text(CodeFormat.grouped(code.code))
                    .font(.title.monospacedDigit().weight(.semibold))
                    .minimumScaleFactor(0.6)
                    .lineLimit(1)
                    .privacySensitive()
                Text(timerInterval: date...code.end, countsDown: true)
                    .font(.footnote.monospacedDigit())
                    .foregroundStyle(.glanceSecondary)
            } else {
                Text("widgets.openOnepassToRefresh")
                    .font(.footnote)
                    .foregroundStyle(.glanceSecondary)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .invalidatableContent()
        .widgetURL(codes.item.link.url)
    }
}

#Preview("Code", as: .systemSmall) {
    CodesWidget()
} timeline: {
    let now = Date.now
    let item = GlanceItem(
        vaultID: String(repeating: "a", count: 32), itemID: String(repeating: "b", count: 32), title: "GitHub",
        symbol: "chevron.left.forwardslash.chevron.right", tint: GlanceTint(red: 0.09, green: 0.09, blue: 0.09))
    let codes = ["482913", "307554"].enumerated().map { index, code in
        GlanceCode(start: now.addingTimeInterval(Double(index) * 30), end: now.addingTimeInterval(Double(index + 1) * 30), code: code)
    }
    let snapshot = GlanceSnapshot(
        generatedAt: now, validUntil: now.addingTimeInterval(3_600), favorites: [item],
        codes: [GlanceCodes(item: item, period: 30, codes: codes)])
    GlanceEntry(date: now, state: .available(snapshot))
    GlanceEntry(date: now.addingTimeInterval(30), state: .available(snapshot))
}
