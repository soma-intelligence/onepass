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

    var body: some View {
        switch entry.state {
        case .locked:
            GlanceMessage.locked
        case .stale:
            GlanceMessage.stale
        case .available(let snapshot) where snapshot.codes.isEmpty:
            GlanceMessage(symbol: "star", text: "codesWidget.addFavoriteWithCode")
        case .available(let snapshot):
            content(snapshot.codes)
        }
    }

    private var capacity: Int {
        switch family {
        case .systemLarge: 6
        case .systemMedium: 3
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
            VStack(alignment: .leading, spacing: family == .systemLarge ? 10 : 6) {
                ForEach(shown) { codes in
                    Link(destination: codes.item.link.url) {
                        CodeRow(codes: codes, date: entry.date)
                    }
                }
                if family == .systemLarge { Spacer(minLength: 0) }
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

/// The small "Code" widget, variant B of the approved mockup: the tile and title, the code in
/// large digits that roll when it changes, then a countdown ring and the time left.
struct CodeSmallView: View {
    let codes: GlanceCodes
    let date: Date
    @Environment(\.isLuminanceReduced) private var luminanceReduced
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 6) {
                GlanceTile(item: codes.item, size: 22)
                Text(codes.item.title)
                    .font(.system(size: 13, weight: .semibold))
                    .lineLimit(1)
                    .privacySensitive()
            }
            Spacer(minLength: 0)
            if let code = codes.code(at: date) {
                Text(CodeFormat.grouped(code.code))
                    .font(.system(size: 30, weight: .medium).monospacedDigit())
                    .tracking(1)
                    .minimumScaleFactor(0.6)
                    .lineLimit(1)
                    .privacySensitive()
                    .contentTransition(rollsDigits ? .numericText() : .identity)
                    .animation(rollsDigits ? .spring(duration: 0.45, bounce: 0.3) : nil, value: code.code)
                Spacer(minLength: 0)
                HStack(spacing: 8) {
                    CodeCountdownRing(code: code)
                    Text(timerInterval: date...code.end, countsDown: true)
                        .font(.system(size: 13, weight: .semibold).monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            } else {
                Text("widgets.openOnepassToRefresh")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer(minLength: 0)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .invalidatableContent()
        .widgetURL(codes.item.link.url)
    }

    /// Digits roll between entries, except in Always-On and with Reduce Motion.
    private var rollsDigits: Bool { !luminanceReduced && !reduceMotion }
}

/// The 22 pt ring that empties over the code's period, by itself between entries.
struct CodeCountdownRing: View {
    let code: GlanceCode

    var body: some View {
        ProgressView(timerInterval: code.start...code.end, countsDown: true) {
            EmptyView()
        } currentValueLabel: {
            EmptyView()
        }
        .progressViewStyle(.circular)
        .tint(Color(red: 0x58 / 255, green: 0x56 / 255, blue: 0xD6 / 255))
        .frame(width: 22, height: 22)
        .accessibilityHidden(true)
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
