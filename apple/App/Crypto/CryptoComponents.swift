import Charts
import DesignKit
import SwiftUI
import VaultKit

/// Number formatting of the Crypto screens.
enum CryptoFormat {
    static func money(_ value: Decimal, currency: String) -> String {
        let abs = value < 0 ? -value : value
        let digits = abs >= 1 || abs == 0 ? 2 : (abs >= 0.01 ? 4 : 6)
        return value.formatted(.currency(code: currency.uppercased()).precision(.fractionLength(digits)))
    }

    /// Whole part and the rest (decimal separator, cents, a trailing symbol) of a money string,
    /// for the big total with smaller cents.
    static func split(_ text: String) -> (String, String) {
        let sep = Locale.current.decimalSeparator ?? "."
        guard let r = text.range(of: sep, options: .backwards) else { return (text, "") }
        return (String(text[..<r.lowerBound]), String(text[r.lowerBound...]))
    }

    static func amount(_ value: Decimal, symbol: String) -> String {
        let digits = value >= 1000 ? 2 : (value >= 1 ? 4 : 6)
        let n = value.formatted(.number.precision(.fractionLength(0...digits)))
        return "\(n) \(symbol)"
    }

    static func percent(_ change: Double) -> String {
        (abs(change) / 100).formatted(.percent.precision(.fractionLength(2)))
    }

    /// `bc1qcr8t…306fyu`.
    static func short(_ address: String) -> String {
        guard address.count > 16 else { return address }
        return "\(address.prefix(8))…\(address.suffix(6))"
    }
}

/// An arrow and "12,52 %": the arrow says the direction, no color.
struct ChangeLabel: View {
    let change: Double?
    var font: Font = .subheadline

    var body: some View {
        if let change {
            HStack(spacing: Theme.Space.xs) {
                Image(systemName: change < 0 ? "arrow.down" : "arrow.up")
                    .imageScale(.small)
                Text(verbatim: CryptoFormat.percent(change))
                    .monospacedDigit()
            }
            .font(font)
            .foregroundStyle(.secondaryInk)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(change < 0
                ? Text("crypto.change.down \(CryptoFormat.percent(change))")
                : Text("crypto.change.up \(CryptoFormat.percent(change))"))
        }
    }
}

/// A rounded card on the Crypto screens.
struct CryptoCard<Content: View>: View {
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) { content }
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                Theme.RX.Palette.cardBackground.color,
                in: .rect(cornerRadius: Theme.RX.Radius.card, style: .continuous))
    }
}

/// The title of a card.
struct CryptoCardTitle: View {
    let title: LocalizedStringKey

    var body: some View {
        Text(title)
            .font(.headline)
            .foregroundStyle(.primary)
            .padding(.horizontal, Theme.Space.l)
            .padding(.top, Theme.Space.l)
            .padding(.bottom, Theme.Space.xs)
            .accessibilityAddTraits(.isHeader)
    }
}

/// A coin and its figures: mark, name and what is under it, the amounts on the right. At accessibility
/// text sizes the amounts move under the name.
struct CryptoAmountRow<Figures: View>: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    let coin: String
    let symbol: String
    let name: String
    /// The amount held.
    var amount: String?
    @ViewBuilder var figures: Figures

    var body: some View {
        let stacked = typeSize.isAccessibilitySize
        let layout = stacked
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: Theme.Space.xs))
            : AnyLayout(HStackLayout(spacing: Theme.Space.s))
        HStack(spacing: Theme.Space.m) {
            CoinIcon(coin: coin, symbol: symbol, size: 40)
            layout {
                VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                    Text(verbatim: name).font(.body)
                    if let amount {
                        Text(verbatim: amount).font(.subheadline).monospacedDigit().foregroundStyle(.secondaryInk)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                VStack(alignment: stacked ? .leading : .trailing, spacing: Theme.Space.xxs) { figures }
                    .layoutPriority(1)
            }
        }
        .padding(.horizontal, Theme.Space.l)
        .padding(.vertical, Theme.Space.s)
        .contentShape(.rect)
        .accessibilityElement(children: .combine)
    }
}

/// One holding: the coin, the amount held, its value and change. The unit price is on the coin's page.
struct HoldingRow: View {
    let holding: CryptoHolding
    let currency: String

    var body: some View {
        CryptoAmountRow(
            coin: holding.coin, symbol: holding.symbol, name: holding.name,
            amount: CryptoFormat.amount(holding.amount, symbol: holding.symbol)
        ) {
            if let value = holding.value {
                Text(verbatim: CryptoFormat.money(value, currency: currency)).font(.body).monospacedDigit()
            } else {
                Text("crypto.noPrice").font(.subheadline).foregroundStyle(.secondaryInk)
            }
            ChangeLabel(change: holding.change)
        }
    }
}

/// Line chart of a series, no axes. `baseline` draws a dotted line at the first value (the period's
/// open).
struct CryptoLineChart: View {
    let points: [CryptoChartPoint]
    var lineWidth: CGFloat = 2.5
    var baseline = false
    @Binding var selection: Date?

    private let color = Theme.RX.Palette.textPrimary.color

    init(points: [CryptoChartPoint], lineWidth: CGFloat = 2.5, baseline: Bool = false,
         selection: Binding<Date?> = .constant(nil)) {
        self.points = points
        self.lineWidth = lineWidth
        self.baseline = baseline
        _selection = selection
    }

    var body: some View {
        let values = points.map(\.value)
        let lo = values.min() ?? 0, hi = values.max() ?? 1
        let pad = max((hi - lo) * 0.08, hi * 0.0005)
        Chart {
            if baseline, let first = points.first {
                RuleMark(y: .value("open", first.value))
                    .foregroundStyle(color.opacity(0.45))
                    .lineStyle(StrokeStyle(lineWidth: 1, dash: [2, 4]))
            }
            ForEach(points, id: \.date) { p in
                LineMark(x: .value("t", p.date), y: .value("v", p.value))
                    .foregroundStyle(color)
                    .lineStyle(StrokeStyle(lineWidth: lineWidth, lineCap: .round, lineJoin: .round))
            }
            if let selection, let p = nearest(selection) {
                RuleMark(x: .value("t", p.date)).foregroundStyle(color.opacity(0.35))
                PointMark(x: .value("t", p.date), y: .value("v", p.value)).foregroundStyle(color).symbolSize(60)
            }
        }
        .chartXAxis(.hidden)
        .chartYAxis(.hidden)
        .chartLegend(.hidden)
        .chartYScale(domain: (lo - pad)...(hi + pad))
        .chartXSelection(value: $selection)
        .accessibilityHidden(true)
    }

    func nearest(_ date: Date) -> CryptoChartPoint? {
        points.min { abs($0.date.timeIntervalSince(date)) < abs($1.date.timeIntervalSince(date)) }
    }
}

/// The period switch under a chart: 24 h, 1 S, 1 M, 1 A.
struct PeriodPicker: View {
    @Binding var period: CryptoPeriod

    var body: some View {
        Picker(selection: $period) {
            ForEach(CryptoPeriod.allCases, id: \.self) { p in
                Text(Self.label(p)).tag(p)
            }
        } label: {
            Text("crypto.period")
        }
        .pickerStyle(.segmented)
        // "24 h, 1 S, 1 M, 1 A" under a chart says it: the label is for VoiceOver.
        .labelsHidden()
        .accessibilityIdentifier("crypto.period")
    }

    static func label(_ p: CryptoPeriod) -> LocalizedStringKey {
        switch p {
        case .day: "crypto.period.day"
        case .week: "crypto.period.week"
        case .month: "crypto.period.month"
        case .year: "crypto.period.year"
        }
    }
}
