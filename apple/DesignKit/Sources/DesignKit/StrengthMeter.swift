import SwiftUI

/// Four segments, thresholds at 40, 60, 80 and 100 bits of entropy.
public struct StrengthMeter: View {
    private let bits: Double

    public init(bits: Double) { self.bits = bits }

    nonisolated static let thresholds: [Double] = [40, 60, 80, 100]
    nonisolated static var labels: [String] {
        [
            String(localized: "strengthMeter.tooShort", bundle: DesignKitStrings.bundle),
            String(localized: "strengthMeter.weak", bundle: DesignKitStrings.bundle),
            String(localized: "strengthMeter.fair", bundle: DesignKitStrings.bundle),
            String(localized: "strengthMeter.good", bundle: DesignKitStrings.bundle),
            String(localized: "strengthMeter.excellent", bundle: DesignKitStrings.bundle),
        ]
    }

    /// Number of lit segments, 0 to 4.
    public nonisolated static func level(forBits bits: Double) -> Int {
        thresholds.filter { bits >= $0 }.count
    }

    public nonisolated static func label(forBits bits: Double) -> String { labels[level(forBits: bits)] }

    /// Per segment fill: every lit segment takes the wash scale color of the meter's level (so a
    /// full meter reads green, never a rainbow), nil for an unlit one.
    nonisolated static func segmentColors(forBits bits: Double) -> [Color?] {
        let level = level(forBits: bits)
        let color = Theme.Wash.scaleColor(at: Double(level) / Double(thresholds.count))
        return (0..<thresholds.count).map { i in i < level ? color : nil }
    }

    public var body: some View {
        let colors = Self.segmentColors(forBits: bits)
        HStack(spacing: 8) {
            HStack(spacing: 4) {
                ForEach(colors.indices, id: \.self) { i in
                    Capsule()
                        .fill(colors[i] ?? Color.secondary.opacity(0.25))
                        .frame(height: 4)
                }
            }
            .accessibilityHidden(true)
            Text(Self.label(forBits: bits)).font(.caption).foregroundStyle(Theme.RX.Palette.textSecondary.color)
        }
        .strengthAccessibility(Self.label(forBits: bits))
    }
}

extension View {
    /// "Password strength, excellent". As a text: with no role at all, the Mac exposed an unknown
    /// element without a value.
    fileprivate func strengthAccessibility(_ word: String) -> some View {
        accessibilityElement(children: .ignore)
            .accessibilityAddTraits(.isStaticText)
            .accessibilityLabel(Text("strengthMeter.passwordStrength", bundle: DesignKitStrings.bundle))
            .accessibilityValue(Text(verbatim: word))
    }
}

/// Compact strength for a read-only row: the word ("Excellent") and a small ring filled by level.
public struct StrengthBadge: View {
    private let bits: Double

    public init(bits: Double) { self.bits = bits }

    public var body: some View {
        let level = StrengthMeter.level(forBits: bits)
        let word = StrengthMeter.label(forBits: bits)
        HStack(spacing: Theme.Space.s) {
            Text(word.prefix(1).uppercased() + word.dropFirst())
                .font(.callout.weight(.medium))
                // Ink, not the scale's color: the ring carries the color.
                .foregroundStyle(Theme.RX.Palette.textSecondary.color)
            ZStack {
                Circle().stroke(Color.secondary.opacity(0.25), lineWidth: 2.5)
                Circle()
                    // An empty ring for "trop court" would read as a missing value: show a sliver.
                    .trim(from: 0, to: max(Double(level), 0.4) / 4)
                    .stroke(
                        Theme.Wash.scaleColor(at: Double(level) / 4),
                        style: StrokeStyle(lineWidth: 2.5, lineCap: .round)
                    )
                    .rotationEffect(.degrees(-90))
            }
            .frame(width: 16, height: 16)
            .accessibilityHidden(true)
        }
        .strengthAccessibility(word)
    }
}

#Preview("StrengthBadge") {
    VStack(alignment: .trailing, spacing: 10) {
        ForEach([20.0, 45, 65, 85, 120], id: \.self) { StrengthBadge(bits: $0) }
    }
    .padding()
}

#Preview("StrengthMeter") {
    VStack(alignment: .leading, spacing: 10) {
        ForEach([20.0, 45, 65, 85, 120], id: \.self) { StrengthMeter(bits: $0) }
    }
    .padding()
    .frame(width: 260)
}
