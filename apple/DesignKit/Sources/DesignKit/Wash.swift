import SwiftUI

extension Theme {
    /// The state scale (negative, warning, positive), the alert and accent fills, the countdown
    /// blend and the flat fallback. Strength meter, TOTP ring, Watchtower arc and cards all read
    /// from here. Every fill is flat (docs/design-rules.md 3.3).
    public enum Wash {
        /// Scale stops, position then color. Green holds from 0.8 up, so a strong result is plain
        /// green and never a rainbow end to end.
        private static let stops: [(position: Double, color: Color)] = [
            (0, RX.Palette.negative.color), (0.4, RX.Palette.warning.color), (0.6, RX.Palette.warning.color),
            (0.8, RX.Palette.positive.color),
        ]

        /// The scale color at `position` (clamped to 0...1), interpolated between the stops.
        public static func scaleColor(at position: Double) -> Color {
            let p = min(max(position, 0), 1)
            let last = stops[stops.count - 1]
            guard p < last.position else { return last.color }
            for (lower, upper) in zip(stops, stops.dropFirst()) where p <= upper.position {
                let t = (p - lower.position) / (upper.position - lower.position)
                return lower.color.mix(with: upper.color, by: t)
            }
            return last.color
        }

        /// The fill of the gauge at `fraction`: the one color of the scale there.
        public static func scale(fraction: Double) -> AnyShapeStyle {
            AnyShapeStyle(scaleColor(at: fraction))
        }

        /// The fill of an alert: `base`, flat.
        public static func alert(_ base: Color) -> Color { base }

        /// The fill of a selected or main surface: the accent, flat.
        public static var accent: Color { RX.Palette.accent.color }

        /// `calm`, blending to the negative role over the last seconds rather than switching at once.
        public static func countdownColor(_ calm: Color, secondsLeft: Double) -> Color {
            let warning = min(max((6 - secondsLeft) / 2, 0), 1)
            return calm.mix(with: RX.Palette.negative.color, by: warning)
        }

        /// Whether the scale gauge draws a filled arc: an empty (nil) or zero score shows the track only.
        public static func scaleShowsFill(score: Int?) -> Bool {
            (score ?? 0) > 0
        }

        /// Whether photos and glass give way to opaque fills: either accessibility setting is on.
        public static func isFlat(increaseContrast: Bool, reduceTransparency: Bool) -> Bool {
            increaseContrast || reduceTransparency
        }
    }
}
