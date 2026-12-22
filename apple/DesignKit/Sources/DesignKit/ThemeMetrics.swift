import SwiftUI

extension Theme {
    /// The spacing scale: 4, 8, 12, 16, 20, 24, 32, 48, the values of `Theme.RX.Space`. Screens pick
    /// from these steps instead of writing a number.
    public enum Space {
        /// Between the two lines of one text block only.
        public static let xxs = RX.Space.xxs
        public static let xs = RX.Space.xs
        public static let s = RX.Space.s
        public static let m = RX.Space.m
        public static let l = RX.Space.l
        public static let lx = RX.Space.lx
        public static let xl = RX.Space.xl
        public static let xxl = RX.Space.xxl
        public static let xxxl = RX.Space.xxxl

        /// Padding inside a card.
        public static let inCard: CGFloat = m
        /// Gap between two sections of a screen.
        public static let betweenSections: CGFloat = xl

        /// Side margin of a screen: 16 pt on a compact width, 20 pt on a regular one (iPad).
        public static func gutter(regularWidth: Bool) -> CGFloat {
            regularWidth ? lx : l
        }
    }

    /// The corner radii, the values of `Theme.RX.Radius`.
    public enum Radius {
        /// A small shape inset by 12 in a card: 20 - 12.
        public static let chip = nested(outer: card, padding: Space.m)
        /// The selection of a row, a control in a card.
        public static let control = RX.Radius.chip
        public static let card = RX.Radius.card
        public static let sheet = RX.Radius.sheet

        /// Radius of a shape inset by `padding` inside a shape of radius `outer`, so the two
        /// corners stay concentric. Never negative.
        public static func nested(outer: CGFloat, padding: CGFloat) -> CGFloat {
            max(outer - padding, 0)
        }
    }

    /// No effect: a card at rest casts no shadow (docs/design-rules.md 3.3). What floats takes
    /// `rxRaisedShadow()`.
    public static let cardShadow: (color: Color, radius: CGFloat, y: CGFloat) = (color: .clear, radius: 0, y: 0)
}
