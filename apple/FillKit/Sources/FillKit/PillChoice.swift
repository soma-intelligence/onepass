import CoreGraphics

/// What a click on the pill does.
public enum PillChoice {
    /// One login the app offers for the field, reduced to what decides.
    public struct Match: Sendable, Equatable {
        /// The login names this very target: the page's host, or the app by an entry of its own. Not a
        /// parent domain, a title that looks alike or a search row.
        public var exact: Bool
        public var hasCode: Bool

        public init(exact: Bool, hasCode: Bool) {
            self.exact = exact
            self.hasCode = hasCode
        }
    }

    /// The indexes of the logins worth offering for a field of `kind`, in the app's order: those with
    /// a code for a code field.
    public static func offered(_ matches: [Match], for kind: FieldKind) -> [Int] {
        matches.indices.filter { kind != .oneTimeCode || matches[$0].hasCode }
    }

    /// The login one click fills: the first offered, only when it is for this very target. The pill
    /// then shows its account; else a click opens the picker. Never a lower login that is exact: the
    /// pill and the picker agree on the first one.
    public static func predicted(_ matches: [Match], for kind: FieldKind) -> Int? {
        guard let first = offered(matches, for: kind).first, matches[first].exact else { return nil }
        return first
    }
}

/// The color of a login's tile (`#RRGGBB`, from the app).
public struct TileColor: Sendable, Equatable {
    public let red: Double
    public let green: Double
    public let blue: Double

    public init?(hex: String) {
        guard hex.utf8.count == 7, hex.hasPrefix("#"), hex.dropFirst().allSatisfy(\.isHexDigit),
            let value = UInt32(hex.dropFirst(), radix: 16)
        else { return nil }
        red = Double(value >> 16 & 0xFF) / 255
        green = Double(value >> 8 & 0xFF) / 255
        blue = Double(value & 0xFF) / 255
    }

    /// Whether the letter reads better in black than in white (WCAG contrast).
    public var wantsDarkInk: Bool {
        func linear(_ c: Double) -> Double { c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055).pow24 }
        let luminance = 0.2126 * linear(red) + 0.7152 * linear(green) + 0.0722 * linear(blue)
        // White while it gives 3:1, the least for a symbol.
        return 1.05 / (luminance + 0.05) < 3
    }
}

extension Double {
    fileprivate var pow24: Double { Double(CoreGraphics.pow(CGFloat(self), 2.4)) }
}
