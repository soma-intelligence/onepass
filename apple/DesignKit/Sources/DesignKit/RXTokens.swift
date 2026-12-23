import CoreText
import SwiftUI
#if os(iOS) || os(visionOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

/// The RX look: grouped cards on a grey or black page, a photo hero under a rounded page sheet,
/// round glass buttons. The colours, spacing, radii and typographies come from the Penpot file
/// through `RXTokens+Generated.swift` (`dbridge export` then `dbridge gen`, see
/// Soma_Tools/design-bridge), so a screen never picks its own number or colour. Values that Penpot
/// does not hold, and those docs/design-rules.md changed, stay here, marked as code-owned.
///
/// The look ships behind `RXDesign` (off by default); the screens keep their current style while
/// it is off.
extension Theme {
    public enum RX {
        // MARK: Colour

        /// One colour as red, green, blue and alpha in 0...1.
        public struct Tone: Equatable, Sendable {
            public let red: Double
            public let green: Double
            public let blue: Double
            public let alpha: Double

            public init(red: Double, green: Double, blue: Double, alpha: Double = 1) {
                self.red = red
                self.green = green
                self.blue = blue
                self.alpha = alpha
            }

            /// `#RRGGBB` or `rgba(r,g,b,a)` as the Penpot tokens write them. Nil for anything else.
            public init?(css: String) {
                let s = css.trimmingCharacters(in: .whitespaces).lowercased()
                if s.hasPrefix("#") {
                    let hex = s.dropFirst()
                    guard hex.count == 6, let v = UInt32(hex, radix: 16) else { return nil }
                    self.init(
                        red: Double((v >> 16) & 0xFF) / 255, green: Double((v >> 8) & 0xFF) / 255,
                        blue: Double(v & 0xFF) / 255)
                    return
                }
                guard s.hasPrefix("rgba("), s.hasSuffix(")") else { return nil }
                let parts = s.dropFirst(5).dropLast().split(separator: ",").map {
                    Double($0.trimmingCharacters(in: .whitespaces))
                }
                guard parts.count == 4, let r = parts[0], let g = parts[1], let b = parts[2], let a = parts[3],
                    (0...255).contains(r), (0...255).contains(g), (0...255).contains(b), (0...1).contains(a)
                else { return nil }
                self.init(red: r / 255, green: g / 255, blue: b / 255, alpha: a)
            }

            public var color: Color {
                Color(.sRGB, red: red, green: green, blue: blue, opacity: alpha)
            }
        }

        /// A colour token: its light and dark values, and those of Increase Contrast. `color`
        /// follows the appearance of the view it is drawn in.
        public struct Token: Equatable, Sendable {
            public let light: Tone
            public let dark: Tone
            /// With Increase Contrast on. The plain values stand in when a token has none.
            public let increasedLight: Tone
            public let increasedDark: Tone

            public init(light: Tone, dark: Tone, increasedLight: Tone? = nil, increasedDark: Tone? = nil) {
                self.light = light
                self.dark = dark
                self.increasedLight = increasedLight ?? light
                self.increasedDark = increasedDark ?? dark
            }

            /// A generated Penpot colour token. A `#RRGGBB` argument replaces one of its values:
            /// code-owned, for the contrast of docs/design-rules.md 3.6.
            init(
                _ token: RXPenpot.ColorToken, light: String? = nil, dark: String? = nil,
                increased: (light: String, dark: String)? = nil
            ) {
                func tone(_ c: RXPenpot.RGBA) -> Tone { Tone(red: c.red, green: c.green, blue: c.blue, alpha: c.alpha) }
                self.init(
                    light: light.flatMap { Tone(css: $0) } ?? tone(token.light),
                    dark: dark.flatMap { Tone(css: $0) } ?? tone(token.dark),
                    increasedLight: increased.flatMap { Tone(css: $0.light) },
                    increasedDark: increased.flatMap { Tone(css: $0.dark) })
            }

            /// The value for `scheme`.
            public func tone(for scheme: ColorScheme, increasedContrast: Bool = false) -> Tone {
                switch (scheme == .dark, increasedContrast) {
                case (false, false): light
                case (true, false): dark
                case (false, true): increasedLight
                case (true, true): increasedDark
                }
            }

            /// The colour, resolved against the trait (iPhone, iPad, Vision) or the appearance (Mac)
            /// at draw time. The watch is always dark.
            public var color: Color {
                #if os(iOS) || os(visionOS)
                return Color(uiColor: UIColor { traits in
                    let t = tone(
                        for: traits.userInterfaceStyle == .dark ? .dark : .light,
                        increasedContrast: traits.accessibilityContrast == .high)
                    return UIColor(red: t.red, green: t.green, blue: t.blue, alpha: t.alpha)
                })
                #elseif os(macOS)
                return Color(nsColor: NSColor(name: nil) { appearance in
                    let match = appearance.bestMatch(from: [
                        .aqua, .darkAqua, .accessibilityHighContrastAqua, .accessibilityHighContrastDarkAqua,
                    ])
                    let t = tone(
                        for: match == .darkAqua || match == .accessibilityHighContrastDarkAqua ? .dark : .light,
                        increasedContrast: match == .accessibilityHighContrastAqua
                            || match == .accessibilityHighContrastDarkAqua)
                    return NSColor(srgbRed: t.red, green: t.green, blue: t.blue, alpha: t.alpha)
                })
                #else
                return dark.color
                #endif
            }
        }

        /// The colour tokens of the Penpot sets OnePass/Light and OnePass/Dark, one per role.
        /// Text roles (primary, secondary, `accentText`, positive, negative, warning) keep 4.5:1 on
        /// the page, a card, a raised surface and a field, in the three appearances.
        /// `textTertiary` keeps 3:1: symbols and placeholders, never a text to read.
        /// `ContrastTests` measures them all.
        public enum Palette {
            #if os(macOS)
            /// The page of a Mac window: the window's gray in dark, where the Penpot value is the
            /// black page of the iPhone. Code-owned.
            public static let pageBackground = Token(RXPenpot.Colors.bgPage, dark: "#1C1C1E")
            /// A card on that page, lighter than it in dark. The Penpot value is made for the black
            /// page of the iPhone: here it was darker than the page and the card vanished. Code-owned.
            public static let cardBackground = Token(RXPenpot.Colors.bgCard, dark: "#262629")
            #else
            public static let pageBackground = Token(RXPenpot.Colors.bgPage)
            public static let cardBackground = Token(RXPenpot.Colors.bgCard)
            #endif
            public static let raisedBackground = Token(RXPenpot.Colors.bgRaised)
            public static let glass = Token(RXPenpot.Colors.bgGlass)
            public static let field = Token(RXPenpot.Colors.bgField)
            public static let textPrimary = Token(RXPenpot.Colors.textPrimary)
            public static let textSecondary = Token(
                RXPenpot.Colors.textSecondary, light: "#66666E", increased: ("#46464C", "#D1D1D6"))
            public static let textTertiary = Token(
                RXPenpot.Colors.textTertiary, light: "#82828A", dark: "#7C7C82", increased: ("#5F5F66", "#A1A1A6"))
            public static let separator = Token(RXPenpot.Colors.separator, increased: ("#77777D", "#808086"))
            /// A fill under `onAccent`. A symbol, a ring or a mark takes `controlTint`, a text
            /// `accentText`: in dark this one is too deep on a Mac card (2.7:1).
            public static let accent = Token(RXPenpot.Colors.accentBase, increased: ("#3B39A8", "#5856D6"))
            public static let accentText = Token(RXPenpot.Colors.accentText, increased: ("#3B39A8", "#C6C5F7"))
            /// The tint of a window (`Theme.controlTint`). Code-owned.
            public static let controlTint = Token(
                RXPenpot.Colors.accentBase, dark: "#8988F2", increased: ("#3B39A8", "#A5A4F6"))
            public static let accentSoft = Token(RXPenpot.Colors.accentSoft)
            public static let onAccent = Token(RXPenpot.Colors.onAccent)
            public static let positive = Token(
                RXPenpot.Colors.positive, light: "#0C7748", increased: ("#075735", "#6BE8AE"))
            #if os(macOS)
            /// Lighter in dark than on the iPhone: the Mac card is lighter, and an alert's text sits
            /// on its own tint there.
            public static let negative = Token(
                RXPenpot.Colors.negative, light: "#C62B32", dark: "#FF757B", increased: ("#9E1620", "#FF9A9E"))
            #else
            public static let negative = Token(
                RXPenpot.Colors.negative, light: "#C62B32", increased: ("#9E1620", "#FF9A9E"))
            #endif
            public static let warning = Token(
                RXPenpot.Colors.warning, light: "#A35200", increased: ("#733E00", "#FFC95C"))
            public static let tabBar = Token(RXPenpot.Colors.tabBar)
            public static let tabActive = Token(RXPenpot.Colors.tabActive)

            /// Every token with its Penpot name, for the parity test against the generated manifest.
            public static let all: [(name: String, token: Token)] = [
                ("bg.page", pageBackground), ("bg.card", cardBackground), ("bg.raised", raisedBackground),
                ("bg.glass", glass), ("bg.field", field), ("text.primary", textPrimary),
                ("text.secondary", textSecondary), ("text.tertiary", textTertiary), ("separator", separator),
                ("accent.base", accent), ("accent.text", accentText), ("accent.soft", accentSoft),
                ("on.accent", onAccent), ("positive", positive), ("negative", negative), ("warning", warning),
                ("tab.bar", tabBar), ("tab.active", tabActive),
            ]
        }

        /// Fixture hues (the logos of the snapshot tests). No view draws them: a view takes a role of
        /// `Palette`.
        public enum Hue {
            public static let red = Tone(css: "#FF5B61")!.color
            public static let orange = Tone(css: "#FF7A45")!.color
            public static let violet = Tone(css: "#A35BF0")!.color
            public static let blue = Tone(css: "#4A9BFF")!.color
            public static let teal = Tone(css: "#14B8A6")!.color
            public static let green = Tone(css: "#22C55E")!.color
            public static let indigo = Tone(css: "#5856D6")!.color
            public static let pink = Tone(css: "#EC4899")!.color
            public static let slate = Tone(css: "#64748B")!.color
        }

        /// The discs behind a white glyph on the iPhone Watchtower, the same in light and dark: one
        /// hue per kind of finding, each deep enough for 3:1 under the glyph (`ContrastTests`).
        public enum Disc {
            public static let red = Tone(css: "#E5484D")!
            public static let orange = Tone(css: "#E8590C")!
            public static let violet = Tone(css: "#9A4FE8")!
            public static let blue = Tone(css: "#2F7FE6")!
            public static let teal = Tone(css: "#0D9488")!
            public static let indigo = Tone(css: "#5856D6")!
            public static let pink = Tone(css: "#DB2777")!
            public static let slate = Tone(css: "#64748B")!

            static let all = [red, orange, violet, blue, teal, indigo, pink, slate]
        }

        // MARK: Spacing and radius

        /// The spacing tokens (space.xs to space.2xl), plus the two steps of docs/design-rules.md 4.2
        /// that Penpot does not hold. `Theme.Space` is the same scale.
        public enum Space {
            public static let xs = RXPenpot.Spacing.spaceXs
            public static let s = RXPenpot.Spacing.spaceSm
            public static let m = RXPenpot.Spacing.spaceMd
            public static let l = RXPenpot.Spacing.spaceLg
            /// 20. Code-owned.
            public static let lx: CGFloat = 20
            public static let xl = RXPenpot.Spacing.spaceXl
            public static let xxl = RXPenpot.Spacing.space2xl
            /// 48. Code-owned.
            public static let xxxl: CGFloat = 48
            /// Half of space.xs, between the two lines of one text block only. Code-owned.
            public static let xxs = RXPenpot.Spacing.spaceXs / 2
            /// Side margin of a screen and gap between the cards of a page (space.lg).
            public static let gutter = RXPenpot.Spacing.spaceLg
        }

        /// The radii of docs/design-rules.md 4.1: 28 for a frame or a panel (`sheet`), 20 for a card
        /// (`card`), 12 for the selection of a row (`chip`), the capsule (`pill`). A shape inside
        /// another takes `Theme.Radius.nested(outer:padding:)`.
        public enum Radius {
            public static let chip = RXPenpot.Radius.radiusChip
            /// A tile inset by 12 in a panel: 28 - 12.
            public static let tile = RXPenpot.Radius.radiusTile
            /// Code-owned: 20 since the interface rules of 2026-12-21, 24 in Penpot.
            public static let card: CGFloat = 20
            /// Code-owned: 28 since the interface rules of 2026-12-21, 36 in Penpot.
            public static let sheet: CGFloat = 28
            /// A capsule (radius.pill).
            public static let pill = RXPenpot.Radius.radiusPill
            /// The other names of `sheet`, `card` and `chip`, for the callers that use them.
            public static let pageSheet = sheet
            public static let perk = card
            public static let macRow = chip
        }

        /// Measured sizes of the building blocks. Code-owned: not in Penpot yet.
        public enum Metrics {
            /// A round glass button.
            public static let glassButton: CGFloat = 44
            /// The smallest hit area of a control: 44 for a finger, 28 for the pointer of the Mac.
            #if os(macOS)
            public static let minTapTarget: CGFloat = 28
            #else
            public static let minTapTarget: CGFloat = 44
            #endif
            /// The round button of a quick action.
            public static let actionDisc: CGFloat = 56
            /// The colour disc of a Watchtower tile or row (iPhone).
            public static let statDisc: CGFloat = 34
            /// The lead (site tile, glyph) of an item row: 44, larger logos (device
            /// feedback 2026-11-16).
            public static let itemLead: CGFloat = 44
            /// The glyph of a menu row.
            public static let menuGlyph: CGFloat = 24
            /// Row pitches: an item row (two lines) and a menu row (one line).
            public static let itemPitch: CGFloat = 64
            public static let menuPitch: CGFloat = 56
            /// A perk tile: its smallest height (it grows with the text).
            public static let perkTileHeight: CGFloat = 220
            /// A perk tile in the paging carousel: wide enough for its title, narrow enough for
            /// the next tile to peek on an iPhone. It grows with the text size up to the maximum.
            public static let perkCarouselTileWidth: CGFloat = 240
            public static let perkCarouselTileMaxWidth: CGFloat = 320
            /// The smallest height of a count badge in a menu row.
            public static let badgeHeight: CGFloat = 22
            /// Account pictures: Réglages hero and QR page, Mac Settings banner, Mac sidebar.
            public static let avatarLarge: CGFloat = 72
            public static let avatarMedium: CGFloat = 52
            public static let avatarSmall: CGFloat = 32
            /// The largest side of the profile QR code.
            public static let profileQR: CGFloat = 240
            /// Mac sidebar: a row, the account row, a row glyph frame, the add button, a tag dot.
            public static let macRowHeight: CGFloat = 34
            public static let macAccountRowHeight: CGFloat = 60
            public static let macRowGlyph: CGFloat = 20
            public static let macAddButton: CGFloat = 22
            public static let macTagDot: CGFloat = 10
            /// The floating tab bar and its search button.
            public static let tabBarHeight: CGFloat = 64
            /// Height of the photo hero above the page sheet (Home and Settings).
            public static let heroHeight: CGFloat = 470

            /// The glyph inside a disc of diameter `d`: half of it, rounded.
            public static func discGlyph(diameter d: CGFloat) -> CGFloat {
                (d * 0.5).rounded()
            }
            /// The verification code: digits (D-CODE-SIZE, app-owned) and the timer ring around
            /// the seconds left.
            public static var codeDigits: CGFloat { Typography.monoCode.spec.size }
            public static let codeRing: CGFloat = 36
            /// The ring's stroke, and the heavier stroke of the last seconds (not colour alone).
            public static let codeRingStroke: CGFloat = 3
            public static let codeRingUrgentStroke: CGFloat = 5
            /// A favourite tile of the carousel: its logo and its width (the next one peeks).
            public static let favoriteLogo: CGFloat = 60
            public static let favoriteWidth: CGFloat = 84
            /// The lead logo of an item row: the item lead (larger logos, device feedback 2026-11-16).
            public static let itemLogo: CGFloat = itemLead
        }

        /// SF Symbols drawn inside fixed geometry (a disc, a chevron, a ring): their size follows
        /// the shape, not Dynamic Type, so it lives here with the other measured sizes.
        public enum Glyph {
            #if os(macOS)
            /// The Mac's text is smaller, and its forms draw this size.
            public static let chevron: CGFloat = 11
            #else
            public static let chevron: CGFloat = 14
            #endif
            public static let menu: CGFloat = 20
            public static let action: CGFloat = 20
            /// Mac sidebar: the brand mark, a row glyph, small controls (add, chevrons), a vault initial.
            public static let macBrand: CGFloat = 16
            public static let macRow: CGFloat = 14
            public static let macSmall: CGFloat = 11
            public static let macInitial: CGFloat = 9

            /// The SF Symbol font at a fixed size, for glyphs inside fixed shapes only.
            public static func font(_ size: CGFloat, weight: Font.Weight = .semibold) -> Font {
                .system(size: size, weight: weight)
            }

            /// The digits of the verification code: the Mono code typography (tabular
            /// digits) at `size`, the scaled `Metrics.codeDigits`.
            public static func codeFont(size: CGFloat) -> Font {
                Typography.monoCode.font(size: size)
            }
        }

        /// Two alert and two positive fills, top and bottom, that keep 4.5:1 under white Footnote
        /// text: the verdict card of the iPhone Watchtower. `Theme.Wash` holds the flat fills.
        public enum Wash {
            public static let alertTones = [Tone(css: "#D33B39")!, Tone(css: "#B42A2D")!]
            public static let positiveTones = [Tone(css: "#1D8450")!, Tone(css: "#0F6E41")!]
        }

        /// The veils over photos and the white text on them. `flat` is Reduce Transparency or
        /// Increase Contrast (`Theme.Wash.isFlat`): a stronger veil and secondary text at full
        /// opacity. Code-owned.
        public enum Veil {
            /// The dark scrim of a hero photo: top, middle, bottom.
            /// The middle stop sits where the greeting, the status and the score chip are: it keeps
            /// white Callout text near 4.5:1 over misty photos (audit E2, was 0.05), and the title 3:1
            /// over the snow of the dark wallpaper (2.7:1 at 0.3).
            public static func hero(flat: Bool) -> [Double] { flat ? [0.55, 0.5, 0.75] : [0.48, 0.48, 0.48] }
            /// The white veil of a light hero photo: top, middle, bottom.
            public static func lightHero(flat: Bool) -> [Double] { flat ? [0.6, 0.55, 0.75] : [0.2, 0.3, 0.4] }
            /// Secondary white text on a photo or a glass panel.
            public static func secondaryText(flat: Bool) -> Double { flat ? 1 : 0.72 }
        }

        /// The one shadow: under what floats or is being dragged, never at rest (docs/design-rules.md
        /// 3.3). Drawn by `rxRaisedShadow()`.
        public enum Shadow {
            public static let raisedOpacity: Double = 0.18
            public static let raisedRadius: CGFloat = 14
            public static let raisedY: CGFloat = 4
        }

        // MARK: Typography

        /// The Penpot typographies (OnePass/Display to OnePass/Mono code), drawn in the system face.
        public enum Typography: String, CaseIterable, Sendable {
            case display, displaySmall, largeTitle, title, headline, body, bodyMedium, callout, calloutMedium, footnote,
                footnoteBold, caption, monoCode

            /// The generated Penpot typography.
            var token: RXPenpot.TypeToken {
                switch self {
                case .display: RXPenpot.Typography.display
                case .displaySmall: RXPenpot.Typography.displaySmall
                case .largeTitle: RXPenpot.Typography.largeTitle
                case .title: RXPenpot.Typography.title
                case .headline: RXPenpot.Typography.headline
                case .body: RXPenpot.Typography.body
                case .bodyMedium: RXPenpot.Typography.bodyMedium
                case .callout: RXPenpot.Typography.callout
                case .calloutMedium: RXPenpot.Typography.calloutMedium
                case .footnote: RXPenpot.Typography.footnote
                case .footnoteBold: RXPenpot.Typography.footnoteBold
                case .caption: RXPenpot.Typography.caption
                case .monoCode: RXPenpot.Typography.monoCode
                }
            }

            /// Size, weight (100 to 900), letter spacing and line height (a multiple of the size),
            /// exactly as the Penpot typography writes them.
            public var spec: (size: CGFloat, weight: Int, tracking: CGFloat, lineHeight: CGFloat) {
                let t = token
                return (t.size, t.weight, t.tracking, t.lineHeight)
            }

            /// The system text style it scales with under Dynamic Type (from designbridge.json).
            public var textStyle: Font.TextStyle {
                token.textStyle
            }

            public var weight: Font.Weight {
                Self.fontWeight(spec.weight)
            }

            /// The SwiftUI weight of a CSS weight (nearest step).
            public static func fontWeight(_ css: Int) -> Font.Weight {
                switch css {
                case ..<150: .ultraLight
                case ..<250: .thin
                case ..<350: .light
                case ..<450: .regular
                case ..<550: .medium
                case ..<650: .semibold
                case ..<750: .bold
                case ..<850: .heavy
                default: .black
                }
            }

            /// The space SwiftUI adds between lines for the Penpot line height at `size`.
            public static func lineSpacing(size: CGFloat, lineHeight: CGFloat) -> CGFloat {
                max(size * (lineHeight - 1.2), 0)
            }

            /// The font at `size` (the scaled size of the typography, so Dynamic Type is already in
            /// it): the system face, whose letter spacing the system sets, with tabular digits for
            /// the code. Code-owned: Inter in Penpot, the system face since the interface rules of
            /// 2026-12-21 (docs/design-rules.md 4.4).
            public func font(size: CGFloat) -> Font {
                let font = Font.system(size: size, weight: weight)
                return self == .monoCode ? font.monospacedDigit() : font
            }
        }

        /// Inter 4 (variable, opsz and wght axes, Latin subset), bundled with its SIL Open Font
        /// Licence (Resources/Fonts/Inter-OFL.txt). No view draws it since `Typography.font(size:)`
        /// takes the system face: it can leave with its line in NOTICE.
        public enum Inter {
            public static let family = "Inter"

            /// The SIL Open Font Licence text shipped with the font.
            public static var licenceURL: URL? {
                Bundle.module.url(forResource: "Inter-OFL", withExtension: "txt")
            }

            /// True once the bundled font is registered (or was already).
            public static let isAvailable: Bool = {
                guard let url = Bundle.module.url(forResource: "InterVariable", withExtension: "ttf") else { return false }
                var error: Unmanaged<CFError>?
                if CTFontManagerRegisterFontsForURL(url as CFURL, .process, &error) { return true }
                // Already registered (a second bundle or a previous call) still counts.
                let code = error.map { CFErrorGetCode($0.takeRetainedValue()) }
                return code == CTFontManagerError.alreadyRegistered.rawValue
            }()
        }
    }
}

/// Applies an RX typography: the size scales with Dynamic Type from its text style, with the line
/// height of the token.
private struct RXTextStyle: ViewModifier {
    let typography: Theme.RX.Typography
    @ScaledMetric private var size: CGFloat

    init(_ typography: Theme.RX.Typography) {
        self.typography = typography
        _size = ScaledMetric(wrappedValue: typography.spec.size, relativeTo: typography.textStyle)
    }

    func body(content: Content) -> some View {
        let spec = typography.spec
        content
            .font(typography.font(size: size))
            .lineSpacing(Theme.RX.Typography.lineSpacing(size: size, lineHeight: spec.lineHeight))
    }
}

extension View {
    /// Text in one of the RX typographies.
    public func rxFont(_ typography: Theme.RX.Typography) -> some View {
        modifier(RXTextStyle(typography))
    }
}

/// The switch of the RX look: a per-device preference, on by default since the pre-release audit of
/// 2026-11-25 (the classic look stays one switch away in Réglages > Général). Debug builds also take
/// the launch argument `-OnePassRX YES|NO` (screenshots, demo data, UI tests of the classic look),
/// which sets the default only: a stored choice still wins.
public enum RXDesign {
    /// The defaults key of the choice.
    public static let storageKey = "onepass.design.rx"
    /// The launch argument of Debug builds.
    public static let launchArgument = "OnePassRX"

    /// Whether the look is on: the stored choice, else the launch argument, else on.
    public static func isOn(stored: Bool?, launchArgument: Bool?) -> Bool {
        stored ?? launchArgument ?? true
    }

    /// The default value of the stored choice for this launch.
    public static var launchDefault: Bool {
        #if DEBUG
        // A launch argument arrives as the string "YES" or "NO": `bool(forKey:)` reads both.
        let defaults = UserDefaults.standard
        return isOn(
            stored: nil,
            launchArgument: defaults.object(forKey: launchArgument) == nil ? nil : defaults.bool(forKey: launchArgument))
        #else
        return true
        #endif
    }
}
