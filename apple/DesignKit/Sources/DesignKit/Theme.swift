import SwiftUI
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

/// Accent and shared helpers. Everything else uses system colors so dark mode
/// and increased contrast come for free.
public enum Theme {
    /// Indigo of the approved mockup (#5856D6): a fill under white. A text in the accent takes
    /// `readableAccent`, a symbol, a ring or a selection mark `controlTint`.
    public static let accent = Color(red: 0x58 / 255, green: 0x56 / 255, blue: 0xD6 / 255)

    /// The accent for text: the role `RX.Palette.accentText`, 4.5:1 on every surface, in light, dark
    /// and Increase Contrast.
    public static let readableAccent = RX.Palette.accentText.color

    /// The tint of a window: text buttons, switches, selection marks. Lighter than `accent` in dark
    /// (4.5:1 as a text on every surface, 3:1 under the white knob of a switch). A filled button sets
    /// `.tint(Theme.accent)` itself, so its white title keeps 5.6:1.
    public static let controlTint = RX.Palette.controlTint.color

    // MARK: Surfaces (iPhone and iPad)

    // One set of surfaces for every screen, light and dark, so no view picks its own gray. They
    // follow the appearance the person chose (`Appearance`) through the window's trait.

    #if os(iOS)
    /// The page behind the cards: the grouped background (a soft gray in light, black in dark).
    public static let page = Color(uiColor: .systemGroupedBackground)
    /// A card, a grouped row, the account panel's rows: white in light, a raised gray in dark.
    public static let card = Color(uiColor: .secondarySystemGroupedBackground)
    #elseif os(macOS)
    /// Under white cards: a soft gray in light, the window's own gray in dark.
    public static let page = RX.Palette.pageBackground.color
    public static let card = Color(nsColor: .controlBackgroundColor)
    #else
    public static let page = Color.clear
    public static let card = Color.primary.opacity(0.06)
    #endif

    /// The hairline around a card: visible on the light gray page, barely there in dark.
    public static let cardHairline = Color.primary.opacity(0.06)
}

/// The appearance the person picked in Réglages > Général: follow the system, or keep Cleon
/// light or dark whatever the system does. Stored per device (a phone in dark mode and a Mac in
/// light mode is a normal mix), never synced.
public enum Appearance: String, CaseIterable, Identifiable, Sendable {
    case system, light, dark

    /// The defaults key of the choice.
    public static let storageKey = "onepass.appearance"

    public var id: String { rawValue }

    /// `nil` follows the system.
    public var colorScheme: ColorScheme? {
        switch self {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }

    /// Reads a stored value; anything unknown (or nothing) follows the system.
    public init(stored: String?) {
        self = stored.flatMap(Appearance.init(rawValue:)) ?? .system
    }

    #if os(iOS)
    /// The window override that applies the choice to a whole scene, sheets and popovers included
    /// (a SwiftUI `preferredColorScheme(nil)` does not always give the system appearance back).
    public var interfaceStyle: UIUserInterfaceStyle {
        switch self {
        case .system: .unspecified
        case .light: .light
        case .dark: .dark
        }
    }
    #endif
}

extension Color {
    /// `0xRRGGBB`.
    init(hex: UInt32) {
        self.init(
            red: Double((hex >> 16) & 0xFF) / 255,
            green: Double((hex >> 8) & 0xFF) / 255,
            blue: Double(hex & 0xFF) / 255)
    }
}
