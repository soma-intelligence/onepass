import DesignBridgeKit
import SwiftUI

private typealias RX = Theme.RX

// MARK: Frosted Réglages
//
// The shared Réglages look (spec 2026-11-17-settings-frosted-design): the app's wallpaper blurred
// hard behind the whole page, frosted translucent cards (not Liquid Glass: glass stays on the bar
// and controls), monochrome rows without chevrons. The parts are layout and style only: each app
// brings its own rows, plan card and footer lines.

/// The frosted fills, light and dark, and their opaque fallback under Reduce Transparency or
/// Increase Contrast.
public enum RXFrost {
    /// The card fill over the blurred wallpaper.
    public static func cardFill(_ scheme: ColorScheme, flat: Bool) -> Color {
        if flat { return RX.Palette.cardBackground.color }
        return scheme == .dark ? Color.white.opacity(0.09) : Color.white.opacity(0.58)
    }

    /// The veil over the blurred wallpaper: darker in dark mode, lighter in light mode, so the
    /// words keep their contrast whatever the picture.
    static func veil(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color.black.opacity(0.42) : Color.white.opacity(0.5)
    }

    /// The corner radius of every frosted card (the page sheet radius, 28).
    public static let radius = RX.Radius.pageSheet
    /// The pitch of a frosted row: taller than a menu row, the reference's airy list.
    public static let rowPitch: CGFloat = 60
    /// The large avatar of the header.
    public static let avatar: CGFloat = 104
    /// The small avatar in the bar once the header has scrolled away.
    public static let compactAvatar: CGFloat = 34
}

/// The frosted backdrop, veiled. With an image: that picture (the app's wallpaper) blurred hard.
/// Without one: a live material that blurs whatever is behind the page, for a full screen cover
/// whose presentation background is clear (the screen it covers shows through, out of focus). Under
/// Reduce Transparency or Increase Contrast: the plain page colour.
public struct RXFrostedBackdrop: View {
    let image: Image?
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    public init(image: Image? = nil) {
        self.image = image
    }

    public var body: some View {
        if Theme.Wash.isFlat(increaseContrast: contrast == .increased, reduceTransparency: reduceTransparency) {
            RX.Palette.pageBackground.color
        } else if let image {
            Color.clear
                .overlay {
                    image
                        .resizable()
                        .scaledToFill()
                        .blur(radius: 70, opaque: true)
                        .scaleEffect(1.2)
                }
                .overlay(RXFrost.veil(scheme))
                .clipped()
                .accessibilityHidden(true)
        } else {
            Rectangle()
                // Thick, then veiled with the page colour: the screen below gives a tone and no
                // shapes, and the cards stand out as on any other page. A thinner material left
                // Home as smudges behind the words; a grey veil hid the cards in dark.
                .fill(.thickMaterial)
                .overlay(RX.Palette.pageBackground.color.opacity(0.75))
                .accessibilityHidden(true)
        }
    }
}

/// The large header: the avatar centred, the name big and bold. Pass the avatar view at
/// `RXFrost.avatar`.
public struct RXFrostedProfileName<Avatar: View>: View {
    let name: Text
    let avatar: Avatar

    public init(_ name: Text, @ViewBuilder avatar: () -> Avatar) {
        self.name = name
        self.avatar = avatar()
    }

    public var body: some View {
        VStack(spacing: RX.Space.m) {
            avatar
            name
                .rxFont(.largeTitle)
                .foregroundStyle(RX.Palette.textPrimary.color)
                .multilineTextAlignment(.center)
                .dbText(maxLines: 2, minimumScale: 0.7)
        }
        .frame(maxWidth: .infinity)
        .contentShape(Rectangle())
    }
}

/// The line under the name (a handle, the device mode), with an optional small glyph after it.
public struct RXFrostedProfileDetail: View {
    let text: Text
    let systemImage: String?

    public init(_ text: Text, systemImage: String? = nil) {
        self.text = text
        self.systemImage = systemImage
    }

    public var body: some View {
        HStack(spacing: RX.Space.xs) {
            text
            if let systemImage {
                Image(systemName: systemImage)
                    .accessibilityHidden(true)
            }
        }
        .rxFont(.callout)
        .foregroundStyle(RX.Palette.textSecondary.color)
        .padding(.bottom, RX.Space.l)
        .frame(minHeight: RX.Metrics.minTapTarget)
    }
}

/// A frosted row: a monochrome glyph without a tile, the title, an optional value and an optional
/// count badge. No chevron, no separator. `tint` colours glyph and title (a destructive row passes
/// the negative token). `subtitle` is for the cases of docs/design-rules.md 2.1 only.
public struct RXFrostedRow: View {
    let title: Text
    let systemImage: String
    let subtitle: Text?
    let value: Text?
    let badge: Int?
    let tint: Color?

    public init(_ title: Text, systemImage: String, subtitle: Text? = nil, value: Text? = nil, badge: Int? = nil,
                tint: Color? = nil) {
        self.title = title
        self.systemImage = systemImage
        self.subtitle = subtitle
        self.value = value
        self.badge = badge
        self.tint = tint
    }

    public var body: some View {
        let ink = tint ?? RX.Palette.textPrimary.color
        HStack(spacing: RX.Space.l) {
            Image(systemName: systemImage)
                .font(RX.Glyph.font(22, weight: .semibold))
                .foregroundStyle(ink)
                .frame(width: 28, height: 28)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: RX.Space.xxs) {
                title
                    .rxFont(.body)
                    .foregroundStyle(ink)
                    .dbText(maxLines: 2)
                if let subtitle {
                    subtitle
                        .rxFont(.callout)
                        .foregroundStyle(RX.Palette.textSecondary.color)
                        .dbText(maxLines: 2)
                }
            }
            Spacer(minLength: RX.Space.s)
            if let value {
                value
                    .rxFont(.body)
                    .foregroundStyle(RX.Palette.textSecondary.color)
                    .dbText(maxLines: 1)
            }
            if let badge, badge > 0 {
                Text(badge, format: .number)
                    .rxFont(.footnoteBold)
                    .monospacedDigit()
                    .foregroundStyle(RX.Palette.pageBackground.color)
                    .padding(.horizontal, RX.Space.s)
                    .frame(minWidth: 26, minHeight: 26)
                    .background(RX.Palette.textPrimary.color, in: Capsule())
            }
        }
        .padding(.horizontal, RX.Space.l)
        .padding(.vertical, RX.Space.m)
        .frame(minHeight: RXFrost.rowPitch)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}

/// The rows of the Form pages of Réglages: the solid card of the root page, so both read the same
/// over the blurred screen behind.
public struct RXFrostedRowFill: ViewModifier {
    public init() {}

    public func body(content: Content) -> some View {
        content.listRowBackground(RX.Palette.cardBackground.color)
    }
}

// MARK: Pull down to close

public extension EnvironmentValues {
    /// Closes the frosted Réglages when a page is pulled down past its top. Set by the screen that
    /// presents them (a full screen cover has no drag to dismiss of its own); nil elsewhere, where
    /// pulling down only bounces.
    @Entry var rxPullDownDismiss: (() -> Void)? = nil
}

/// Pull down to close: on a scroll view at its top, pulled down past `threshold` and let go, the
/// presenting screen's `rxPullDownDismiss` runs. The close button stays: this only adds the gesture of a sheet back to a full screen cover.
public struct RXPullDownToDismiss: ViewModifier {
    @Environment(\.rxPullDownDismiss) private var dismiss
    @State private var armed = false

    /// How far past the top the page has to be pulled.
    public static let threshold: CGFloat = 72

    public init() {}

    public func body(content: Content) -> some View {
        #if os(iOS)
        content
            .onScrollGeometryChange(for: Bool.self) {
                -($0.contentOffset.y + $0.contentInsets.top) > Self.threshold
            } action: { _, past in
                armed = past
            }
            .onScrollPhaseChange { old, new in
                if old == .interacting, new != .interacting, armed, let dismiss {
                    armed = false
                    dismiss()
                }
            }
        #else
        content
        #endif
    }
}
