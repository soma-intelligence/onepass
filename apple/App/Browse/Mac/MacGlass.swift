#if os(macOS)
import DesignKit
import SwiftUI

/// The Mac "Verre liquide" look (direction A of the 2026-12-06 redesign, dark first): the window
/// sits on a deep blurred indigo backdrop, the sidebar floats on it as a rounded Liquid Glass
/// panel, and the list, the detail and its cards stay see-through so the backdrop carries the
/// whole window. On only with the RX look, in the dark appearance; light keeps the current style.
enum MacGlass {
    /// Whether the look applies: RX on and the dark appearance.
    static func isOn(rx: Bool, scheme: ColorScheme) -> Bool { rx && scheme == .dark }

    /// Corner radius of the floating sidebar panel.
    static let panelRadius: CGFloat = 22
    /// Gap between the panel and the window edges.
    static let panelInset: CGFloat = 8
    /// Corner radius of the detail's cards.
    static let cardRadius: CGFloat = 18
}

extension EnvironmentValues {
    /// Set by the Mac window (`SplitBrowseView`): the "Verre liquide" look is on.
    @Entry var macGlass = false
}

/// The window's backdrop: near black, lit by large blurred indigo, blue and violet glows, like a
/// dark wallpaper seen through frosted glass. Fixed, never takes a click.
struct MacGlassBackdrop: View {
    var body: some View {
        GeometryReader { proxy in
            let w = proxy.size.width, h = proxy.size.height
            ZStack {
                Color(red: 0.035, green: 0.035, blue: 0.07)
                glow(Color(red: 0.24, green: 0.20, blue: 0.78), size: w * 0.75)
                    .position(x: w * 0.12, y: h * 0.95)
                glow(Color(red: 0.12, green: 0.28, blue: 0.85), size: w * 0.6)
                    .position(x: w * 0.92, y: h * 0.02)
                glow(Color(red: 0.42, green: 0.20, blue: 0.70), size: w * 0.5)
                    .position(x: w * 0.55, y: h * 1.05)
                glow(Color(red: 0.18, green: 0.16, blue: 0.55), size: w * 0.45)
                    .position(x: w * 0.02, y: h * 0.05)
            }
            .frame(width: w, height: h)
        }
        .drawingGroup()
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }

    private func glow(_ color: Color, size: CGFloat) -> some View {
        Ellipse()
            .fill(RadialGradient(colors: [color.opacity(0.95), color.opacity(0)], center: .center,
                                 startRadius: 0, endRadius: size / 2))
            .frame(width: size, height: size * 0.7)
            .blur(radius: 60)
    }
}

/// The floating sidebar panel: Liquid Glass, smoked so the rows keep their contrast, with a faint
/// light edge, inset from the window edges.
struct MacGlassPanel: View {
    var body: some View {
        let shape = RoundedRectangle(cornerRadius: MacGlass.panelRadius, style: .continuous)
        shape
            .fill(Color(red: 0.02, green: 0.02, blue: 0.06).opacity(0.45))
            .glassEffect(.regular.tint(Color(red: 0.06, green: 0.06, blue: 0.16).opacity(0.65)), in: shape)
            .overlay { shape.strokeBorder(Color.white.opacity(0.09), lineWidth: 1) }
            .padding(MacGlass.panelInset)
            .allowsHitTesting(false)
            .accessibilityHidden(true)
    }
}

/// The content panel right of the sidebar: a second rounded panel, smoked darker than the
/// sidebar, so the list and the detail (or a full page) read as one surface floating on the
/// backdrop.
struct MacGlassContentPane: View {
    var body: some View {
        let shape = RoundedRectangle(cornerRadius: MacGlass.panelRadius, style: .continuous)
        shape
            .fill(Color(red: 0.03, green: 0.03, blue: 0.06).opacity(0.62))
            .overlay { shape.strokeBorder(Color.white.opacity(0.08), lineWidth: 1) }
            .modifier(MacGlassPaneInset())
            .allowsHitTesting(false)
            .accessibilityHidden(true)
    }
}

/// The content panel's place in the window: inset from the top, trailing and bottom edges; the
/// leading edge meets the sidebar column, whose own panel keeps the gap.
private struct MacGlassPaneInset: ViewModifier {
    func body(content: Content) -> some View {
        content
            .padding(.top, MacGlass.panelInset)
            .padding(.trailing, MacGlass.panelInset)
            .padding(.bottom, MacGlass.panelInset)
    }
}

extension View {
    /// The column right of the sidebar in the glass look: the content panel behind it, and its
    /// rows, cards and scroll bars clipped to the panel's rounded shape, so nothing runs past the
    /// panel's edge onto the backdrop. Off: unchanged.
    @ViewBuilder func macGlassContentPane(_ on: Bool) -> some View {
        if on {
            mask {
                RoundedRectangle(cornerRadius: MacGlass.panelRadius, style: .continuous)
                    .modifier(MacGlassPaneInset())
                    .ignoresSafeArea()
            }
            .background { MacGlassContentPane().ignoresSafeArea() }
        } else {
            self
        }
    }
}

/// The round glass disc behind the detail's icon.
struct MacGlassIconDisc: View {
    let diameter: CGFloat
    var body: some View {
        Circle()
            .fill(Color.white.opacity(0.06))
            .overlay { Circle().strokeBorder(Color.white.opacity(0.10), lineWidth: 1) }
            .frame(width: diameter, height: diameter)
            .accessibilityHidden(true)
    }
}

extension View {
    /// A card of the detail in the glass look: a faint fill and an indigo hairline.
    func macGlassCard() -> some View {
        let shape = RoundedRectangle(cornerRadius: MacGlass.cardRadius, style: .continuous)
        return background(Color.white.opacity(0.035), in: shape)
            .overlay {
                shape.strokeBorder(
                    LinearGradient(colors: [Theme.accent.opacity(0.35), Color.white.opacity(0.08)],
                                   startPoint: .topLeading, endPoint: .bottomTrailing),
                    lineWidth: 1)
            }
    }
}
#endif
