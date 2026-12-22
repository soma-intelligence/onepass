#if os(macOS)
import DesignKit
import SwiftUI

extension EnvironmentValues {
    /// Set by the Mac window (`SplitBrowseView`): the "Verre liquide" look is on.
    @Entry var macGlass = false
}

/// The inset exposes the same glass as the sidebar on all four sides.
enum MacGlass {
    static let inset: CGFloat = 8
    static let panel = RoundedRectangle(cornerRadius: Theme.RX.Radius.pageSheet, style: .continuous)
    static let card = RoundedRectangle(cornerRadius: 20, style: .continuous)
    static let row = RoundedRectangle(cornerRadius: Theme.RX.Radius.chip, style: .continuous)
}

/// Each split column samples the desktop directly. A second glass layer over
/// this material would tint the gutter differently from the sidebar.
struct MacGlassBackdrop: View {
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.colorScheme) private var scheme

    /// The material alone reads mid grey in light: a white wash over it makes it light silver, the
    /// desktop still showing through.
    private static let silver = Color.white.opacity(0.55)
    /// In dark the material is a mid grey that moves with the desktop, too light for the secondary
    /// text on it (3.5:1): a black wash brings that text above 4.5:1.
    private static let smoke = Color.black.opacity(0.4)

    var body: some View {
        Group {
            if reduceTransparency || contrast == .increased {
                Color(nsColor: .windowBackgroundColor)
            } else {
                SidebarMaterial()
                    .overlay { scheme == .light ? Self.silver : Self.smoke }
            }
        }
        .ignoresSafeArea()
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

private struct MacGlassContentPane: ViewModifier {
    let top: CGFloat
    @Environment(\.macGlass) private var enabled
    @Environment(\.colorSchemeContrast) private var contrast

    private var insets: EdgeInsets {
        EdgeInsets(top: top, leading: MacGlass.inset, bottom: MacGlass.inset, trailing: MacGlass.inset)
    }

    func body(content: Content) -> some View {
        if enabled {
            content
                .background(Color(nsColor: .windowBackgroundColor).ignoresSafeArea())
                .mask {
                    MacGlass.panel
                        .padding(insets)
                        .ignoresSafeArea(.container, edges: .vertical)
                }
                .overlay {
                    if contrast == .increased {
                        MacGlass.panel
                            .strokeBorder(Color.primary.opacity(0.25), lineWidth: 1)
                            .padding(insets)
                            .ignoresSafeArea(.container, edges: .vertical)
                            .allowsHitTesting(false)
                            .accessibilityHidden(true)
                    }
                }
                .background { MacGlassBackdrop() }
        } else {
            content
        }
    }
}

extension View {
    /// The rounded pane on the frost. `top`: where it starts, the title bar's height on a page
    /// whose controls sit in it, so they keep the frost to themselves.
    func macGlassContentPane(top: CGFloat = MacGlass.inset) -> some View {
        modifier(MacGlassContentPane(top: top))
    }

    /// Fields stay opaque even when the header scrolls underneath the toolbar.
    func macGlassCard() -> some View {
        background(Theme.RX.Palette.cardBackground.color, in: MacGlass.card)
    }
}
#endif
