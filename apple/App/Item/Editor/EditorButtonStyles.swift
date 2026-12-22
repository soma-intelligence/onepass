import DesignKit
import SwiftUI

extension View {
    /// A sheet's main action: the one accent of its bar. The Mac draws its default button that way
    /// by itself.
    @ViewBuilder func sheetConfirmStyle() -> some View {
        #if os(macOS)
        tint(Theme.accent)
        #else
        buttonStyle(.glassProminent).tint(Theme.accent)
        #endif
    }

    /// A card's action. `quiet`: in a sidebar, where the page beside it holds the window's one
    /// filled button, it is accent text.
    @ViewBuilder func cardActionStyle(quiet: Bool) -> some View {
        if quiet {
            buttonStyle(AccentTextButtonStyle())
        } else {
            buttonStyle(.glassProminent).tint(Theme.accent)
        }
    }
}

extension View {
    /// The other answer of a card: glass beside a filled one, accent text beside accent text.
    @ViewBuilder func cardAnswerStyle(quiet: Bool) -> some View {
        if quiet { buttonStyle(AccentTextButtonStyle()) } else { neutralGlass() }
    }
}

/// Accent text without a fill, with a full tap target and a soft capsule under the pointer.
struct AccentTextButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        AccentTextBody(configuration: configuration)
    }

    private struct AccentTextBody: View {
        let configuration: Configuration
        @Environment(\.isEnabled) private var isEnabled
        @State private var hovering = false

        var body: some View {
            configuration.label
                .rxFont(.calloutMedium)
                .foregroundStyle(Theme.RX.Palette.accentText.color)
                .padding(.horizontal, Theme.Space.s)
                .frame(minHeight: Theme.RX.Metrics.minTapTarget)
                .background(hovering ? AnyShapeStyle(.fill.tertiary) : AnyShapeStyle(.clear), in: .capsule)
                .contentShape(.capsule)
                .opacity(isEnabled ? (configuration.isPressed ? 0.6 : 1) : 0.45)
                .onHover { hovering = $0 }
        }
    }
}

#if os(macOS)
/// The toolbar's main action: white semibold text on an accent capsule (the system prominent style
/// draws as bare text in a toolbar item without shared glass). Dims when disabled.
struct AccentCapsuleButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        AccentBody(configuration: configuration)
    }

    private struct AccentBody: View {
        let configuration: Configuration
        @Environment(\.isEnabled) private var isEnabled
        @State private var hovering = false

        var body: some View {
            configuration.label
                .font(.body.weight(.semibold))
                .foregroundStyle(.white)
                .padding(.horizontal, Theme.Space.l)
                .frame(minHeight: Theme.RX.Metrics.minTapTarget)
                .background(Theme.accent.mix(with: .white, by: hovering ? 0.1 : 0), in: .capsule)
                .contentShape(.capsule)
                .opacity(isEnabled ? (configuration.isPressed ? 0.75 : 1) : 0.45)
                .onHover { hovering = $0 }
        }
    }
}

/// A toolbar icon button without glass: a glyph in a 30 pt circle that fills softly under the
/// pointer.
struct QuietIconButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        QuietIconBody(configuration: configuration)
    }

    private struct QuietIconBody: View {
        let configuration: Configuration
        @State private var hovering = false

        var body: some View {
            configuration.label
                .font(.body)
                .foregroundStyle(Theme.RX.Palette.textPrimary.color)
                .frame(width: 30, height: 30)
                .background(hovering ? AnyShapeStyle(.fill.tertiary) : AnyShapeStyle(.clear), in: Circle())
                .contentShape(Circle())
                .opacity(configuration.isPressed ? 0.6 : 1)
                .onHover { hovering = $0 }
        }
    }
}

/// A text-only toolbar button: plain text that gets a soft capsule under the pointer, so "Annuler" sits next to the accent "Enregistrer" without competing with it.
struct QuietToolbarButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        QuietBody(configuration: configuration)
    }

    private struct QuietBody: View {
        let configuration: Configuration
        @State private var hovering = false

        var body: some View {
            configuration.label
                .font(.body)
                .foregroundStyle(Theme.RX.Palette.textPrimary.color)
                .padding(.horizontal, Theme.Space.m)
                .frame(minHeight: Theme.RX.Metrics.minTapTarget)
                .background(hovering ? AnyShapeStyle(.fill.tertiary) : AnyShapeStyle(.clear), in: .capsule)
                .contentShape(.capsule)
                .opacity(configuration.isPressed ? 0.6 : 1)
                .onHover { hovering = $0 }
        }
    }
}
#endif
