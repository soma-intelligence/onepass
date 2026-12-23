import DesignKit
import SwiftUI

/// The hero art of each RX screen: one asset name per screen, so swapping a picture is one line.
enum RXHero {
    static let home = "rx-hero-home"
    static let item = "rx-hero-item"
}

#if os(iOS) || os(macOS)
/// Fade the landscape into the page before it can compete with the rows.
struct AlpineBackdrop: View {
    let wallpaper: RXWallpaper.Resolved
    let height: CGFloat
    var surface = Theme.RX.Palette.pageBackground.color
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    var body: some View {
        if !reduceTransparency, contrast != .increased {
            let matching = wallpaper.isLight == (scheme == .light)
            let ridgeOffset: CGFloat = wallpaper.flows ? 0 : 0.16
            Color.clear
                .frame(height: height)
                .overlay {
                    wallpaper.image
                        .resizable()
                        .scaledToFill()
                        .saturation(wallpaper.flows ? 0.72 : 0.22)
                        // A portrait photo center-cropped to a wide pane loses the sky.
                        // Bring back the upper ridge without exposing an image edge.
                        .visualEffect { [height] image, proxy in
                            image.offset(y: max(0, proxy.size.height - height) * ridgeOffset)
                        }
                }
                .clipped()
                .overlay {
                    LinearGradient(stops: [
                        .init(color: surface, location: 0),
                        .init(color: surface.opacity(matching ? 0.64 : 0.87), location: 0.20),
                        .init(color: surface.opacity(matching ? 0.50 : 0.75), location: 0.50),
                        .init(color: surface, location: 1)
                    ], startPoint: .top, endPoint: .bottom)
                }
                .allowsHitTesting(false)
                .accessibilityHidden(true)
        }
    }
}
#endif

#if os(iOS)
/// A root page under the person's wallpaper (Accueil, Watchtower): `hero` over the photo, `sheet` on
/// the page under it. The hero follows the photo's tone, light or dark, not the appearance.
struct RXWallpaperPage<Hero: View, Sheet: View>: View {
    @Environment(\.colorScheme) private var colorScheme
    /// The default art (light or dark with the appearance), a theme of Réglages > Général > Fond
    /// d'écran, or an imported photo.
    @AppStorage(RXWallpaper.storageKey, store: AppModel.browseDefaults) private var wallpaperID = RXWallpaper.automatic
    @AppStorage(RXWallpaper.liveKey, store: AppModel.browseDefaults) private var liveWallpaper = true
    let initialOffset: CGFloat?
    let scrollToTop: Int
    let hero: Hero
    let sheet: Sheet

    init(initialOffset: CGFloat?, scrollToTop: Int, @ViewBuilder hero: () -> Hero, @ViewBuilder sheet: () -> Sheet) {
        self.initialOffset = initialOffset
        self.scrollToTop = scrollToTop
        self.hero = hero()
        self.sheet = sheet()
    }

    var body: some View {
        let wallpaper = RXWallpaper.resolve(wallpaperID, colorScheme: colorScheme)
        RXHeroPage(
            photo: wallpaper.image, lightPhoto: wallpaper.isLight, livePhoto: liveWallpaper,
            flowPhoto: wallpaper.flows, initialOffset: initialOffset, scrollToTop: scrollToTop
        ) {
            hero.environment(\.colorScheme, wallpaper.isLight ? .light : .dark)
        } sheet: {
            sheet
        }
    }
}
#endif

/// The one-accent look: indigo marks the main action and the active state, everything else is ink.
enum RXInk {
    /// The disc behind a white glyph (a stat tile, a finding, initials): graphite, the same tone in
    /// light and dark so the glyph always reads (5.3:1).
    static let disc = Theme.RX.Palette.textSecondary.light.color
}

extension ShapeStyle where Self == Color {
    /// Text under a title: 4.7:1 on the grouped page, where the system's `.secondary` is 3.1:1.
    static var secondaryInk: Color { Theme.RX.Palette.textSecondary.color }
    /// The accent for text and glyphs: the fill's indigo is 2.9:1 on a dark card, this one 7:1.
    static var accentInk: Color { Theme.RX.Palette.accentText.color }
}

extension View {
    /// The plain grouped background of every RX page but the Home, whose wallpaper is the person's.
    func rxPlainPage(_ active: Bool = true) -> some View {
        background {
            if active { Theme.RX.Palette.pageBackground.color.ignoresSafeArea() }
        }
    }
}
