#if os(iOS)
import DesignKit
import SwiftUI

/// The first instant of a cold launch. It carries on from the launch screen (`LaunchMark`, the bare
/// tile, on `LaunchBackground`, both at the same place): the six dots of the mark land one by one,
/// the bar draws upward, then the mark travels to the lock screen's dial and shrinks onto its hub
/// while the splash ground fades, so the mark becomes the hub (one icon on screen, never two).
/// Reduce Motion: the whole mark, then a plain fade.
struct RXSplash: View {
    /// The global y of the lock screen's dial center (`VaultSeamKey`), where the mark lands. Nil
    /// (no dial under the splash: onboarding, vault) leaves the mark where it is.
    let landing: CGFloat?
    let finished: () -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var dotsShown = 0
    @State private var barShown = false
    /// The mark has moved onto the dial's hub.
    @State private var landed = false
    /// The ground has faded: the screen below shows.
    @State private var revealed = false
    /// The mark itself has faded onto the hub.
    @State private var leaving = false

    /// The launch screen's tile, in points (`LaunchMark` is 96 pt).
    static let size: CGFloat = 96
    /// The dial's hub (`VaultDial` draws its glyph at half its size), as a scale of the mark.
    static let hubScale: CGFloat = LockView.dialSize * 0.5 / size
    /// The dots on the mark's 100 grid, in landing order: left column, then right, top to bottom.
    private static let dots: [CGPoint] = [
        CGPoint(x: 23.5, y: 24), CGPoint(x: 23.5, y: 50), CGPoint(x: 23.5, y: 76),
        CGPoint(x: 49.5, y: 24), CGPoint(x: 49.5, y: 50), CGPoint(x: 49.5, y: 76),
    ]

    var body: some View {
        GeometryReader { proxy in
            let center = proxy.frame(in: .global).midY
            ZStack {
                Color("LaunchBackground")
                    .opacity(revealed ? 0 : 1)
                mark
                    .scaleEffect(landed ? Self.hubScale : 1)
                    .offset(y: landed ? (landing ?? center) - center : 0)
                    .opacity(leaving ? 0 : 1)
            }
            .frame(width: proxy.size.width, height: proxy.size.height)
        }
        .ignoresSafeArea()
        .allowsHitTesting(!leaving)
        .accessibilityHidden(true)
        .sensoryFeedback(.impact(weight: .light, intensity: 0.6), trigger: barShown) { _, shown in shown }
        .task { await play() }
    }

    private var mark: some View {
        ZStack {
            AppGlyphTile(size: Self.size)
            lattice
                .frame(width: Self.size * 0.6, height: Self.size * 0.6)
        }
        .frame(width: Self.size, height: Self.size)
    }

    private var lattice: some View {
        GeometryReader { proxy in
            let unit = min(proxy.size.width, proxy.size.height) / 100
            ZStack(alignment: .topLeading) {
                ForEach(Self.dots.indices, id: \.self) { index in
                    let landed = dotsShown > index
                    Circle()
                        .fill(Color.white.opacity(0.55))
                        .frame(width: 18 * unit, height: 18 * unit)
                        .scaleEffect(landed ? 1 : 0.2)
                        .opacity(landed ? 1 : 0)
                        .position(x: Self.dots[index].x * unit, y: Self.dots[index].y * unit)
                }
                AppGlyph.Lattice.Bar()
                    .fill(Color.white)
                    // Grows from its foot (the bar spans y 15 to 85 on the grid).
                    .scaleEffect(x: 1, y: barShown ? 1 : 0.001, anchor: UnitPoint(x: 0.765, y: 0.85))
                    .opacity(barShown ? 1 : 0)
            }
        }
    }

    private func play() async {
        if reduceMotion {
            dotsShown = Self.dots.count
            barShown = true
            await pause(250)
            withAnimation(.easeOut(duration: 0.25)) {
                revealed = true
                leaving = true
            }
            await pause(260)
            finished()
            return
        }
        // About 0.65 s in all (owner request 2026-12-15, it was 1.24 s): the launch is on the way to
        // Face ID and the vault, never a show to wait through.
        await pause(30)
        for count in 1...Self.dots.count {
            withAnimation(.spring(duration: 0.22, bounce: 0)) { dotsShown = count }
            await pause(25)
        }
        withAnimation(.spring(duration: 0.24, bounce: 0)) { barShown = true }
        await pause(170)
        // The mark travels onto the hub; the ground holds until it is nearly there, so the dial's
        // own glyph never shows beside the travelling one.
        withAnimation(.smooth(duration: 0.24)) { landed = true }
        withAnimation(.easeIn(duration: 0.14).delay(0.16)) { revealed = true }
        await pause(290)
        // On the hub: the mark gives way to the dial's glyph, at the same place and size.
        withAnimation(.easeOut(duration: 0.1)) { leaving = true }
        await pause(100)
        finished()
    }

    /// A pause that never throws: the splash always ends, even if its task is cancelled.
    private func pause(_ milliseconds: Int) async {
        try? await Task.sleep(for: .milliseconds(milliseconds))
    }
}
#endif
