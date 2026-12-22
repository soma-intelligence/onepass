import Testing
import SwiftUI
@testable import DesignKit

@Suite("Theme metrics")
struct ThemeMetricsTests {
    @Test func spacingScale() {
        let scale: [CGFloat] = [
            Theme.Space.xxs, Theme.Space.xs, Theme.Space.s, Theme.Space.m,
            Theme.Space.l, Theme.Space.lx, Theme.Space.xl, Theme.Space.xxl, Theme.Space.xxxl,
        ]
        #expect(scale == [2, 4, 8, 12, 16, 20, 24, 32, 48])
        #expect(Theme.Space.inCard == 12)
        #expect(Theme.Space.betweenSections == 24)
        #expect(Theme.Space.gutter(regularWidth: false) == 16)
        #expect(Theme.Space.gutter(regularWidth: true) == 20)
    }

    @Test func radii() {
        let radii: [CGFloat] = [
            Theme.Radius.chip, Theme.Radius.control, Theme.Radius.card, Theme.Radius.sheet,
        ]
        #expect(radii == [8, 12, 20, 28])
        #expect(Theme.Radius.card == Theme.RX.Radius.card)
        #expect(Theme.Radius.sheet == Theme.RX.Radius.sheet)
        #expect(Theme.Radius.control == Theme.RX.Radius.chip)
        #expect(Theme.Radius.nested(outer: 18, padding: 12) == 6)
        #expect(Theme.Radius.nested(outer: 8, padding: 12) == 0)
    }

    /// A card at rest casts no shadow; the one shadow token is for what floats.
    @Test func oneShadow() {
        #expect(Theme.cardShadow.color == .clear)
        #expect(Theme.cardShadow.radius == 0)
        #expect(Theme.cardShadow.y == 0)
        #expect(Theme.RX.Shadow.raisedRadius > 0)
    }

    @Test func motionDurations() {
        #expect(Motion.controlDuration == 0.3)
        #expect(Motion.layoutDuration == 0.4)
        #expect((0.15...0.2).contains(Motion.fadeDuration))
        #expect(Motion.pressScale == 0.97)
        #expect(Motion.control(reduceMotion: false) == .spring(duration: 0.3, bounce: 0))
        #expect(Motion.layout(reduceMotion: false) == .spring(duration: 0.4, bounce: 0))
        #expect(Motion.control(reduceMotion: true) == Motion.fade)
        #expect(Motion.layout(reduceMotion: true) == Motion.fade)
        #expect(Motion.fold(reduceMotion: false) == Motion.control(reduceMotion: false))
        #expect(Motion.list(reduceMotion: false) == Motion.layout(reduceMotion: false))
    }
}
