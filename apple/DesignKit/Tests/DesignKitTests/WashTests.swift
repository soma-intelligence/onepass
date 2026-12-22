import SwiftUI
import Testing

@testable import DesignKit

// On the main actor: AppKit resolves a dynamic color on the main thread, and waiting for it from the
// test pool blocks the whole run.
@MainActor
@Suite("Wash")
struct WashTests {
    private let negative = Theme.RX.Palette.negative.color
    private let warning = Theme.RX.Palette.warning.color
    private let positive = Theme.RX.Palette.positive.color

    private func close(_ a: Color, _ b: Color) -> Bool {
        let env = EnvironmentValues()
        let x = a.resolve(in: env)
        let y = b.resolve(in: env)
        let tolerance: Float = 0.01
        return abs(x.red - y.red) < tolerance && abs(x.green - y.green) < tolerance
            && abs(x.blue - y.blue) < tolerance && abs(x.opacity - y.opacity) < tolerance
    }

    @Test func scaleEnds() {
        #expect(close(Theme.Wash.scaleColor(at: -1), negative))
        #expect(close(Theme.Wash.scaleColor(at: 0.5), warning))
        #expect(close(Theme.Wash.scaleColor(at: 0.8), positive))
        #expect(close(Theme.Wash.scaleColor(at: 2), positive))
    }

    @Test func fullStrengthIsAllGreen() throws {
        // 4 of 4 segments lit: every lit segment is green, never a rainbow end to end.
        let colors = StrengthMeter.segmentColors(forBits: 120)
        #expect(colors.count == 4)
        for color in colors {
            #expect(close(try #require(color), positive))
        }
    }

    @Test("Thresholds agree with StrengthMeter", arguments: [40.0, 60, 80, 100])
    func thresholds(bits: Double) {
        let level = StrengthMeter.level(forBits: bits)
        #expect(level == [40.0, 60, 80, 100].firstIndex(of: bits)! + 1)
    }

    @Test func countdownUnchanged() {
        #expect(close(Theme.Wash.countdownColor(Theme.accent, secondsLeft: 10), Theme.accent))
        #expect(close(Theme.Wash.countdownColor(Theme.accent, secondsLeft: 4), negative))
    }

    /// A fill is the one color it stands for, never a gradient.
    @Test func fillsAreFlat() {
        #expect(close(Theme.Wash.alert(negative), negative))
        #expect(close(Theme.Wash.accent, Theme.accent))
    }

    @Test func flatFallback() {
        #expect(Theme.Wash.isFlat(increaseContrast: true, reduceTransparency: false))
        #expect(Theme.Wash.isFlat(increaseContrast: false, reduceTransparency: true))
        #expect(!Theme.Wash.isFlat(increaseContrast: false, reduceTransparency: false))
    }

    @Test func emptyScoreShowsTrackOnly() {
        #expect(!Theme.Wash.scaleShowsFill(score: nil))
        #expect(!Theme.Wash.scaleShowsFill(score: 0))
        #expect(Theme.Wash.scaleShowsFill(score: 1))
    }

    @Test func strengthMeterSegmentsTakeTheLevelColor() throws {
        // 65 bits is level 2: two lit segments, both the scale color at 2/4, the rest unlit.
        let colors = StrengthMeter.segmentColors(forBits: 65)
        #expect(colors.count == 4)
        for color in colors.prefix(2) {
            #expect(close(try #require(color), Theme.Wash.scaleColor(at: 0.5)))
        }
        #expect(colors.suffix(2).allSatisfy { $0 == nil })
        #expect(StrengthMeter.segmentColors(forBits: 45).map { $0 != nil } == [true, false, false, false])
    }
}
