import SwiftUI

/// The vault door seen face on: a graduated dial ring, a six-arm wheel and a keyhole in the accent.
/// Flat fills from the color roles. Original artwork, all shapes.
public struct VaultIllustration: View {
    private typealias RX = Theme.RX

    private let size: CGFloat
    private let tint: Color
    /// The wheel's turn in degrees and how far the door has swung open (0 closed, 1 open): an
    /// unlock drives both; the still picture leaves them at 0.
    private let wheelTurn: Double
    private let doorOpen: Double

    public init(size: CGFloat = 320, tint: Color = Theme.accent, wheelTurn: Double = 0, doorOpen: Double = 0) {
        self.size = size
        self.tint = tint
        self.wheelTurn = wheelTurn
        self.doorOpen = doorOpen
    }

    public var body: some View {
        door(u: size / 100)
            // Hinged on the left: swings toward the viewer, opening on the right.
            .rotation3DEffect(.degrees(-82 * doorOpen), axis: (x: 0, y: 1, z: 0), anchor: .leading, perspective: 0.45)
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }

    private func door(u: CGFloat) -> some View {
        ZStack {
            disc(RX.Palette.field.color, diameter: u * 64, line: u * 0.3)
            ForEach(0..<72, id: \.self) { i in
                let major = i.isMultiple(of: 6)
                Capsule()
                    .fill(major ? RX.Palette.textTertiary.color : RX.Palette.separator.color)
                    .frame(width: u * (major ? 0.5 : 0.3), height: u * (major ? 2.2 : 1.2))
                    .offset(y: -u * 28.7)
                    .rotationEffect(.degrees(Double(i) * 5))
            }
            disc(RX.Palette.cardBackground.color, diameter: u * 50, line: u * 0.3)
            wheel(u: u)
                .rotationEffect(.degrees(wheelTurn))
        }
    }

    private func disc(_ fill: Color, diameter: CGFloat, line: CGFloat) -> some View {
        Circle()
            .fill(fill)
            .overlay { Circle().strokeBorder(RX.Palette.separator.color, lineWidth: max(0.5, line)) }
            .frame(width: diameter, height: diameter)
    }

    private func wheel(u: CGFloat) -> some View {
        ZStack {
            ForEach(0..<3, id: \.self) { i in
                ZStack {
                    Capsule().frame(width: u * 2.2, height: u * 37)
                    VStack {
                        Circle().frame(width: u * 5, height: u * 5)
                        Spacer()
                        Circle().frame(width: u * 5, height: u * 5)
                    }
                    .frame(height: u * 40)
                }
                .foregroundStyle(RX.Palette.textTertiary.color)
                .rotationEffect(.degrees(Double(i) * 60 + 30))
            }
            disc(RX.Palette.field.color, diameter: u * 15, line: u * 0.3)
            KeyholeShape()
                .fill(tint)
                .frame(width: u * 3.6, height: u * 6.2)
        }
    }
}

/// A classic keyhole: round head over a slot that widens slightly to a flat foot.
private struct KeyholeShape: Shape {
    func path(in rect: CGRect) -> Path {
        let w = rect.width
        let head = w / 2
        var p = Path()
        p.addEllipse(in: CGRect(x: rect.midX - head, y: rect.minY, width: w, height: w))
        let top = rect.minY + w * 0.75
        p.move(to: CGPoint(x: rect.midX - w * 0.2, y: top))
        p.addLine(to: CGPoint(x: rect.midX + w * 0.2, y: top))
        p.addLine(to: CGPoint(x: rect.midX + w * 0.34, y: rect.maxY))
        p.addLine(to: CGPoint(x: rect.midX - w * 0.34, y: rect.maxY))
        p.closeSubpath()
        return p
    }
}
