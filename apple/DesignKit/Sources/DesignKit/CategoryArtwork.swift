import SwiftUI
import OnePassCore

/// Icon of an item type: two layers of frosted glass, indigo behind and lavender in front, with a
/// few near-white details. The app draws the rendered set of its assets; the shapes below are the
/// same objects for the targets without those assets (AutoFill, widgets, Watch).
/// Below 24 pt the small details (text lines, LEDs) are dropped.
public struct CategoryArtwork: View {
    private let type: FfiItemType
    private let size: CGFloat
    private let monogram: String?

    public init(type: FfiItemType, size: CGFloat) {
        self.init(type: type, size: size, monogram: nil)
    }

    /// `monogram`: for logins only, a letter drawn on the tile in place of the keyhole.
    public init(type: FfiItemType, size: CGFloat, monogram: String?) {
        self.type = type
        self.size = size
        self.monogram = monogram.flatMap { m in
            m.trimmingCharacters(in: .whitespacesAndNewlines).first.map { String($0).uppercased() }
        }
    }

    public var body: some View {
        let k = ArtKit(size: size)
        ZStack(alignment: .topLeading) {
            Art.drawing(type, k, monogram: monogram)
        }
        .frame(width: size, height: size, alignment: .topLeading)
        .accessibilityHidden(true)
    }
}

// MARK: - Kit

/// A color of the set, in sRGB.
struct Tone: Sendable {
    let r: Double, g: Double, b: Double

    init(_ hex: UInt32) {
        r = Double((hex >> 16) & 0xFF) / 255
        g = Double((hex >> 8) & 0xFF) / 255
        b = Double(hex & 0xFF) / 255
    }

    var c: Color { Color(red: r, green: g, blue: b) }
}

/// Coordinates of every drawing live in a 100 x 100 box; `s` maps them to points.
@MainActor
struct ArtKit {
    let size: CGFloat
    var u: CGFloat { size / 100 }
    /// Text lines, LEDs and other small parts.
    var detailed: Bool { size >= 24 }

    func s(_ v: CGFloat) -> CGFloat { v * u }
}

extension View {
    /// Places the view in the 100 x 100 box of the drawing (x, y = top left corner).
    func at(_ k: ArtKit, _ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat) -> some View {
        frame(width: k.s(w), height: k.s(h))
            .position(x: k.s(x + w / 2), y: k.s(y + h / 2))
    }
}

/// A shape drawn in unit coordinates of its frame.
struct UPath: Shape {
    let build: @Sendable (inout Path, (CGFloat, CGFloat) -> CGPoint) -> Void

    func path(in r: CGRect) -> Path {
        var p = Path()
        build(&p) { x, y in CGPoint(x: r.minX + x * r.width, y: r.minY + y * r.height) }
        return p
    }

    static func poly(_ pts: [(CGFloat, CGFloat)]) -> UPath {
        UPath { p, m in
            p.addLines(pts.map { m($0.0, $0.1) })
            p.closeSubpath()
        }
    }
}

/// Colors of the set. One hue: the layers differ by lightness, the types by shape.
enum Pal {
    static let indigo = Tone(0x5F5DE6)
    static let ink = Tone(0x23235B)
    static let lavender = Tone(0xAEB2FA)
    /// Reads on a white and on a black page: for the parts drawn outside the layers.
    static let mid = Tone(0x7C7FF0)
    static let deep = Tone(0x4547B4)
    static let frost = Tone(0xF1F2FF)
}

@MainActor
extension ArtKit {
    func rr(_ r: CGFloat) -> RoundedRectangle { RoundedRectangle(cornerRadius: s(r), style: .continuous) }

    /// The layer behind: solid indigo going down to ink.
    func back(_ shape: some Shape, _ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat) -> some View {
        shape
            .fill(LinearGradient(colors: [Pal.indigo.c, Pal.ink.c], startPoint: .top, endPoint: .bottom))
            .at(self, x, y, w, h)
    }

    /// The layer in front: frosted glass with a thin bright edge.
    func front(_ shape: some Shape, _ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat) -> some View {
        ZStack {
            shape.fill(
                LinearGradient(
                    colors: [Pal.lavender.c.opacity(0.94), Pal.deep.c.opacity(0.94)], startPoint: .top, endPoint: .bottom))
            shape.stroke(
                LinearGradient(
                    colors: [.white.opacity(0.9), Pal.lavender.c.opacity(0.7)], startPoint: .top, endPoint: .bottom),
                lineWidth: max(s(1.6), 0.5))
        }
        .at(self, x, y, w, h)
    }

    /// A flat rounded bar (text line, slot, stripe).
    func bar(_ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat, r: CGFloat? = nil, opacity: Double = 0.92) -> some View {
        rr(r ?? h / 2).fill(Pal.frost.c.opacity(opacity)).at(self, x, y, w, h)
    }

    func dot(_ cx: CGFloat, _ cy: CGFloat, _ d: CGFloat) -> some View {
        Circle().fill(Pal.frost.c.opacity(0.92)).at(self, cx - d / 2, cy - d / 2, d, d)
    }

    func line(
        _ width: CGFloat, _ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat, tone: Tone = Pal.frost, _ path: UPath
    ) -> some View {
        path
            .stroke(tone.c, style: StrokeStyle(lineWidth: s(width), lineCap: .round, lineJoin: .round))
            .at(self, x, y, w, h)
    }

    /// `tone`: frost on a layer, a darker tone when the glyph sits outside of it, on the page.
    func symbol(
        _ name: String, _ pt: CGFloat, _ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat, tone: Tone = Pal.frost
    ) -> some View {
        Image(systemName: name)
            .font(.system(size: s(pt), weight: .semibold))
            .foregroundStyle(tone.c)
            .at(self, x, y, w, h)
    }

    /// Two cards, one behind the other: the base of every card shaped type.
    @ViewBuilder var card: some View {
        back(rr(12), 9, 17, 82, 54)
        front(rr(12), 6, 27, 88, 57)
    }

    /// Two text lines on the right half of a card.
    @ViewBuilder var cardLines: some View {
        if detailed {
            bar(52, 45, 32, 7)
            bar(52, 60, 25, 7)
        }
    }

    /// A sheet with a folded corner in front of another one.
    @ViewBuilder var sheet: some View {
        back(rr(12), 24, 7, 62, 78)
        front(rr(12), 14, 14, 64, 80)
        UPath.poly([(0, 0), (1, 1), (0, 1)])
            .fill(Pal.frost.c.opacity(0.75))
            .at(self, 58, 15, 19, 19)
    }
}

// MARK: - Drawings

@MainActor
enum Art {
    /// A picture of the app's assets in place of a drawing, when the running bundle has it.
    static func photo(_ name: String) -> (some View)? {
        #if os(macOS)
        let present = NSImage(named: name) != nil
        #else
        let present = UIImage(named: name, in: .main, with: nil) != nil
        #endif
        guard present else { return nil as AnyView? }
        return AnyView(Image(name, bundle: .main).resizable().interpolation(.high).scaledToFit())
    }

    static func drawing(_ type: FfiItemType, _ k: ArtKit, monogram: String?) -> AnyView {
        if let rendered = photo("category-\(String(describing: type))") { return AnyView(rendered) }
        return AnyView(shapes(type, k, monogram: monogram))
    }

    @ViewBuilder static func shapes(_ type: FfiItemType, _ k: ArtKit, monogram: String?) -> some View {
        switch type {
        case .login: login(k, monogram)
        case .password:
            k.back(k.rr(16), 12, 22, 76, 40)
            k.front(k.rr(16), 6, 33, 88, 42)
            if k.detailed {
                ForEach(0..<4, id: \.self) { i in k.dot(24 + CGFloat(i) * 17.5, 54, 10) }
            } else {
                ForEach(0..<3, id: \.self) { i in k.dot(27 + CGFloat(i) * 23, 54, 14) }
            }
        case .email:
            k.back(k.rr(12), 10, 16, 80, 50)
            k.front(k.rr(12), 6, 27, 88, 59)
            k.line(5, 12, 34, 76, 30, UPath { p, m in
                p.move(to: m(0, 0))
                p.addLine(to: m(0.5, 0.9))
                p.addLine(to: m(1, 0))
            })
        case .server:
            k.back(k.rr(14), 17, 9, 66, 82)
            ForEach(0..<2, id: \.self) { i in
                let y = 16 + CGFloat(i) * 37
                k.front(k.rr(11), 7, y, 86, 31)
                k.dot(23, y + 15.5, 10)
                if k.detailed { k.bar(48, y + 12, 32, 7) }
            }
        case .database:
            k.back(k.rr(24), 17, 12, 66, 78)
            ForEach([62.0, 37.0, 12.0], id: \.self) { y in k.front(Ellipse(), 14, y, 72, 27) }
        case .router:
            k.back(k.rr(4), 17, 14, 8, 46)
            k.back(k.rr(4), 75, 14, 8, 46)
            k.symbol("wifi", 32, 28, 14, 44, 36, tone: Pal.mid)
            k.front(k.rr(13), 6, 54, 88, 33)
            if k.detailed { ForEach(0..<3, id: \.self) { i in k.dot(60 + CGFloat(i) * 11, 70.5, 6) } }
        case .apiCredential:
            k.back(k.rr(24), 8, 8, 84, 84)
            k.symbol("curlybraces", 50, 10, 10, 80, 80)
        case .sshKey:
            k.back(k.rr(14), 11, 10, 78, 60)
            k.front(k.rr(14), 8, 20, 84, 71)
            k.line(7, 25, 42, 16, 28, UPath { p, m in
                p.move(to: m(0, 0))
                p.addLine(to: m(1, 0.5))
                p.addLine(to: m(0, 1))
            })
            k.bar(50, 65, 24, 7)
        case .creditCard:
            k.card
            k.bar(6, 39, 88, 11, r: 0, opacity: 0.55)
            if k.detailed { k.bar(17, 62, 20, 13, r: 4) }
        case .bankAccount: bank(k)
        case .cryptoWallet:
            k.back(UPath.poly([(0.5, 0), (1, 0.27), (1, 0.75), (0.5, 1), (0, 0.75), (0, 0.27)]), 30, 6, 40, 44)
            k.front(k.rr(14), 9, 28, 82, 62)
            k.front(k.rr(10), 62, 47, 34, 25)
            k.dot(75, 59.5, 9)
        case .subscription:
            k.back(k.rr(14), 15, 10, 74, 74)
            k.front(k.rr(14), 9, 19, 78, 73)
            k.front(k.rr(4), 28, 9, 8, 19)
            k.front(k.rr(4), 60, 9, 8, 19)
            k.symbol("arrow.clockwise", 36, 9, 26, 78, 66)
        case .identity: identity(k)
        case .idCard:
            k.card
            person(k, x: 16, y: 38, size: 32)
            k.cardLines
        case .passport:
            k.back(k.rr(12), 25, 7, 62, 80)
            k.front(k.rr(12), 14, 13, 64, 81)
            k.symbol("globe", 40, 14, 13, 64, 81)
        case .driverLicense:
            k.card
            k.symbol("car.fill", 26, 12, 36, 36, 38)
            k.cardLines
        case .socialSecurityNumber:
            k.card
            k.symbol("shield.fill", 30, 12, 36, 36, 38)
            k.cardLines
        case .medicalRecord:
            k.back(k.rr(12), 23, 10, 64, 78)
            k.front(k.rr(12), 13, 16, 66, 78)
            k.back(k.rr(6), 32, 8, 28, 15)
            k.symbol("cross.fill", 36, 13, 24, 66, 70)
        case .membership:
            k.back(k.rr(14), 25, 8, 60, 78)
            k.front(k.rr(14), 14, 15, 64, 79)
            if k.detailed { k.bar(36, 22, 20, 5) }
            k.symbol("star.fill", 34, 14, 26, 64, 66)
        case .rewardProgram:
            k.line(6, 30, 8, 40, 20, tone: Pal.mid, UPath { p, m in
                p.addEllipse(in: CGRect(origin: m(0, 0), size: CGSize(width: m(0.46, 0).x - m(0, 0).x, height: m(0, 1).y - m(0, 0).y)))
                p.addEllipse(in: CGRect(origin: m(0.54, 0), size: CGSize(width: m(0.46, 0).x - m(0, 0).x, height: m(0, 1).y - m(0, 0).y)))
            })
            k.back(k.rr(8), 8, 28, 84, 24)
            k.front(k.rr(10), 14, 46, 72, 46)
            k.bar(45, 28, 10, 64, r: 0, opacity: 0.75)
        case .insurance:
            k.back(Circle(), 9, 9, 82, 82)
            k.symbol("umbrella.fill", 50, 9, 9, 82, 82)
        case .vehicle:
            k.back(UPath.poly([(0.2, 0), (0.8, 0), (1, 1), (0, 1)]), 19, 15, 62, 34)
            k.back(k.rr(4), 16, 68, 15, 22)
            k.back(k.rr(4), 69, 68, 15, 22)
            k.front(k.rr(14), 8, 42, 84, 38)
            k.dot(24, 59, 12)
            k.dot(76, 59, 12)
            if k.detailed { k.bar(38, 62, 24, 6) }
        case .accessCode:
            k.back(k.rr(14), 26, 7, 58, 80)
            k.front(k.rr(14), 16, 13, 60, 81)
            ForEach(0..<9, id: \.self) { i in
                k.dot(30 + CGFloat(i % 3) * 16, 33 + CGFloat(i / 3) * 20, 10)
            }
        case .secureNote:
            k.sheet
            k.symbol("lock.fill", 32, 14, 28, 64, 62)
        case .document:
            k.sheet
            ForEach(0..<3, id: \.self) { i in k.bar(26, 46 + CGFloat(i) * 14, i == 2 ? 26 : 40, 6) }
        case .softwareLicense:
            k.back(k.rr(14), 11, 8, 78, 60)
            k.front(k.rr(14), 6, 17, 82, 66)
            if k.detailed { ForEach(0..<3, id: \.self) { i in k.dot(18 + CGFloat(i) * 11, 28, 6) } }
            k.symbol("seal.fill", 46, 48, 44, 50, 50, tone: Pal.indigo)
            k.symbol("checkmark", 20, 48, 44, 50, 50)
        }
    }

    /// A keyhole in front of a disc, or the login's first letter on a tile.
    @ViewBuilder static func login(_ k: ArtKit, _ monogram: String?) -> some View {
        if let monogram {
            k.back(k.rr(24), 8, 8, 84, 84)
            Text(verbatim: monogram)
                .font(.system(size: k.s(48), weight: .bold, design: .rounded))
                .foregroundStyle(Pal.frost.c)
                .at(k, 8, 8, 84, 84)
        } else {
            k.back(Circle(), 8, 6, 84, 84)
            k.front(
                UPath { p, m in
                    p.addArc(center: m(0.5, 0.32), radius: m(0.45, 0).x - m(0, 0).x, startAngle: .degrees(125), endAngle: .degrees(55), clockwise: false)
                    p.addLine(to: m(1, 1))
                    p.addLine(to: m(0, 1))
                    p.closeSubpath()
                }, 27, 24, 46, 70)
        }
    }

    @ViewBuilder static func bank(_ k: ArtKit) -> some View {
        k.back(k.rr(4), 18, 40, 64, 46)
        ForEach(0..<3, id: \.self) { i in k.front(k.rr(5), 18 + CGFloat(i) * 25, 42, 14, 38) }
        k.front(k.rr(6), 7, 79, 86, 13)
        k.front(UPath.poly([(0.5, 0), (1, 0.82), (0.97, 1), (0.03, 1), (0, 0.82)]), 7, 8, 86, 33)
    }

    @ViewBuilder static func identity(_ k: ArtKit) -> some View {
        k.back(Circle(), 7, 5, 86, 86)
        k.front(shoulders, 20, 58, 60, 36)
        k.front(Circle(), 32, 20, 36, 36)
    }

    @ViewBuilder static func person(_ k: ArtKit, x: CGFloat, y: CGFloat, size: CGFloat) -> some View {
        k.dot(x + size / 2, y + size * 0.28, size * 0.5)
        shoulders.fill(Pal.frost.c.opacity(0.92)).at(k, x, y + size * 0.6, size, size * 0.46)
    }

    /// Shoulders of a bust: round on top, soft corners below.
    static let shoulders = UPath { p, m in
        p.move(to: m(0, 0.86))
        p.addCurve(to: m(0.5, 0), control1: m(0, 0.36), control2: m(0.2, 0))
        p.addCurve(to: m(1, 0.86), control1: m(0.8, 0), control2: m(1, 0.36))
        p.addQuadCurve(to: m(0.9, 1), control: m(1, 1))
        p.addLine(to: m(0.1, 1))
        p.addQuadCurve(to: m(0, 0.86), control: m(0, 1))
        p.closeSubpath()
    }
}

#Preview("CategoryArtwork") {
    LazyVGrid(columns: Array(repeating: GridItem(.fixed(72)), count: 7), spacing: 12) {
        ForEach(ItemCategory.all) { c in
            CategoryArtwork(type: c.type, size: 64)
        }
    }
    .padding()
}
