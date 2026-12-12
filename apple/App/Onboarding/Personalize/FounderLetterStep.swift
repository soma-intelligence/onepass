#if os(iOS)
import CoreText
import DesignKit
import SwiftUI
import UIKit
import VaultKit

/// The founder letter: a sealed envelope drops in ("Pour Camille", a wax seal with the Lattice).
/// A tap pops the seal, opens the flap and lets the envelope fall away; the letter rises, dated
/// "Palo Alto", and writes itself line by line, quoting the answers and the plan, with a P.S. from
/// the answers. The signature is drawn last (its outline traced, then filled, then underlined).
/// Tapping the letter finishes the writing at once; Reduce Motion shows it at once. Its two
/// buttons ("Ouvrir Cléon", "Répondre à Quentin") are the bottom bar's, once it is signed.
struct FounderLetterStep: View {
    @Bindable var model: OnboardingModel
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private enum Stage { case sealed, opening, letter }
    @State private var stage: Stage = .sealed
    @State private var envelopeIn = false
    @State private var sealGone = false
    @State private var flapOpen = false
    @State private var envelopeGone = false
    @State private var letterIn = false
    @State private var shownLines = 0
    @State private var instant = false
    @State private var signatureTrace: CGFloat = 0
    @State private var signatureFill = false
    @State private var underline: CGFloat = 0
    @State private var opened = 0

    static let ink = Color(red: 0.137, green: 0.129, blue: 0.373)
    static let paper = Color(red: 0.984, green: 0.969, blue: 0.933)
    static let handFont = "Noteworthy-Light"
    static let handSize: CGFloat = 16

    var body: some View {
        Group {
            switch stage {
            case .sealed, .opening:
                envelope
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .frame(minHeight: 420)
            case .letter:
                letter
                    .padding(.top, 22)
            }
        }
        .sensoryFeedback(.impact(weight: .medium), trigger: opened)
        .sensoryFeedback(.success, trigger: model.personal.letterDone) { _, done in done }
        .onAppear {
            if reduceMotion {
                envelopeIn = true
            } else {
                withAnimation(PersonalLook.bouncy.delay(0.12)) { envelopeIn = true }
            }
        }
    }

    // MARK: Envelope

    private var envelope: some View {
        Button(action: open) {
            ZStack {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(Color(red: 0.937, green: 0.898, blue: 0.812))
                    .overlay(PaperGrain().clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous)))
                    .shadow(color: Color(red: 0.27, green: 0.2, blue: 0.04).opacity(0.3), radius: 22, y: 24)
                EnvelopeFront()
                    .fill(Color(red: 0.965, green: 0.933, blue: 0.859))
                    .overlay(PaperGrain().clipShape(EnvelopeFront()))
                Text("onboarding.v2.letter.to \(name)")
                    .font(.custom(Self.handFont, size: 24))
                    .foregroundStyle(Self.ink)
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottomLeading)
                    .padding(.leading, 26)
                    .padding(.bottom, 20)
                EnvelopeFlap()
                    .fill(Color(red: 0.918, green: 0.875, blue: 0.776))
                    .frame(height: 220 * 0.66)
                    .frame(maxHeight: .infinity, alignment: .top)
                    .rotation3DEffect(.degrees(flapOpen ? 180 : 0), axis: (x: 1, y: 0, z: 0), anchor: .top, perspective: 0.6)
                    .opacity(flapOpen ? 0.6 : 1)
                WaxSeal()
                    .scaleEffect(sealGone ? 1.3 : 1)
                    .rotationEffect(.degrees(sealGone ? -12 : 0))
                    .opacity(sealGone ? 0 : 1)
                    .position(x: 165, y: 220 * 0.66)
            }
            .frame(width: 330, height: 220)
        }
        .buttonStyle(PressableButtonStyle(scale: 0.98))
        .offset(y: envelopeGone ? 140 : (envelopeIn || reduceMotion ? 0 : -60))
        .rotationEffect(.degrees(envelopeIn || reduceMotion ? 0 : -5))
        .scaleEffect(envelopeGone ? 0.9 : (envelopeIn || reduceMotion ? 1 : 0.92))
        .opacity(envelopeGone ? 0 : (envelopeIn ? 1 : 0))
        .disabled(stage != .sealed)
        .accessibilityLabel(Text("onboarding.v2.letter.openLabel"))
        .accessibilityIdentifier("onboarding.v2.letter.envelope")
    }

    private var name: String {
        let first = model.personal.answers.firstName
        return first.isEmpty ? String(localized: "onboarding.v2.you") : first
    }

    private func open() {
        guard stage == .sealed else { return }
        opened &+= 1
        if reduceMotion {
            stage = .letter
            letterIn = true
            instant = true
            shownLines = paragraphs.flatMap { $0 }.count
            finishSignature(animated: false)
            return
        }
        stage = .opening
        Task { @MainActor in
            withAnimation(PersonalLook.snappy) { sealGone = true }
            try? await Task.sleep(for: .milliseconds(160))
            withAnimation(.smooth(duration: 0.65)) { flapOpen = true }
            try? await Task.sleep(for: .milliseconds(520))
            withAnimation(.smooth(duration: 0.42)) { envelopeGone = true }
            try? await Task.sleep(for: .milliseconds(420))
            stage = .letter
            withAnimation(.spring(duration: 0.5, bounce: 0.08)) { letterIn = true }
            try? await Task.sleep(for: .milliseconds(380))
            await write()
        }
    }

    // MARK: Letter

    @State private var lineWidth: CGFloat = 0

    /// The letter's paragraphs broken into lines at the paper's width (each line writes itself).
    private var paragraphs: [[String]] {
        guard lineWidth > 0, let font = UIFont(name: Self.handFont, size: Self.handSize) else {
            return FounderLetter.paragraphs(model: model).map { [$0] }
        }
        return FounderLetter.paragraphs(model: model).map { HandLines.split($0, font: font, width: lineWidth) }
    }

    private var letter: some View {
        var flat: [(text: String, gap: Bool)] = []
        for (p, paragraph) in paragraphs.enumerated() {
            for (l, line) in paragraph.enumerated() { flat.append((line, p > 0 && l == 0)) }
        }
        return VStack(alignment: .leading, spacing: 0) {
            Text(FounderLetter.dateLine())
                .font(.custom(Self.handFont, size: 15))
                .foregroundStyle(Color(red: 0.431, green: 0.42, blue: 0.588))
                .frame(maxWidth: .infinity, alignment: .trailing)
                .padding(.bottom, 10)
            ForEach(Array(flat.enumerated()), id: \.offset) { n, line in
                if line.gap { Color.clear.frame(height: 10) }
                HandLine(text: line.text, shown: n < shownLines, instant: instant)
            }
            signature
                .padding(.top, 4)
        }
        .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 22)
        .padding(.top, 20)
        .padding(.bottom, 14)
        .background {
            RoundedRectangle(cornerRadius: 4, style: .continuous)
                .fill(Self.paper)
                .overlay(PaperGrain().clipShape(RoundedRectangle(cornerRadius: 4, style: .continuous)))
                .shadow(color: Color(red: 0.27, green: 0.2, blue: 0.04).opacity(0.22), radius: 22, y: 20)
        }
        .background {
            GeometryReader { proxy in
                Color.clear
                    .onAppear { lineWidth = proxy.size.width - 44 - 4 }
                    .onChange(of: proxy.size.width) { _, w in lineWidth = w - 44 - 4 }
            }
        }
        .foregroundStyle(Self.ink)
        .offset(y: letterIn || reduceMotion ? 0 : 80)
        .scaleEffect(letterIn || reduceMotion ? 1 : 0.94)
        .rotationEffect(.degrees(letterIn || reduceMotion ? 0 : -1.5))
        .opacity(letterIn ? 1 : 0)
        .contentShape(Rectangle())
        .onTapGesture { finishWritingNow() }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(FounderLetter.paragraphs(model: model).joined(separator: "\n") + "\nQuentin"))
        .accessibilityIdentifier("onboarding.v2.letter")
    }

    private var signature: some View {
        ZStack(alignment: .topLeading) {
            SignatureShape(text: "Quentin")
                .trim(from: 0, to: signatureTrace)
                .stroke(Self.ink, lineWidth: 0.8)
            SignatureShape(text: "Quentin")
                .fill(Self.ink)
                .opacity(signatureFill ? 1 : 0)
            UnderlineShape()
                .trim(from: 0, to: underline)
                .stroke(Self.ink, style: StrokeStyle(lineWidth: 1.6, lineCap: .round))
                .frame(width: 190, height: 20)
                .offset(y: 46)
        }
        .frame(width: 200, height: 64, alignment: .topLeading)
        .accessibilityHidden(true)
    }

    private func write() async {
        let all = paragraphs.flatMap { $0 }
        for line in all {
            guard !instant, stage == .letter else { break }
            shownLines += 1
            let duration = max(0.26, min(1.0, Double(line.count) * 0.024))
            try? await Task.sleep(for: .seconds(duration * 0.92))
        }
        guard !instant else { return }
        await sign()
    }

    private func sign() async {
        withAnimation(.timingCurve(0.45, 0.05, 0.4, 1, duration: 1.3)) { signatureTrace = 1 }
        try? await Task.sleep(for: .milliseconds(900))
        withAnimation(.easeOut(duration: 0.5)) { signatureFill = true }
        try? await Task.sleep(for: .milliseconds(250))
        withAnimation(.easeOut(duration: 0.65)) { underline = 1 }
        try? await Task.sleep(for: .milliseconds(500))
        withAnimation(PersonalLook.smooth) { model.personal.letterDone = true }
    }

    private func finishWritingNow() {
        guard !model.personal.letterDone, !instant else { return }
        instant = true
        shownLines = paragraphs.flatMap { $0 }.count
        finishSignature(animated: true)
    }

    private func finishSignature(animated: Bool) {
        if animated {
            Task { await sign() }
        } else {
            signatureTrace = 1
            signatureFill = true
            underline = 1
            model.personal.letterDone = true
        }
    }
}

/// One handwritten line, revealed left to right like a pen.
private struct HandLine: View {
    let text: String
    let shown: Bool
    let instant: Bool
    @State private var progress: CGFloat = 0

    var body: some View {
        Text(verbatim: text)
            .font(.custom(FounderLetterStep.handFont, size: FounderLetterStep.handSize))
            .lineLimit(1)
            .fixedSize()
            .frame(height: 23)
            .mask(alignment: .leading) {
                GeometryReader { proxy in
                    Rectangle().frame(width: proxy.size.width * progress + 6)
                        .offset(x: -3)
                }
            }
            // The line keeps its own width without widening the letter (no layout feedback).
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)
            .onAppear { update() }
            .onChange(of: shown) { update() }
            .onChange(of: instant) { update() }
    }

    private func update() {
        guard shown else { return }
        if instant {
            progress = 1
        } else {
            let duration = max(0.26, min(1.0, Double(text.count) * 0.024))
            withAnimation(.timingCurve(0.35, 0.1, 0.55, 1, duration: duration)) { progress = 1 }
        }
    }
}

/// The letter's text from the answers and the plan.
// DRAFT: Quentin rewrites this text
enum FounderLetter {
    @MainActor static func paragraphs(model: OnboardingModel) -> [String] {
        let answers = model.personal.answers
        let plan = model.personal.plan
        var out: [String] = []
        let first = answers.firstName
        out.append(first.isEmpty
            ? String(localized: "onboarding.v2.letter.hello")
            : String(localized: "onboarding.v2.letter.greeting \(first)"))
        let sources = answers.sources.prefix(2).map(sourcePhrase)
        let list = ListFormatter.localizedString(byJoining: Array(sources))
        if let goal = answers.goals.first {
            out.append(sources.isEmpty
                ? String(localized: "onboarding.v2.letter.goalOnly \(goalPhrase(goal))")
                : String(localized: "onboarding.v2.letter.sourcesAndGoal \(list) \(goalPhrase(goal))"))
        } else if !sources.isEmpty {
            out.append(String(localized: "onboarding.v2.letter.sourcesOnly \(list)"))
        }
        if let plan, let from = plan.from, let to = plan.to {
            var line = String(localized: "onboarding.v2.letter.plan \(from) \(to)")
            if plan.leaksFound > 0 { line += " " + String(localized: "onboarding.v2.letter.leaksFirst \(plan.leaksFound)") }
            out.append(line)
        } else {
            out.append(String(localized: "onboarding.v2.letter.planImport"))
        }
        out.append(String(localized: "onboarding.v2.letter.why"))
        switch plan?.postscript(for: answers) ?? .fallback {
        case .reuseSurprise: out.append(String(localized: "onboarding.v2.letter.psReuse \(plan?.reusedFound ?? 0)"))
        case .travel: out.append(String(localized: "onboarding.v2.letter.psTravel"))
        case .family: out.append(String(localized: "onboarding.v2.letter.psFamily"))
        case .fallback: out.append(String(localized: "onboarding.v2.letter.psFallback"))
        }
        return out
    }

    static func dateLine(_ date: Date = Date()) -> String {
        String(localized: "onboarding.v2.letter.place \(date.formatted(.dateTime.day().month(.wide).year()))")
    }

    private static func sourcePhrase(_ source: OnboardingAnswers.Source) -> String {
        switch source {
        case .apple: String(localized: "onboarding.v2.letter.src.apple")
        case .manager: String(localized: "onboarding.v2.letter.src.manager")
        case .browser: String(localized: "onboarding.v2.letter.src.browser")
        case .head: String(localized: "onboarding.v2.letter.src.head")
        case .paper: String(localized: "onboarding.v2.letter.src.paper")
        }
    }

    private static func goalPhrase(_ goal: OnboardingAnswers.Goal) -> String {
        switch goal {
        case .remember: String(localized: "onboarding.v2.letter.goal.remember")
        case .exposed: String(localized: "onboarding.v2.letter.goal.exposed")
        case .codes: String(localized: "onboarding.v2.letter.goal.codes")
        case .share: String(localized: "onboarding.v2.letter.goal.share")
        case .travel: String(localized: "onboarding.v2.letter.goal.travel")
        }
    }

    /// The reply opens Mail to Quentin; it carries no data of the person.
    static let replyURL = URL(string: "mailto:quentin@somalabs.me?subject=Cl%C3%A9on")!
}

/// Breaks a paragraph into the lines it takes at a width (Core Text, the letter's font).
enum HandLines {
    static func split(_ text: String, font: UIFont, width: CGFloat) -> [String] {
        let attributed = NSAttributedString(string: text, attributes: [.font: font])
        let setter = CTFramesetterCreateWithAttributedString(attributed)
        let path = CGPath(rect: CGRect(x: 0, y: 0, width: max(width, 40), height: 10_000), transform: nil)
        let frame = CTFramesetterCreateFrame(setter, CFRange(location: 0, length: 0), path, nil)
        guard let lines = CTFrameGetLines(frame) as? [CTLine] else { return [text] }
        let ns = text as NSString
        return lines.map { line in
            let range = CTLineGetStringRange(line)
            return ns.substring(with: NSRange(location: range.location, length: range.length))
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }
        .filter { !$0.isEmpty }
    }
}

/// The signature as a path: the outlines of the name in a script face, so it can be traced with a
/// trim before it fills. A recorded stroke of Quentin's hand can replace it later.
private struct SignatureShape: Shape {
    let text: String

    func path(in rect: CGRect) -> Path {
        let font = CTFontCreateWithName(("SnellRoundhand-Bold" as CFString), 44, nil)
        let attributed = NSAttributedString(string: text, attributes: [.font: font])
        let line = CTLineCreateWithAttributedString(attributed)
        let combined = CGMutablePath()
        guard let runs = CTLineGetGlyphRuns(line) as? [CTRun] else { return Path() }
        for run in runs {
            let count = CTRunGetGlyphCount(run)
            var glyphs = [CGGlyph](repeating: 0, count: count)
            var positions = [CGPoint](repeating: .zero, count: count)
            CTRunGetGlyphs(run, CFRange(location: 0, length: count), &glyphs)
            CTRunGetPositions(run, CFRange(location: 0, length: count), &positions)
            for (glyph, position) in zip(glyphs, positions) {
                guard let outline = CTFontCreatePathForGlyph(font, glyph, nil) else { continue }
                let move = CGAffineTransform(translationX: position.x, y: position.y)
                combined.addPath(outline, transform: move)
            }
        }
        // Core Text draws upward: flip, and sit the baseline 44 pt down.
        let flip = CGAffineTransform(a: 1, b: 0, c: 0, d: -1, tx: rect.minX, ty: rect.minY + 44)
        return Path(combined).applying(flip)
    }
}

/// The underline of the signature (`M4 12 C 40 4, 80 18, 120 9 S 170 6, 186 10` on 190 x 20).
private struct UnderlineShape: Shape {
    func path(in rect: CGRect) -> Path {
        let sx = rect.width / 190, sy = rect.height / 20
        func p(_ x: CGFloat, _ y: CGFloat) -> CGPoint { CGPoint(x: rect.minX + x * sx, y: rect.minY + y * sy) }
        var path = Path()
        path.move(to: p(4, 12))
        path.addCurve(to: p(120, 9), control1: p(40, 4), control2: p(80, 18))
        path.addCurve(to: p(186, 10), control1: p(160, 0), control2: p(170, 6))
        return path
    }
}

private struct EnvelopeFront: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.move(to: CGPoint(x: rect.minX, y: rect.minY + rect.height * 0.3))
        path.addLine(to: CGPoint(x: rect.midX, y: rect.minY + rect.height * 0.68))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.minY + rect.height * 0.3))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY - 12))
        path.addQuadCurve(to: CGPoint(x: rect.maxX - 12, y: rect.maxY), control: CGPoint(x: rect.maxX, y: rect.maxY))
        path.addLine(to: CGPoint(x: rect.minX + 12, y: rect.maxY))
        path.addQuadCurve(to: CGPoint(x: rect.minX, y: rect.maxY - 12), control: CGPoint(x: rect.minX, y: rect.maxY))
        path.closeSubpath()
        return path
    }
}

private struct EnvelopeFlap: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.move(to: CGPoint(x: rect.minX + 6, y: rect.minY))
        path.addLine(to: CGPoint(x: rect.maxX - 6, y: rect.minY))
        path.addLine(to: CGPoint(x: rect.midX, y: rect.maxY))
        path.closeSubpath()
        return path
    }
}

/// The wax seal: an indigo disc with the Lattice pressed in.
private struct WaxSeal: View {
    var body: some View {
        Circle()
            .fill(RadialGradient(
                colors: [Color(red: 0.612, green: 0.604, blue: 0.969), Theme.accent, Color(red: 0.22, green: 0.212, blue: 0.624)],
                center: UnitPoint(x: 0.34, y: 0.3), startRadius: 1, endRadius: 40))
            .frame(width: 60, height: 60)
            .overlay {
                ZStack {
                    AppGlyph.Lattice.Dots().fill(Color.white.opacity(0.55))
                    AppGlyph.Lattice.Bar().fill(Color.white)
                }
                .frame(width: 30, height: 30)
            }
            .shadow(color: Color(red: 0.157, green: 0.118, blue: 0.47).opacity(0.45), radius: 5, y: 4)
    }
}

/// A faint paper grain, the same on every draw (seeded).
private struct PaperGrain: View {
    var body: some View {
        Canvas { context, size in
            var seed: UInt64 = 0x9E37_79B9_7F4A_7C15
            func next() -> CGFloat {
                seed = seed &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
                return CGFloat(seed >> 33) / CGFloat(UInt32.max >> 1)
            }
            let count = Int(size.width * size.height / 40)
            for _ in 0..<count {
                let rect = CGRect(x: next() * size.width, y: next() * size.height, width: 1, height: 1)
                context.fill(Path(rect), with: .color(Color(red: 0.42, green: 0.34, blue: 0.2).opacity(0.06 + next() * 0.06)))
            }
        }
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}
#endif
