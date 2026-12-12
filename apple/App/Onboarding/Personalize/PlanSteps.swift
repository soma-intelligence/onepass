#if os(iOS)
import DesignKit
import GlanceKit
import SwiftUI
import UIKit
import VaultKit
import WidgetKit

/// The namespace the v2 steps share for their matched elements (the score flies from the wow's
/// ring to the plan's "Aujourd'hui").
private struct OnboardingNamespaceKey: EnvironmentKey {
    static let defaultValue: Namespace.ID? = nil
}

extension EnvironmentValues {
    var onboardingNamespace: Namespace.ID? {
        get { self[OnboardingNamespaceKey.self] }
        set { self[OnboardingNamespaceKey.self] = newValue }
    }
}

private struct MatchedScore: ViewModifier {
    @Environment(\.onboardingNamespace) private var namespace

    func body(content: Content) -> some View {
        if let namespace {
            content.matchedGeometryEffect(id: "onboarding.score", in: namespace)
        } else {
            content
        }
    }
}

extension View {
    fileprivate func matchedScore() -> some View { modifier(MatchedScore()) }
}

// MARK: - Wow

/// Watchtower on what was just imported: the ring spins while the items are counted, then fills to
/// the score in its color, the headline rolls to "À vérifier" and the four counts land, leaks first
/// when that is what matters to the person.
struct WowStep: View {
    @Bindable var model: OnboardingModel
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var scanned = 0
    @State private var shownScore = 0
    @State private var revealed = false
    @State private var spin = false

    private var findings: OnboardingFindings? { model.personal.findings }
    private var ready: Bool { model.wowReady && findings != nil }

    var body: some View {
        VStack(spacing: 0) {
            Text(headline)
                .font(.system(size: 44, weight: .bold))
                .tracking(-1.6)
                .contentTransition(.numericText())
                .multilineTextAlignment(.center)
                .frame(maxWidth: .infinity)
                .padding(.top, 12)
                .accessibilityAddTraits(.isHeader)
                .accessibilityIdentifier("onboarding.v2.wow.headline")
            ring
                .padding(.top, 22)
            stats
                .padding(.top, 22)
            if case .failed(let message) = model.watchtower.phase {
                Text(message)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .padding(.top, 12)
            }
        }
        .animation(PersonalLook.bouncy, value: revealed)
        .task {
            model.startWow()
            await countScanned()
        }
        .onChange(of: model.watchtower.report) { model.wowFindingsChanged() }
        .onChange(of: ready) { _, ready in if ready { reveal() } }
        .onChange(of: findings?.score) { _, score in
            guard revealed, let score else { return }
            withAnimation(PersonalLook.bouncy) { shownScore = score }
        }
        .sensoryFeedback(.warning, trigger: revealed) { _, shown in shown && (findings?.score ?? 100) < 80 }
        .sensoryFeedback(.success, trigger: revealed) { _, shown in shown && (findings?.score ?? 100) >= 80 }
    }

    private var headline: LocalizedStringKey {
        guard revealed, let score = findings?.score else { return "onboarding.v2.wow.checking" }
        switch score {
        case 80...: return "onboarding.v2.wow.allGood"
        case 60..<80: return "onboarding.v2.wow.almost"
        default: return "onboarding.v2.wow.toCheck"
        }
    }

    private var ring: some View {
        let score = shownScore
        let tint = revealed ? PersonalLook.gauge(findings?.score ?? 100) : PersonalLook.accent
        return ZStack {
            Circle().stroke(Color.primary.opacity(0.07), lineWidth: 18)
            Circle()
                .trim(from: 0, to: revealed ? CGFloat(score) / 100 : 0.18)
                .stroke(tint, style: StrokeStyle(lineWidth: 18, lineCap: .round))
                .rotationEffect(.degrees(-90 + (spin && !revealed ? 360 : 0)))
                .animation(revealed ? .smooth(duration: 1.2) : .linear(duration: 1.1).repeatForever(autoreverses: false), value: spin)
                .animation(.smooth(duration: 1.2), value: revealed)
                .animation(.smooth(duration: 1.2), value: score)
            VStack(spacing: 4) {
                Text(revealed ? score : scanned, format: .number)
                    .font(.system(size: 64, weight: .bold))
                    .tracking(-2)
                    .monospacedDigit()
                    .contentTransition(.numericText(value: Double(revealed ? score : scanned)))
                    .matchedScore()
                    .accessibilityIdentifier("onboarding.v2.wow.score")
                Text(revealed ? "onboarding.v2.wow.score" : "onboarding.v2.wow.checked")
                    .font(.system(size: 15, weight: .medium))
                    .foregroundStyle(.secondary)
                    .contentTransition(.opacity)
            }
        }
        .frame(width: 176, height: 176)
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
        .onAppear { if !reduceMotion { spin = true } }
    }

    private struct Stat: Identifiable {
        let id: String
        let label: LocalizedStringKey
        let value: Int
        let color: Color
    }

    private var statList: [Stat] {
        guard let f = findings else { return [] }
        var list = [
            Stat(id: "leaks", label: "onboarding.v2.wow.leaks", value: f.leaks, color: PersonalLook.gauge(0)),
            Stat(id: "reused", label: "onboarding.v2.wow.reused", value: f.reused, color: PersonalLook.gauge(50)),
            Stat(id: "weak", label: "onboarding.v2.wow.weak", value: f.weak, color: Theme.RX.Palette.warning.color),
            Stat(id: "twoFactor", label: "onboarding.v2.wow.twoFactor", value: f.twoFactor, color: PersonalLook.accent),
        ]
        // "Surveiller les fuites" not chosen: the reused passwords lead.
        if !model.personal.answers.goals.contains(.exposed) { list.swapAt(0, 1) }
        return list
    }

    private var stats: some View {
        LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
            ForEach(Array(statList.enumerated()), id: \.element.id) { index, stat in
                VStack(alignment: .leading, spacing: 2) {
                    Text(revealed ? stat.value : 0, format: .number)
                        .font(.system(size: 30, weight: .bold))
                        .tracking(-0.8)
                        .monospacedDigit()
                        .foregroundStyle(stat.color)
                        .contentTransition(.numericText(value: Double(revealed ? stat.value : 0)))
                    Text(stat.label)
                        .font(.system(size: 15, weight: .medium))
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 16)
                .padding(.vertical, 14)
                .background(PersonalLook.card, in: RoundedRectangle(cornerRadius: PersonalLook.tile, style: .continuous))
                .opacity(revealed ? 1 : 0)
                .offset(y: revealed || reduceMotion ? 0 : 16)
                .scaleEffect(revealed || reduceMotion ? 1 : 0.94)
                .animation(reduceMotion ? .easeOut(duration: 0.2) : PersonalLook.bouncy.delay(0.25 + Double(index) * 0.08), value: revealed)
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("onboarding.v2.wow.\(stat.id)")
            }
        }
    }

    /// The items counted while the analysis runs (the count of the import, rolling).
    private func countScanned() async {
        let total = model.personal.itemCount
        guard !reduceMotion, total > 0 else {
            scanned = total
            return
        }
        let frames = 30
        for frame in 1...frames {
            guard !revealed else { return }
            let k = Double(frame) / Double(frames)
            withAnimation(.snappy(duration: 0.12)) { scanned = Int((1 - pow(1 - k, 3)) * Double(total)) }
            try? await Task.sleep(for: .milliseconds(50))
        }
        if ready { reveal() }
    }

    private func reveal() {
        guard !revealed, scanned >= model.personal.itemCount || reduceMotion else { return }
        model.wowFindingsChanged()
        withAnimation(PersonalLook.bouncy) {
            revealed = true
        }
        withAnimation(.smooth(duration: 1.2)) { shownScore = findings?.score ?? 0 }
    }
}

// MARK: - Plan

/// The plan for the "Ton plan" widget: localized step titles, symbols and tints, the done count.
/// Written when the plan is built and on each tick of the Accueil card; never in the demo or under
/// test isolation (like the codes snapshot).
@MainActor
enum PlanGlance {
    static func publish(_ plan: OnboardingPlan) {
        #if DEBUG
        guard !DemoData.requested, !TestIsolation.isActive else { return }
        #endif
        guard let store = GlanceInsightsStore.shared() else { return }
        let steps = plan.steps.map { step in
            GlancePlan.Step(
                id: step.id, title: PlanStepText.string(step), symbol: PlanStepText.symbol(step.kind),
                tint: tint(PlanStepText.color(step.kind)))
        }
        // Done steps first, so `done` counts the start of the list.
        let ordered = steps.filter { plan.done.contains($0.id) } + steps.filter { !plan.done.contains($0.id) }
        do {
            try store.update { $0.plan = GlancePlan(steps: ordered, done: plan.done.count) }
            WidgetCenter.shared.reloadTimelines(ofKind: "me.somalabs.onepass.widget.plan")
        } catch {
            // The widget keeps the previous plan; the next change writes again.
        }
    }

    private static func tint(_ color: Color) -> GlanceTint {
        var r: CGFloat = 0, g: CGFloat = 0, b: CGFloat = 0, a: CGFloat = 0
        UIColor(color).getRed(&r, green: &g, blue: &b, alpha: &a)
        return GlanceTint(red: Double(r), green: Double(g), blue: Double(b))
    }
}

/// Words, symbol and color of a plan step (also the plan card of Accueil).
enum PlanStepText {
    static func label(_ step: OnboardingPlan.Step) -> Text {
        switch step.kind {
        case .leaks: Text("onboarding.v2.plan.leaks \(step.count)")
        case .reused: Text("onboarding.v2.plan.reused \(step.count)")
        case .weak: Text("onboarding.v2.plan.weak \(step.count)")
        case .twoFactor: Text("onboarding.v2.plan.twoFactor \(step.count)")
        case .importItems: Text("onboarding.v2.plan.import")
        case .autofill: Text("onboarding.v2.plan.autofill")
        case .mac: Text("onboarding.v2.plan.mac")
        case .watch: Text("onboarding.v2.plan.watch")
        case .family: Text("onboarding.v2.plan.family")
        case .couple: Text("onboarding.v2.plan.couple")
        case .team: Text("onboarding.v2.plan.team")
        case .travel: Text("onboarding.v2.plan.travel")
        }
    }

    static func string(_ step: OnboardingPlan.Step) -> String {
        switch step.kind {
        case .leaks: String(localized: "onboarding.v2.plan.leaks \(step.count)")
        case .reused: String(localized: "onboarding.v2.plan.reused \(step.count)")
        case .weak: String(localized: "onboarding.v2.plan.weak \(step.count)")
        case .twoFactor: String(localized: "onboarding.v2.plan.twoFactor \(step.count)")
        case .importItems: String(localized: "onboarding.v2.plan.import")
        case .autofill: String(localized: "onboarding.v2.plan.autofill")
        case .mac: String(localized: "onboarding.v2.plan.mac")
        case .watch: String(localized: "onboarding.v2.plan.watch")
        case .family: String(localized: "onboarding.v2.plan.family")
        case .couple: String(localized: "onboarding.v2.plan.couple")
        case .team: String(localized: "onboarding.v2.plan.team")
        case .travel: String(localized: "onboarding.v2.plan.travel")
        }
    }

    static func symbol(_ kind: OnboardingPlan.Kind) -> String {
        switch kind {
        case .leaks: "shield.fill"
        case .reused: "key.fill"
        case .weak: "bolt.fill"
        case .twoFactor: "clock.fill"
        case .importItems: "square.and.arrow.down.fill"
        case .autofill: "bolt.fill"
        case .mac: "laptopcomputer"
        case .watch: "applewatch"
        case .family: "house.fill"
        case .couple: "person.2.fill"
        case .team: "briefcase.fill"
        case .travel: "airplane"
        }
    }

    static func color(_ kind: OnboardingPlan.Kind) -> Color {
        typealias Hue = Theme.RX.Hue
        switch kind {
        case .leaks: return PersonalLook.gauge(0)
        case .reused: return PersonalLook.gauge(50)
        case .weak: return Theme.RX.Palette.warning.color
        case .twoFactor: return Hue.blue
        case .importItems: return Theme.accent
        case .autofill: return Hue.violet
        case .mac, .watch: return Hue.slate
        case .family: return Hue.orange
        case .couple: return Hue.pink
        case .team: return Hue.indigo
        case .travel: return Hue.teal
        }
    }
}

/// "Ton plan, Camille": the answers echoed as chips, the score going from today's to the one in
/// 7 days on a drawn line, and up to four steps; the ones that raise the score show their points.
struct PlanStep: View {
    @Bindable var model: OnboardingModel
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var drawn: CGFloat = 0
    @State private var target = 0
    @State private var dot = false

    private var plan: OnboardingPlan? { model.personal.plan }
    private var answers: OnboardingAnswers { model.personal.answers }

    var body: some View {
        PersonalTitle(Text("onboarding.v2.plan.title \(answers.firstName.isEmpty ? String(localized: "onboarding.v2.you") : answers.firstName)"))
            .accessibilityIdentifier("onboarding.v2.plan.title")
        VStack(alignment: .leading, spacing: 8) {
            Label {
                Text("onboarding.v2.plan.builtWith \(answers.answerCount)")
            } icon: {
                Image(systemName: "sparkles").foregroundStyle(PersonalLook.accent)
            }
            .font(.footnote.weight(.semibold))
            .foregroundStyle(.secondary)
            .personalEntrance(1)
            PersonalChips(chips: chips, name: answers.firstName)
        }
        if let plan, let from = plan.from, let to = plan.to {
            projection(from: from, to: to)
                .personalEntrance(2)
        }
        VStack(spacing: 8) {
            ForEach(Array((plan?.steps ?? []).prefix(4).enumerated()), id: \.element.id) { index, step in
                HStack(spacing: 12) {
                    PersonalTile(symbol: PlanStepText.symbol(step.kind), color: PlanStepText.color(step.kind))
                    PlanStepText.label(step)
                        .font(.system(size: 16, weight: .medium))
                        .tracking(-0.2)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    if step.points > 0 {
                        Text(verbatim: "+\(step.points)")
                            .font(.footnote.weight(.bold))
                            .foregroundStyle(PersonalLook.positive)
                            .monospacedDigit()
                    } else {
                        Text("onboarding.v2.plan.minutes \(step.minutes)")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
                .background(PersonalLook.card, in: RoundedRectangle(cornerRadius: PersonalLook.tile, style: .continuous))
                .accessibilityElement(children: .combine)
                .personalEntrance(index + 3)
            }
        }
        .onAppear { model.personal.buildPlan() }
    }

    private var chips: [Text] {
        // Keys built as plain strings (a literal with an interpolation would become a format key).
        var names: [String] = []
        names += answers.sources.map { "onboarding.v2.source." + $0.rawValue }
        names += answers.goals.map { "onboarding.v2.goal." + $0.rawValue }
        if let reuse = answers.reuse { names.append("onboarding.v2.reuse." + reuse.rawValue) }
        names += answers.devices.map { "onboarding.v2.device." + $0.rawValue }
        names += answers.people.map { "onboarding.v2.people." + $0.rawValue }
        let keys = names.map { LocalizedStringKey($0) }
        var texts = keys.prefix(6).map { Text($0) }
        if keys.count > 6 { texts.append(Text(verbatim: "+\(keys.count - 6)")) }
        return texts
    }

    private func projection(from: Int, to: Int) -> some View {
        ZStack {
            PlanRing(from: from, segments: segments, drawn: drawn, dot: dot)
                .frame(width: 168, height: 168)
            VStack(spacing: 2) {
                Text(from, format: .number)
                    .font(.system(size: 44, weight: .bold))
                    .tracking(-1.6)
                    .monospacedDigit()
                    .matchedScore()
                HStack(spacing: 4) {
                    Image(systemName: "arrow.right")
                        .font(.caption.weight(.bold))
                    Text(target, format: .number)
                        .monospacedDigit()
                        .contentTransition(.numericText(value: Double(target)))
                        .accessibilityIdentifier("onboarding.v2.plan.to")
                }
                .font(.headline.weight(.bold))
                .foregroundStyle(PersonalLook.positive)
                Text("onboarding.v2.plan.inSevenDays")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 18)
        .background(PersonalLook.card, in: RoundedRectangle(cornerRadius: PersonalLook.cardRadius, style: .continuous))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("onboarding.v2.plan.projectionLabel \(from) \(to)"))
        .sensoryFeedback(.impact(weight: .light), trigger: dot) { _, on in on }
        .task {
            target = from
            if reduceMotion {
                drawn = 1
                target = to
                dot = true
                return
            }
            try? await Task.sleep(for: .milliseconds(250))
            withAnimation(.timingCurve(0.3, 0.7, 0.2, 1, duration: 1.3)) { drawn = 1 }
            let frames = 22
            for frame in 1...frames {
                let k = Double(frame) / Double(frames)
                withAnimation(.snappy(duration: 0.1)) { target = from + Int((1 - pow(1 - k, 3)) * Double(to - from)) }
                try? await Task.sleep(for: .milliseconds(50))
            }
            target = to
            withAnimation(PersonalLook.bouncy) { dot = true }
        }
    }

    /// The steps that raise the score, in the plan's order, in their step's color (`PlanRing`).
    private var segments: [PlanRing.Segment] {
        (plan?.steps ?? []).filter { $0.points > 0 }.map {
            PlanRing.Segment(id: $0.id, points: $0.points, color: PlanStepText.color($0.kind))
        }
    }
}

/// The Wow's ring carried onto the plan: today's score in the accent, then one segment per step that
/// raises it, in that step's color (the same as its tile in the list below, which names it and
/// gives its points), with a small gap between them. The segments sweep in with `drawn`; a dot
/// pops where the plan ends.
struct PlanRing: View {
    struct Segment: Identifiable {
        let id: String
        let points: Int
        let color: Color
    }

    let from: Int
    let segments: [Segment]
    let drawn: CGFloat
    let dot: Bool

    private static let width: CGFloat = 13
    private static let gap = 0.006

    /// Start and end of each segment on the ring (0...1), capped at 100.
    private var spans: [(segment: Segment, start: Double, end: Double)] {
        var cursor = Double(from) / 100
        return segments.compactMap { segment in
            let start = cursor
            let end = min(1, start + Double(segment.points) / 100)
            cursor = end
            return end > start ? (segment, start, end) : nil
        }
    }

    var body: some View {
        let spans = spans
        let today = Double(from) / 100
        let goal = spans.last?.end ?? today
        let reach = today + (goal - today) * Double(drawn)
        ZStack {
            Circle()
                .stroke(Color.secondary.opacity(0.15), lineWidth: Self.width)
            Circle()
                .trim(from: 0, to: max(today - Self.gap / 2, 0))
                .stroke(PersonalLook.accent, style: StrokeStyle(lineWidth: Self.width, lineCap: .butt))
                .rotationEffect(.degrees(-90))
            ForEach(spans, id: \.segment.id) { span in
                Circle()
                    .trim(from: span.start + Self.gap / 2, to: max(span.start + Self.gap / 2, min(span.end - Self.gap / 2, reach)))
                    .stroke(span.segment.color, style: StrokeStyle(lineWidth: Self.width, lineCap: .butt))
                    .rotationEffect(.degrees(-90))
            }
            GeometryReader { proxy in
                let r = min(proxy.size.width, proxy.size.height) / 2
                let angle = goal * 2 * .pi
                Circle()
                    .fill(PersonalLook.positive)
                    .overlay(Circle().stroke(PersonalLook.card, lineWidth: 2.5))
                    .frame(width: Self.width + 4, height: Self.width + 4)
                    .position(x: r + sin(angle) * r, y: r - cos(angle) * r)
                    .scaleEffect(dot ? 1 : 0.01)
                    .opacity(dot ? 1 : 0)
            }
        }
        .padding(Self.width / 2)
        .accessibilityHidden(true)
    }
}

/// The echo chips: the first name in the accent, then the answers.
private struct PersonalChips: View {
    let chips: [Text]
    let name: String

    var body: some View {
        PersonalFlowLayout(spacing: 6) {
            if !name.isEmpty {
                Text(verbatim: name)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(PersonalLook.accent, in: Capsule())
                    .personalEntrance(2)
            }
            ForEach(Array(chips.enumerated()), id: \.offset) { index, chip in
                chip
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(PersonalLook.card, in: Capsule())
                    .shadow(color: .black.opacity(0.05), radius: 1, y: 1)
                    .personalEntrance(index + 3)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

/// Chips that wrap onto the next line.
struct PersonalFlowLayout: Layout {
    var spacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let width = proposal.width ?? .infinity
        var x: CGFloat = 0, y: CGFloat = 0, row: CGFloat = 0, widest: CGFloat = 0
        for view in subviews {
            let size = view.sizeThatFits(.unspecified)
            if x > 0, x + size.width > width {
                y += row + spacing
                x = 0
                row = 0
            }
            x += size.width + spacing
            row = max(row, size.height)
            widest = max(widest, x - spacing)
        }
        return CGSize(width: proposal.width ?? widest, height: y + row)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX, y = bounds.minY, row: CGFloat = 0
        for view in subviews {
            let size = view.sizeThatFits(.unspecified)
            if x > bounds.minX, x + size.width > bounds.maxX {
                y += row + spacing
                x = bounds.minX
                row = 0
            }
            view.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(size))
            x += size.width + spacing
            row = max(row, size.height)
        }
    }
}

// MARK: - Engagement

/// "Mon engagement": two or three lines from the plan, then hold 1.6 s to sign. The ring fills with
/// a light tick at each eighth; letting go early springs it back. VoiceOver signs with its action.
/// Reduce Motion: the same hold, no pulse.
struct CommitStep: View {
    @Bindable var model: OnboardingModel
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var progress: CGFloat = 0
    @State private var holding = false
    @State private var holdTask: Task<Void, Never>?
    @State private var tick = 0
    @State private var bump = false

    private static let hold: Double = 1.6
    private var signed: Bool { model.personal.signedAt != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            PersonalTitle(Text("onboarding.v2.commit.title"))
            VStack(alignment: .leading, spacing: 14) {
                ForEach(Array((model.personal.plan?.commitments ?? []).enumerated()), id: \.offset) { index, line in
                    HStack(spacing: 12) {
                        Image(systemName: "checkmark")
                            .font(.system(size: 13, weight: .bold))
                            .foregroundStyle(PersonalLook.accent)
                            .frame(width: 28, height: 28)
                            .background(PersonalLook.accentSoft, in: Circle())
                            .scaleEffect(bump ? 1.25 : 1)
                            .animation(PersonalLook.bouncy.delay(Double(index) * 0.07), value: bump)
                        commitment(line)
                            .font(.system(size: 19, weight: .semibold))
                            .tracking(-0.3)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .personalEntrance(index + 1)
                }
            }
            .padding(.top, 30)
            Spacer(minLength: 32)
            VStack(spacing: 14) {
                holdButton
                Text(signed ? "onboarding.v2.commit.signed" : "onboarding.v2.commit.hold")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(.secondary)
                    .contentTransition(.numericText())
                    .frame(height: 20)
                Text(signed ? (model.personal.signedAt ?? Date()).formatted(date: .long, time: .omitted) : " ")
                    .font(.footnote)
                    .foregroundStyle(.tertiary)
                    .frame(height: 16)
                    .accessibilityIdentifier("onboarding.v2.commit.date")
            }
            .frame(maxWidth: .infinity)
            .padding(.bottom, 8)
        }
        .frame(maxHeight: .infinity, alignment: .top)
        .onAppear { model.personal.buildPlan() }
        .onDisappear { holdTask?.cancel() }
        .sensoryFeedback(.impact(weight: .light), trigger: tick)
        .sensoryFeedback(.success, trigger: signed) { _, on in on }
    }

    private func commitment(_ line: OnboardingPlan.Commitment) -> Text {
        switch line {
        case .fixLeaks: Text("onboarding.v2.commit.fixLeaks \(model.personal.plan?.leaksFound ?? 0)")
        case .onePerAccount: Text("onboarding.v2.commit.onePerAccount")
        case .importItems: Text("onboarding.v2.commit.import")
        case .keepSecretKey: Text("onboarding.v2.commit.secretKey")
        }
    }

    private var holdButton: some View {
        ZStack {
            Circle().stroke(PersonalLook.accent.opacity(0.14), lineWidth: 5)
            Circle()
                .trim(from: 0, to: signed ? 1 : progress)
                .stroke(PersonalLook.accent, style: StrokeStyle(lineWidth: 5, lineCap: .round))
                .rotationEffect(.degrees(-90))
            ZStack {
                Circle().fill(signed ? PersonalLook.accent : PersonalLook.card)
                GeometryReader { proxy in
                    Rectangle()
                        .fill(PersonalLook.accent)
                        .frame(height: proxy.size.height * progress)
                        .frame(maxHeight: .infinity, alignment: .bottom)
                }
                .clipShape(Circle())
                Group {
                    if signed {
                        Image(systemName: "checkmark")
                            .font(.system(size: 36, weight: .bold))
                            .transition(.scale(scale: 0.6).combined(with: .opacity))
                    } else {
                        ZStack {
                            AppGlyph.Lattice.Dots().opacity(0.55)
                            AppGlyph.Lattice.Bar()
                        }
                        .frame(width: 44, height: 44)
                        .transition(.scale(scale: 0.6).combined(with: .opacity))
                    }
                }
                .foregroundStyle(signed || progress > 0.55 ? Color.white : PersonalLook.accent)
            }
            .shadow(color: PersonalLook.accent.opacity(0.18), radius: 9, y: 6)
            .padding(14)
            .scaleEffect(holding && !reduceMotion ? 0.94 : 1)
        }
        .frame(width: 124, height: 124)
        .scaleEffect(bump && !reduceMotion ? 1.0 : 1)
        .contentShape(Circle())
        .gesture(
            DragGesture(minimumDistance: 0)
                .onChanged { _ in if !holding { startHold() } }
                .onEnded { _ in release() })
        .animation(PersonalLook.snappy, value: holding)
        .animation(PersonalLook.bouncy, value: signed)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("onboarding.v2.commit.hold"))
        .accessibilityAddTraits(.isButton)
        .accessibilityAction { finishSigning() }
        .accessibilityIdentifier("onboarding.v2.commit.hold")
    }

    private func startHold() {
        guard !signed else { return }
        holding = true
        let startProgress = progress
        holdTask?.cancel()
        holdTask = Task { @MainActor in
            let start = Date().addingTimeInterval(-Double(startProgress) * Self.hold)
            var lastTick = Int(startProgress * 8)
            while !Task.isCancelled {
                let p = min(1, Date().timeIntervalSince(start) / Self.hold)
                progress = CGFloat(p)
                let t = Int(p * 8)
                if t > lastTick {
                    lastTick = t
                    tick &+= 1
                }
                if p >= 1 {
                    finishSigning()
                    return
                }
                try? await Task.sleep(for: .milliseconds(16))
            }
        }
    }

    private func release() {
        guard !signed else { return }
        holdTask?.cancel()
        holding = false
        withAnimation(.spring(duration: 0.38, bounce: 0)) { progress = 0 }
    }

    private func finishSigning() {
        guard !signed else { return }
        holdTask?.cancel()
        holding = false
        progress = 1
        withAnimation(PersonalLook.bouncy) { model.personal.sign() }
        bump = true
        Task { @MainActor in
            try? await Task.sleep(for: .milliseconds(300))
            bump = false
            try? await Task.sleep(for: .milliseconds(800))
            if model.step == .commit { await model.primary() }
        }
    }
}
#endif
