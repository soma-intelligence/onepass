import GlanceKit
import SwiftUI
import WidgetKit

/// The square "Score" and "Ton plan" widgets (mockup motion-onboarding/cleon, Widget A and C).
/// They read `insights.json`, which the app rewrites after a Watchtower run or a plan step, then
/// reloads these kinds so the change animates.

struct InsightsEntry: TimelineEntry {
    let date: Date
    /// `nil`: nothing published yet, or the device is locked (data protection Complete).
    let insights: GlanceInsights?
}

struct InsightsProvider: TimelineProvider {
    /// Nothing here changes with time: the app reloads the kinds when a value changes.
    static let retry: TimeInterval = 6 * 3600

    func placeholder(in context: Context) -> InsightsEntry {
        InsightsEntry(date: .now, insights: .preview)
    }

    func getSnapshot(in context: Context, completion: @escaping (InsightsEntry) -> Void) {
        let read = GlanceInsightsStore.shared()?.read()
        completion(InsightsEntry(date: .now, insights: read ?? (context.isPreview ? .preview : nil)))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<InsightsEntry>) -> Void) {
        let now = Date.now
        let entry = InsightsEntry(date: now, insights: GlanceInsightsStore.shared()?.read())
        completion(Timeline(entries: [entry], policy: .after(now + Self.retry)))
    }
}

extension GlanceInsights {
    static let preview = GlanceInsights(score: 58, plan: .preview, updatedAt: .now)
}

extension GlancePlan {
    static let preview = GlancePlan(
        steps: [
            Step(id: "leaks", title: "Changer 3 mots de passe exposés", symbol: "shield", tint: GlanceTint(red: 1, green: 0.23, blue: 0.19)),
            Step(id: "reused", title: "Remplacer 11 réutilisés", symbol: "key", tint: GlanceTint(red: 1, green: 0.58, blue: 0)),
            Step(id: "twofa", title: "Activer 4 codes de vérification", symbol: "clock", tint: GlanceTint(red: 0.29, green: 0.61, blue: 1)),
            Step(id: "weak", title: "Renforcer 6 mots de passe faibles", symbol: "bolt", tint: GlanceTint(red: 0.89, green: 0.6, blue: 0)),
            Step(id: "mac", title: "Ajouter ton Mac", symbol: "laptopcomputer", tint: GlanceTint(red: 0.39, green: 0.45, blue: 0.55)),
        ],
        done: 0)
}

/// Numbers roll between entries, glyphs swap; nothing moves with Reduce Motion or in Always-On.
private struct WidgetMotion: ViewModifier {
    let value: Double
    @Environment(\.isLuminanceReduced) private var luminanceReduced
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        if luminanceReduced || reduceMotion {
            content.contentTransition(.identity)
        } else {
            content
                .contentTransition(.numericText(value: value))
                .animation(.spring(duration: 0.45, bounce: 0.3), value: value)
        }
    }
}

extension View {
    func widgetNumber(_ value: Double) -> some View { modifier(WidgetMotion(value: value)) }

    /// A fade only under Reduce Motion, a blur swap otherwise (well under 2 s).
    func widgetSwap(reduceMotion: Bool) -> some View {
        transition(reduceMotion ? AnyTransition.opacity : AnyTransition(.blurReplace))
    }
}

// MARK: - Score

struct ScoreWidget: Widget {
    static let kind = "me.somalabs.onepass.widget.score"

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: Self.kind, provider: InsightsProvider()) { entry in
            ScoreWidgetView(score: entry.insights?.score)
                .containerBackground(.background, for: .widget)
        }
        .configurationDisplayName("scoreWidget.name")
        .description("scoreWidget.description")
        .supportedFamilies([.systemSmall])
    }
}

/// Colours of Watchtower's gauge (`ScoreGauge.color`): red, orange, yellow, green.
enum ScoreColor {
    static func of(_ score: Int) -> Color {
        switch score {
        case ..<40: Color(red: 1, green: 0x3B / 255, blue: 0x30 / 255)
        case ..<60: Color(red: 1, green: 0x95 / 255, blue: 0)
        case ..<80: Color(red: 1, green: 0xCC / 255, blue: 0)
        default: Color(red: 0x34 / 255, green: 0xC7 / 255, blue: 0x59 / 255)
        }
    }
}

struct ScoreWidgetView: View {
    let score: Int?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isLuminanceReduced) private var luminanceReduced

    var body: some View {
        if let score {
            content(score)
        } else {
            GlanceMessage.stale
        }
    }

    private func content(_ score: Int) -> some View {
        let tint = ScoreColor.of(score)
        let headline = GlanceInsights.Headline(score: score)
        return VStack(spacing: 0) {
            HStack(spacing: 6) {
                Image(systemName: "checkmark.shield.fill")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(tint)
                    .accessibilityHidden(true)
                Text("scoreWidget.name")
                    .font(.system(size: 13, weight: .semibold))
                Spacer(minLength: 0)
            }
            Spacer(minLength: 0)
            ZStack {
                Circle().stroke(.primary.opacity(0.07), lineWidth: 8)
                Circle()
                    .trim(from: 0, to: Double(score) / 100)
                    .stroke(tint, style: StrokeStyle(lineWidth: 8, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                    .animation(luminanceReduced || reduceMotion ? nil : .smooth(duration: 1.2), value: score)
                Text(verbatim: "\(score)")
                    .font(.system(size: 28, weight: .bold))
                    .tracking(-0.8)
                    .monospacedDigit()
                    .widgetNumber(Double(score))
            }
            .frame(width: 76, height: 76)
            Spacer(minLength: 0)
            Text(headline.text)
                .font(.system(size: 15, weight: .bold))
                .tracking(-0.2)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
                .id(headline)
                .widgetSwap(reduceMotion: reduceMotion)
        }
        .invalidatableContent()
        .accessibilityElement(children: .combine)
    }
}

extension GlanceInsights.Headline {
    var text: LocalizedStringKey {
        switch self {
        case .attention: "scoreWidget.attention"
        case .almost: "scoreWidget.almost"
        case .good: "scoreWidget.good"
        }
    }
}

// MARK: - Plan

struct PlanWidget: Widget {
    static let kind = "me.somalabs.onepass.widget.plan"

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: Self.kind, provider: InsightsProvider()) { entry in
            PlanWidgetView(plan: entry.insights?.plan)
                .containerBackground(.background, for: .widget)
        }
        .configurationDisplayName("planWidget.name")
        .description("planWidget.description")
        .supportedFamilies([.systemSmall])
    }
}

struct PlanWidgetView: View {
    let plan: GlancePlan?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isLuminanceReduced) private var luminanceReduced

    /// `--pos` of the mockup.
    private static let done = Color(red: 0x11 / 255, green: 0xA8 / 255, blue: 0x66 / 255)

    var body: some View {
        if let plan, !plan.steps.isEmpty {
            content(plan)
        } else {
            GlanceMessage.stale
        }
    }

    private func content(_ plan: GlancePlan) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 6) {
                Text("planWidget.name")
                Spacer(minLength: 4)
                Text(verbatim: "\(plan.done)/\(plan.steps.count)")
                    .monospacedDigit()
                    .widgetNumber(Double(plan.done))
            }
            .font(.system(size: 13, weight: .semibold))
            HStack(spacing: 3) {
                ForEach(Array(plan.steps.enumerated()), id: \.element.id) { index, _ in
                    Capsule()
                        .fill(.primary.opacity(0.08))
                        .overlay(alignment: .leading) {
                            Capsule()
                                .fill(Self.done)
                                .scaleEffect(x: index < plan.done ? 1 : 0, anchor: .leading)
                        }
                        .frame(height: 6)
                        .animation(motion(index), value: plan.done)
                }
            }
            .padding(.top, 10)
            Spacer(minLength: 0)
            VStack(alignment: .leading, spacing: 8) {
                tile(plan)
                    .id(plan.done)
                    .widgetSwap(reduceMotion: reduceMotion)
                Group {
                    if let next = plan.next {
                        Text(verbatim: next.title)
                    } else {
                        Text("planWidget.done")
                    }
                }
                .font(.system(size: 15, weight: .semibold))
                .tracking(-0.2)
                .lineLimit(3)
                .frame(height: 54, alignment: .topLeading)
                .id(plan.done)
                .widgetSwap(reduceMotion: reduceMotion)
            }
        }
        .invalidatableContent()
    }

    /// The segments fill one after the other, all within 2 s.
    private func motion(_ index: Int) -> Animation? {
        guard !reduceMotion, !luminanceReduced else { return nil }
        return .spring(duration: 0.5, bounce: 0.3).delay(Double(index) * 0.055)
    }

    @ViewBuilder private func tile(_ plan: GlancePlan) -> some View {
        let symbol = plan.next?.symbol ?? "checkmark"
        let color = plan.next?.tint.color ?? Self.done
        Image(systemName: symbol)
            .font(.system(size: 15, weight: .semibold))
            .foregroundStyle(.white)
            .frame(width: 30, height: 30)
            .background(color.gradient, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
            .accessibilityHidden(true)
    }
}

// MARK: - Previews

#Preview("Score", as: .systemSmall) {
    ScoreWidget()
} timeline: {
    InsightsEntry(date: .now, insights: GlanceInsights(score: 58, updatedAt: .now))
    InsightsEntry(date: .now, insights: GlanceInsights(score: 70, updatedAt: .now))
    InsightsEntry(date: .now, insights: GlanceInsights(score: 82, updatedAt: .now))
    InsightsEntry(date: .now, insights: GlanceInsights(score: 94, updatedAt: .now))
}

#Preview("Ton plan", as: .systemSmall) {
    PlanWidget()
} timeline: {
    InsightsEntry(date: .now, insights: GlanceInsights(plan: GlancePlan(steps: GlancePlan.preview.steps, done: 0), updatedAt: .now))
    InsightsEntry(date: .now, insights: GlanceInsights(plan: GlancePlan(steps: GlancePlan.preview.steps, done: 1), updatedAt: .now))
    InsightsEntry(date: .now, insights: GlanceInsights(plan: GlancePlan(steps: GlancePlan.preview.steps, done: 4), updatedAt: .now))
    InsightsEntry(date: .now, insights: GlanceInsights(plan: GlancePlan(steps: GlancePlan.preview.steps, done: 5), updatedAt: .now))
}
