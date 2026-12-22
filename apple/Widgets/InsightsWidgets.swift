import GlanceKit
import SwiftUI
import WidgetKit

/// The square "Score" and "Étapes" widgets. They read `insights.json`, which the app rewrites
/// after a Watchtower run or a plan step, then reloads these kinds.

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

struct ScoreWidgetView: View {
    let score: Int?

    var body: some View {
        if let score {
            content(score)
        } else {
            GlanceMessage.stale
        }
    }

    private func content(_ score: Int) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("scoreWidget.name")
                .font(.subheadline)
            Spacer(minLength: 0)
            HStack(alignment: .firstTextBaseline, spacing: 4) {
                Text(verbatim: "\(score)")
                    .font(.largeTitle.monospacedDigit().weight(.semibold))
                Text(verbatim: "/100")
                    .font(.footnote)
                    .foregroundStyle(.glanceSecondary)
            }
            .lineLimit(1)
            .minimumScaleFactor(0.6)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(Text("scoreWidget.value.a11y \(score)"))
            if GlanceInsights.Headline(score: score) == .attention {
                Text("scoreWidget.attention")
                    .font(.footnote)
                    .lineLimit(1)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .invalidatableContent()
        .accessibilityElement(children: .combine)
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

    var body: some View {
        if let plan, !plan.steps.isEmpty {
            content(plan)
        } else {
            GlanceMessage.stale
        }
    }

    private func content(_ plan: GlancePlan) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 4) {
                Text("planWidget.name")
                    .lineLimit(1)
                Spacer(minLength: 0)
                if plan.next != nil {
                    Text(verbatim: "\(plan.done)/\(plan.steps.count)")
                        .monospacedDigit()
                }
            }
            .font(.subheadline)
            Spacer(minLength: 8)
            Group {
                if let next = plan.next {
                    Text(verbatim: next.title)
                } else {
                    Text("planWidget.done")
                }
            }
            .font(.headline)
            .lineLimit(3)
            .minimumScaleFactor(0.8)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .invalidatableContent()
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

#Preview("Étapes", as: .systemSmall) {
    PlanWidget()
} timeline: {
    InsightsEntry(date: .now, insights: GlanceInsights(plan: GlancePlan(steps: GlancePlan.preview.steps, done: 0), updatedAt: .now))
    InsightsEntry(date: .now, insights: GlanceInsights(plan: GlancePlan(steps: GlancePlan.preview.steps, done: 1), updatedAt: .now))
    InsightsEntry(date: .now, insights: GlanceInsights(plan: GlancePlan(steps: GlancePlan.preview.steps, done: 4), updatedAt: .now))
    InsightsEntry(date: .now, insights: GlanceInsights(plan: GlancePlan(steps: GlancePlan.preview.steps, done: 5), updatedAt: .now))
}
