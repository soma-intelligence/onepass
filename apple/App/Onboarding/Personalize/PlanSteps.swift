#if os(iOS)
import DesignKit
import GlanceKit
import SwiftUI
import UIKit
import VaultKit
import WidgetKit

/// The plan for the "Étapes" widget: localized step titles and symbols, the done count.
/// Written when the plan is built and on each tick of the Accueil card; never in the demo or under
/// test isolation (like the codes snapshot).
@MainActor
enum PlanGlance {
    static func publish(_ plan: OnboardingPlan) {
        #if DEBUG
        guard !DemoData.requested, !TestIsolation.isActive else { return }
        #endif
        guard let store = GlanceInsightsStore.shared() else { return }
        let answers = OnboardingPlanStore.answers()
        let steps = plan.steps.map { step in
            let text = PlanStepText(step: step, answers: answers)
            return GlancePlan.Step(id: step.id, title: text.string, symbol: text.symbol, tint: tint(RXInk.disc))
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

/// Words and symbol of a plan step (also the plan card of Accueil and its widget). Without a
/// source to import from, the import step is the first login instead.
struct PlanStepText {
    let step: OnboardingPlan.Step
    let answers: OnboardingAnswers?

    private var byHand: Bool { step.kind == .importItems && answers?.startsByHand == true }

    var label: Text { Text(verbatim: string) }

    var string: String {
        if byHand { return String(localized: "onboarding.v2.plan.firstLogin") }
        return switch step.kind {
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

    var symbol: String {
        if byHand { return "plus" }
        return switch step.kind {
        case .leaks: "shield.fill"
        case .reused: "key.fill"
        case .weak: "exclamationmark.lock.fill"
        case .twoFactor: "clock.fill"
        case .importItems: "square.and.arrow.down.fill"
        case .autofill: "key.viewfinder"
        case .mac: "laptopcomputer"
        case .watch: "applewatch"
        case .family: "house.fill"
        case .couple: "person.2.fill"
        case .team: "briefcase.fill"
        case .travel: "airplane"
        }
    }
}

/// "Étapes": what Watchtower finds in the items just imported, then what the answers add. The same
/// list as the card of Accueil and its widget, before it opens there. The analysis runs here.
struct PlanStep: View {
    let model: OnboardingModel
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var steps: [OnboardingPlan.Step] { model.planSoFar.steps }

    var body: some View {
        StepTitle(title: "onboarding.v2.plan.card", subtitle: nil)
            .accessibilityIdentifier("onboarding.v2.plan.title")
            .task { model.analyzeImport() }
            .onChange(of: model.watchtower.report) { model.analysisChanged() }
        if model.personal.hasImport { analysis }
        if !model.personal.hasImport || model.analysisReady { list }
    }

    @ViewBuilder private var analysis: some View {
        switch model.watchtower.phase {
        case .analyzing:
            ScanProgressBar(title: Text("browse.analyzingItems"))
        case .checkingBreaches(let done, let total):
            ScanProgressBar(
                title: Text("browse.checkingForBreaches"), detail: Text("app.of \(done) \(total)"), done: done, total: total)
        case .failed:
            Label(WatchtowerModel.failureMessage, systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(Theme.RX.Palette.negative.color)
                .fixedSize(horizontal: false, vertical: true)
        case .idle, .ready:
            EmptyView()
        }
    }

    @ViewBuilder private var list: some View {
        if steps.isEmpty {
            if !model.watchtower.isRunning { Text("onboarding.v2.plan.none").foregroundStyle(.secondaryInk) }
        } else {
            OnboardingRows {
                ForEach(steps) { step in
                    PlanStepText(step: step, answers: model.personal.answers).label
                        .fixedSize(horizontal: false, vertical: true)
                        .onboardingRowFrame()
                        .accessibilityIdentifier("onboarding.v2.plan.\(step.id)")
                }
            }
            .animation(Motion.layout(reduceMotion: reduceMotion), value: steps)
        }
    }
}
#endif
