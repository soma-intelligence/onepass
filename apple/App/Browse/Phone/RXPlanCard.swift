#if os(iOS)
import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

/// "Étapes" on Accueil: the plan built during the onboarding (v2), three steps at a time. A tap on a
/// step opens where it is done; it is checked once it is really done, or by hand with the circle
/// before it. The card leaves once every step is done.
struct RXPlanCard: View {
    @Environment(AppModel.self) private var model
    @Environment(\.pushPhoneRoute) private var push
    @State private var plan: OnboardingPlan? = OnboardingPlanStore.plan()
    @State private var answers: OnboardingAnswers? = OnboardingPlanStore.answers()
    @State private var tick = 0
    @State private var expanded = false
    /// Items in the vault when the import sheet opened from here.
    @State private var countBeforeImport: Int?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private typealias RX = Theme.RX

    var body: some View {
        if let plan, !plan.nextSteps.isEmpty {
            RXCard {
                HStack(alignment: .firstTextBaseline, spacing: 0) {
                    RXCardHeader(Text("onboarding.v2.plan.card"))
                    Text("onboarding.v2.plan.progress \(plan.done.count) \(plan.steps.count)")
                        .rxFont(.callout)
                        .monospacedDigit()
                        .foregroundStyle(RX.Palette.textSecondary.color)
                        .padding(.trailing, RX.Space.l)
                }
                ForEach(expanded ? plan.steps : plan.nextSteps) { step in
                    row(step, done: plan.done.contains(step.id))
                }
                if expanded || plan.steps.count > plan.nextSteps.count {
                    Button {
                        withAnimation(Motion.layout(reduceMotion: reduceMotion)) { expanded.toggle() }
                    } label: {
                        Text(expanded ? "rx.plan.showLess" : "rx.home.seeAll")
                            .rxFont(.calloutMedium)
                            .foregroundStyle(RX.Palette.accentText.color)
                            .padding(.horizontal, RX.Space.l)
                            .frame(maxWidth: .infinity, minHeight: RX.Metrics.minTapTarget, alignment: .leading)
                            .contentShape(Rectangle())
                    }
                    .rxPress()
                    .accessibilityIdentifier("rx.home.plan.expand")
                }
            }
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("rx.home.plan")
            .sensoryFeedback(.success, trigger: tick)
            .transition(.opacity)
            .onChange(of: finished(in: plan), initial: true) { _, finished in
                for id in finished { mark(id, done: true) }
            }
            .onChange(of: model.showImport) { _, shown in
                if !shown { importClosed() }
            }
        }
    }

    // MARK: What is really done

    private var itemCount: Int { model.session.summaries.filter { $0.trashedAt == nil }.count }

    /// The steps the app can check by itself: AutoFill is on, a first login is there, Watchtower
    /// finds nothing left of that kind.
    private func finished(in plan: OnboardingPlan) -> Set<String> {
        var kinds: [OnboardingPlan.Kind] = []
        if model.autofillEnabled == true { kinds.append(.autofill) }
        if answers?.startsByHand == true, itemCount > 0 { kinds.append(.importItems) }
        // Only a complete report says that nothing is left.
        switch RXScoreStatus.of(model.watchtower) {
        case .score, .alert, .improve:
            if let report = model.watchtower.report, report.itemsAnalyzed > 0 {
                let left = OnboardingFindings(report: report)
                if left.leaks == 0 { kinds.append(.leaks) }
                if left.reused == 0 { kinds.append(.reused) }
                if left.weak == 0 { kinds.append(.weak) }
                if left.twoFactor == 0 { kinds.append(.twoFactor) }
            }
        default: break
        }
        return Set(kinds.map(\.rawValue)).intersection(plan.steps.map(\.id))
    }

    private func importClosed() {
        guard let before = countBeforeImport else { return }
        countBeforeImport = nil
        if itemCount > before { mark(OnboardingPlan.Kind.importItems.rawValue, done: true) }
    }

    /// Where the step is done.
    private func open(_ step: OnboardingPlan.Step) {
        switch step.kind {
        case .importItems where answers?.startsByHand == true: model.showNewItemPicker = true
        case .importItems:
            countBeforeImport = itemCount
            model.showImport = true
        case .autofill: Task { await model.requestAutoFillActivation() }
        case .leaks, .reused, .weak, .twoFactor: push(.watchtowerPage)
        case .mac: model.showDeviceSetup = true
        case .watch: openSettings(.devices)
        case .family: openSettings(.family)
        case .couple: openSettings(.vaults)
        case .team: openSettings(.organisation)
        case .travel: openSettings(.travel)
        }
    }

    private func openSettings(_ page: SettingsPage) {
        model.settingsPageRequest = page
        model.showSettings = true
    }

    // MARK: Pieces

    private func row(_ step: OnboardingPlan.Step, done: Bool) -> some View {
        let text = PlanStepText(step: step, answers: answers)
        return HStack(spacing: 0) {
            Button {
                mark(step.id, done: !done)
            } label: {
                Image(systemName: done ? "checkmark.circle.fill" : "circle")
                    .font(.title3)
                    .foregroundStyle(done ? RX.Palette.accentText.color : RX.Palette.textSecondary.color)
                    .frame(minWidth: RX.Metrics.minTapTarget, minHeight: RX.Metrics.minTapTarget)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .padding(.horizontal, RX.Space.xs)
            .accessibilityLabel(Text("rx.plan.markDone \(text.string)"))
            .accessibilityAddTraits(done ? .isSelected : [])
            .accessibilityIdentifier("rx.home.plan.\(step.id).done")
            Button { open(step) } label: {
                text.label
                    .rxFont(.body)
                    .foregroundStyle(done ? RX.Palette.textSecondary.color : RX.Palette.textPrimary.color)
                    .strikethrough(done)
                    .multilineTextAlignment(.leading)
                    .frame(maxWidth: .infinity, minHeight: RX.Metrics.minTapTarget, alignment: .leading)
                    .padding(.vertical, RX.Space.xs)
                    .padding(.trailing, RX.Space.l)
                    .contentShape(Rectangle())
            }
            .rxPress()
            .accessibilityIdentifier("rx.home.plan.\(step.id)")
        }
    }

    private func mark(_ id: String, done: Bool) {
        guard var current = plan, current.done.contains(id) != done else { return }
        if done {
            current.done.insert(id)
            tick &+= 1
        } else {
            current.done.remove(id)
        }
        OnboardingPlanStore.update(current)
        PlanGlance.publish(current)
        withAnimation(Motion.layout(reduceMotion: reduceMotion)) { plan = current }
    }
}
#endif
