#if os(iOS)
import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

/// "Ton plan" on Accueil: the plan built during the onboarding (v2), three steps at a time with a
/// small ring of what is done. Ticking a step strikes it out and rolls the ring; the card leaves
/// once every step is done.
struct RXPlanCard: View {
    @State private var plan: OnboardingPlan? = OnboardingPlanStore.plan()
    @State private var tick = 0

    private typealias RX = Theme.RX

    var body: some View {
        if let plan, plan.done.count < plan.steps.count {
            RXCard {
                HStack(alignment: .center) {
                    RXCardHeader(Text("onboarding.v2.plan.card"))
                    Spacer(minLength: 0)
                    ring(plan)
                        .padding(.trailing, RX.Space.l)
                }
                ForEach(Array(plan.steps.prefix(3))) { step in
                    row(step, done: plan.done.contains(step.id))
                }
            }
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("rx.home.plan")
            .sensoryFeedback(.success, trigger: tick)
            .transition(.opacity.combined(with: .scale(scale: 0.96)))
        }
    }

    private func ring(_ plan: OnboardingPlan) -> some View {
        let total = plan.steps.count
        let done = plan.done.count
        return ZStack {
            Circle().stroke(Color.primary.opacity(0.08), lineWidth: 4)
            Circle()
                .trim(from: 0, to: total > 0 ? CGFloat(done) / CGFloat(total) : 0)
                .stroke(RX.Palette.positive.color, style: StrokeStyle(lineWidth: 4, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .animation(.spring(duration: 0.45, bounce: 0.3), value: done)
            Text(verbatim: "\(done)/\(total)")
                .font(.system(size: 11, weight: .bold))
                .monospacedDigit()
                .contentTransition(.numericText(value: Double(done)))
        }
        .frame(width: 34, height: 34)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("onboarding.v2.plan.progress \(done) \(total)"))
    }

    private func row(_ step: OnboardingPlan.Step, done: Bool) -> some View {
        Button {
            toggle(step)
        } label: {
            HStack(spacing: RX.Space.m) {
                PersonalTile(symbol: PlanStepText.symbol(step.kind), color: PlanStepText.color(step.kind), size: 30)
                PlanStepText.label(step)
                    .rxFont(.body)
                    .foregroundStyle(done ? RX.Palette.textTertiary.color : RX.Palette.textPrimary.color)
                    .strikethrough(done)
                    .frame(maxWidth: .infinity, alignment: .leading)
                PersonalDone(on: done)
            }
            .padding(.horizontal, RX.Space.l)
            .frame(minHeight: RX.Metrics.minTapTarget + 6)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .rxPress()
        .accessibilityAddTraits(done ? .isSelected : [])
        .accessibilityIdentifier("rx.home.plan.\(step.id)")
    }

    private func toggle(_ step: OnboardingPlan.Step) {
        guard var current = plan else { return }
        if current.done.contains(step.id) {
            current.done.remove(step.id)
        } else {
            current.done.insert(step.id)
            tick &+= 1
        }
        OnboardingPlanStore.update(current)
        PlanGlance.publish(current)
        withAnimation(.spring(duration: 0.45, bounce: 0.3)) { plan = current }
    }
}

/// The plan card's check: an outline, then green with a check that springs in.
private struct PersonalDone: View {
    let on: Bool

    var body: some View {
        ZStack {
            Circle().strokeBorder(Color.secondary.opacity(on ? 0 : 0.45), lineWidth: 2)
            Circle().fill(Theme.RX.Palette.positive.color).opacity(on ? 1 : 0)
            Image(systemName: "checkmark")
                .font(.system(size: 12, weight: .bold))
                .foregroundStyle(.white)
                .scaleEffect(on ? 1 : 0.01)
        }
        .frame(width: 24, height: 24)
        .animation(.spring(duration: 0.45, bounce: 0.3), value: on)
        .accessibilityHidden(true)
    }
}
#endif
