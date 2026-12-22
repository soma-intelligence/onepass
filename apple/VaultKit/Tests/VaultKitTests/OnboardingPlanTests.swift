import Foundation
import Testing

@testable import VaultKit

/// Onboarding v2: the answers, the findings of the first Watchtower run and the plan built from
/// them (fictional counts only).
@Suite("Onboarding plan")
struct OnboardingPlanTests {
    private func report(score: UInt8, analyzed: UInt32, _ checks: [String: [String]]) -> FfiWatchtowerReport {
        FfiWatchtowerReport(
            score: score, itemsAnalyzed: analyzed,
            checks: checks.map { FfiWatchtowerCheck(check: $0.key, findings: UInt32($0.value.count), itemIds: $0.value) },
            strength: [0, 0, 0, 0, 0], pwned: .checked, missingPrefixes: [], sitesChecked: true)
    }

    @Test func homeShowsRemainingStepsAfterThreeCompletions() {
        var answers = OnboardingAnswers()
        answers.toggle(.mac)
        answers.toggle(.family)
        let findings = OnboardingFindings(analyzed: 10, score: 60, leaks: 1, reused: 2, weak: 1, twoFactor: 1)
        var plan = OnboardingPlan.build(answers: answers, findings: findings)
        #expect(plan.steps.count == 5)
        plan.done = Set(plan.steps.prefix(3).map(\.id))
        #expect(plan.nextSteps.map(\.id) == plan.steps.suffix(2).map(\.id))
        plan.done = Set(plan.steps.map(\.id))
        #expect(plan.nextSteps.isEmpty)
        plan.done.remove(plan.steps[1].id)
        #expect(plan.nextSteps.map(\.id) == [plan.steps[1].id])
    }

    @Test func highScoreDoesNotOverrideExposureOrExpiry() {
        let exposed = report(score: 94, analyzed: 34, ["provider_exposed": ["a"], "expired": ["b"]])
        #expect(WatchtowerAlerts.priority(in: exposed) == .init(check: "provider_exposed", count: 1))
        let expiry = report(score: 98, analyzed: 34, ["expired": ["b"], "expiring": ["b", "c"]])
        #expect(WatchtowerAlerts.priority(in: expiry) == .init(check: "expiring", count: 2))
        #expect(WatchtowerAlerts.priority(in: report(score: 94, analyzed: 34, ["weak": ["a"]])) == nil)
    }

    @Test func soloIsExclusiveAndTheIPhoneStays() {
        var a = OnboardingAnswers()
        a.toggle(.couple)
        a.toggle(.solo)
        #expect(a.people == [.solo])
        a.toggle(.family)
        #expect(a.people == [.family])
        a.toggle(.iphone)
        #expect(a.devices == [.iphone])
        a.toggle(.mac)
        #expect(a.devices == [.iphone, .mac])
    }

    @Test func answerCountIncludesTheName() {
        var a = OnboardingAnswers()
        #expect(a.answerCount == 0)
        a.name = "  Camille Durand "
        a.toggle(.apple)
        a.reuse = .never
        #expect(a.firstName == "Camille")
        #expect(a.answerCount == 3)
    }

    @Test func findingsCountItemsAndScalePointsToTheMissingScore() {
        let r = report(score: 60, analyzed: 10, [
            "compromised": ["a", "b"], "breached_site": ["b"], "reused": ["c", "d", "e"], "weak": ["a"],
            "missing_2fa": ["f", "g"],
        ])
        let f = OnboardingFindings(report: r)
        #expect(f.leaks == 2)
        #expect(f.reused == 3)
        #expect(f.weak == 1)
        #expect(f.twoFactor == 2)
        // Raw points: leaks 25, reused 15, weak 5, codes 2 = 47 > 40 missing: scaled down.
        let sum = f.leakPoints + f.reusedPoints + f.weakPoints + f.twoFactorPoints
        #expect(sum <= 41 && sum >= 39)
        #expect(f.leakPoints > f.reusedPoints)
    }

    @Test func planPutsFixesFirstThenTheAnswers() {
        var a = OnboardingAnswers()
        a.toggle(.remember)
        a.toggle(.mac)
        a.toggle(.family)
        let f = OnboardingFindings(
            analyzed: 40, score: 58, leaks: 3, reused: 11, weak: 6, twoFactor: 4,
            leakPoints: 14, reusedPoints: 10, weakPoints: 6, twoFactorPoints: 6)
        let plan = OnboardingPlan.build(answers: a, findings: f)
        #expect(plan.steps.map(\.kind) == [.leaks, .reused, .weak, .autofill, .mac])
        #expect(plan.from == 58)
        #expect(plan.to == 88)
        #expect(plan.commitments == [.fixLeaks, .onePerAccount, .keepSecretKey])
    }

    @Test func codesGoalPutsCodesBeforeWeak() {
        var a = OnboardingAnswers()
        a.toggle(.codes)
        let f = OnboardingFindings(analyzed: 10, score: 70, leaks: 0, reused: 2, weak: 1, twoFactor: 3)
        let plan = OnboardingPlan.build(answers: a, findings: f)
        #expect(plan.steps.map(\.kind) == [.reused, .twoFactor, .weak])
    }

    @Test func noImportMeansImportFirstAndNoProjection() {
        var a = OnboardingAnswers()
        a.toggle(.travel)
        let plan = OnboardingPlan.build(answers: a, findings: nil)
        #expect(plan.steps.first?.kind == .importItems)
        #expect(plan.from == nil && plan.to == nil)
        #expect(plan.commitments == [.importItems, .keepSecretKey])
        #expect(plan.postscript(for: a) == .travel)
    }

    @Test func postscriptReuseSurpriseWinsWhenReuseWasDenied() {
        var a = OnboardingAnswers()
        a.reuse = .never
        a.toggle(.family)
        let f = OnboardingFindings(analyzed: 10, score: 70, leaks: 0, reused: 4, weak: 0, twoFactor: 0)
        #expect(OnboardingPlan.build(answers: a, findings: f).postscript(for: a) == .reuseSurprise)
        let clean = OnboardingFindings(analyzed: 10, score: 100, leaks: 0, reused: 0, weak: 0, twoFactor: 0)
        #expect(OnboardingPlan.build(answers: a, findings: clean).postscript(for: a) == .family)
    }

    @Test func tickedStepsRaiseTheCurrentScore() {
        let f = OnboardingFindings(analyzed: 10, score: 58, leaks: 3, reused: 0, weak: 0, twoFactor: 0, leakPoints: 14)
        var plan = OnboardingPlan.build(answers: OnboardingAnswers(), findings: f)
        #expect(plan.currentScore == 58)
        plan.done.insert("leaks")
        #expect(plan.currentScore == 72)
    }

    @Test func roundTripsThroughJSON() throws {
        var a = OnboardingAnswers()
        a.name = "Camille"
        a.toggle(.watch)
        let plan = OnboardingPlan.build(answers: a, findings: nil)
        let data = try JSONEncoder().encode(plan)
        #expect(try JSONDecoder().decode(OnboardingPlan.self, from: data) == plan)
        #expect(try JSONDecoder().decode(OnboardingAnswers.self, from: JSONEncoder().encode(a)) == a)
    }
}
