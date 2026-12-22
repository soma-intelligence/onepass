import Foundation
import OnePassCore

/// The answers of the onboarding questions (onboarding v2): the first name, where the passwords
/// live, what matters, the reuse habit, the devices and who shares. Order is kept: the first goal
/// picked is the one the founder letter quotes. Stored on the device only (no secret in it).
public struct OnboardingAnswers: Codable, Equatable, Sendable {
    public enum Source: String, Codable, CaseIterable, Sendable { case apple, manager, browser, head, paper }
    public enum Goal: String, Codable, CaseIterable, Sendable { case remember, exposed, codes, share, travel }
    public enum Reuse: String, Codable, CaseIterable, Sendable { case often, sometimes, never, unknown }
    public enum Device: String, Codable, CaseIterable, Sendable { case iphone, mac, ipad, watch, windows, android }
    public enum People: String, Codable, CaseIterable, Sendable { case solo, couple, family, team }

    public var name = ""
    public var sources: [Source] = []
    public var goals: [Goal] = []
    public var reuse: Reuse?
    /// This iPhone is always one of them.
    public var devices: [Device] = [.iphone]
    public var people: [People] = []

    public init() {}

    public var firstName: String {
        name.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: " ").first.map(String.init) ?? ""
    }

    public mutating func toggle(_ source: Source) { sources.toggle(source) }
    public mutating func toggle(_ goal: Goal) { goals.toggle(goal) }
    /// The iPhone in hand stays chosen.
    public mutating func toggle(_ device: Device) {
        guard device != .iphone else { return }
        devices.toggle(device)
    }
    /// "Juste moi" excludes the others, and any other choice drops it.
    public mutating func toggle(_ person: People) {
        if people.contains(person) {
            people.removeAll { $0 == person }
        } else if person == .solo {
            people = [.solo]
        } else {
            people.removeAll { $0 == .solo }
            people.append(person)
        }
    }

    /// The questions answered, the first name counted as one (the plan says "tes N réponses").
    public var answerCount: Int {
        [!firstName.isEmpty, !sources.isEmpty, !goals.isEmpty, reuse != nil, devices.count > 1, !people.isEmpty]
            .filter { $0 }.count
    }
}

private extension Array where Element: Equatable {
    mutating func toggle(_ value: Element) {
        if let index = firstIndex(of: value) { remove(at: index) } else { append(value) }
    }
}

/// What Watchtower found in the items just imported, kept as counts only (no item, no site).
public struct OnboardingFindings: Codable, Equatable, Sendable {
    public var analyzed: Int
    public var score: Int
    /// Items with a password seen in a breach, on a breached site or an exposed sign-in account.
    public var leaks: Int
    public var reused: Int
    public var weak: Int
    /// Sites that offer two-step codes the item lacks.
    public var twoFactor: Int
    /// Score points each fix brings back, from the core's weights (spec 3.5): a finding removes
    /// its weight from one item's health, the score is the mean health.
    public var leakPoints: Int
    public var reusedPoints: Int
    public var weakPoints: Int
    public var twoFactorPoints: Int

    public init(
        analyzed: Int, score: Int, leaks: Int, reused: Int, weak: Int, twoFactor: Int,
        leakPoints: Int = 0, reusedPoints: Int = 0, weakPoints: Int = 0, twoFactorPoints: Int = 0
    ) {
        self.analyzed = analyzed
        self.score = score
        self.leaks = leaks
        self.reused = reused
        self.weak = weak
        self.twoFactor = twoFactor
        self.leakPoints = leakPoints
        self.reusedPoints = reusedPoints
        self.weakPoints = weakPoints
        self.twoFactorPoints = twoFactorPoints
    }

    /// Counts and points of a report. Each check's findings times its weight (hundredths of an
    /// item's health) over the items analyzed; when an item's penalties pass its whole health the
    /// sum would overshoot, so the points are scaled down to the score actually missing.
    public init(report: FfiWatchtowerReport) {
        func check(_ ids: [String]) -> [FfiWatchtowerCheck] { report.checks.filter { ids.contains($0.check) } }
        func items(_ ids: [String]) -> Int { Set(check(ids).flatMap(\.itemIds)).count }
        func penalty(_ ids: [String], weight: Double) -> Double {
            Double(check(ids).reduce(0) { $0 + Int($1.findings) }) * weight
        }
        let analyzed = max(Int(report.itemsAnalyzed), 0)
        let score = Int(report.score)
        let leakIDs = ["compromised", "breached_site", "provider_exposed"]
        let raw: [Double] = [
            penalty(["compromised", "provider_exposed"], weight: 1) + penalty(["breached_site"], weight: 0.5),
            penalty(["reused"], weight: 0.5),
            penalty(["weak"], weight: 0.5),
            penalty(["missing_2fa"], weight: 0.1),
        ].map { analyzed > 0 ? $0 * 100 / Double(analyzed) : 0 }
        let missing = Double(max(100 - score, 0))
        let total = raw.reduce(0, +)
        let scale = total > missing && total > 0 ? missing / total : 1
        let points = raw.map { Int(($0 * scale).rounded()) }
        self.init(
            analyzed: analyzed, score: score, leaks: items(leakIDs), reused: items(["reused"]),
            weak: items(["weak"]), twoFactor: items(["missing_2fa"]),
            leakPoints: points[0], reusedPoints: points[1], weakPoints: points[2], twoFactorPoints: points[3])
    }
}

/// The personal plan built from the answers and the findings, shown after the wow, signed, quoted
/// in the founder letter and kept as the plan card of Accueil.
public struct OnboardingPlan: Codable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable {
        case leaks, reused, weak, twoFactor, importItems, autofill, mac, watch, family, couple, team, travel
    }

    public struct Step: Codable, Equatable, Identifiable, Sendable {
        public var kind: Kind
        /// Items concerned (leaks, reused, weak, two-step codes), 0 otherwise.
        public var count: Int
        /// Score points the step brings back, 0 when it does not move the score.
        public var points: Int
        /// Rough time it takes, in minutes.
        public var minutes: Int
        public var id: String { kind.rawValue }
    }

    public enum Postscript: String, Codable, Sendable { case reuseSurprise, travel, family, fallback }

    public var steps: [Step]
    /// Today's score and the one the plan leads to in 7 days; nil without an import.
    public var from: Int?
    public var to: Int?
    /// Steps ticked on Accueil.
    public var done: Set<String> = []

    /// Keep the original order and let later tasks take the place of completed ones.
    public var nextSteps: [Step] {
        Array(steps.lazy.filter { !done.contains($0.id) }.prefix(3))
    }
    /// Reused passwords found, for the letter's P.S.
    public var reusedFound: Int
    public var leaksFound: Int

    /// Most steps the plan holds (the plan screen shows four, Accueil three).
    public static let maxSteps = 5

    public static func build(answers: OnboardingAnswers, findings: OnboardingFindings?) -> OnboardingPlan {
        var steps: [Step] = []
        let codesFirst = answers.goals.contains(.codes)
        if let f = findings {
            if f.leaks > 0 { steps.append(Step(kind: .leaks, count: f.leaks, points: f.leakPoints, minutes: max(1, f.leaks))) }
            if f.reused > 0 {
                steps.append(Step(kind: .reused, count: f.reused, points: f.reusedPoints, minutes: max(1, (f.reused + 1) / 2)))
            }
            let weak = f.weak > 0
                ? Step(kind: .weak, count: f.weak, points: f.weakPoints, minutes: max(1, (f.weak + 1) / 2)) : nil
            let codes = f.twoFactor > 0
                ? Step(kind: .twoFactor, count: f.twoFactor, points: f.twoFactorPoints, minutes: max(1, f.twoFactor)) : nil
            // The goal "Codes de vérification" puts the codes before the weak passwords.
            for step in (codesFirst ? [codes, weak] : [weak, codes]).compactMap({ $0 }) { steps.append(step) }
        } else {
            steps.append(Step(kind: .importItems, count: 0, points: 0, minutes: 1))
        }
        // The fixes that raise the score come first; at most three of them so the answers show.
        var fixes = Array(steps.prefix(3))
        var extras: [Step] = []
        if answers.goals.contains(.remember) { extras.append(Step(kind: .autofill, count: 0, points: 0, minutes: 1)) }
        if answers.devices.contains(.mac) {
            extras.append(Step(kind: .mac, count: 0, points: 0, minutes: 1))
        } else if answers.devices.contains(.watch) {
            extras.append(Step(kind: .watch, count: 0, points: 0, minutes: 1))
        }
        if answers.people.contains(.family) {
            extras.append(Step(kind: .family, count: 0, points: 0, minutes: 2))
        } else if answers.people.contains(.couple) {
            extras.append(Step(kind: .couple, count: 0, points: 0, minutes: 2))
        } else if answers.people.contains(.team) {
            extras.append(Step(kind: .team, count: 0, points: 0, minutes: 3))
        }
        if answers.goals.contains(.travel) { extras.append(Step(kind: .travel, count: 0, points: 0, minutes: 1)) }
        // Room left: the fourth fix comes back after the answers' steps.
        let leftover = Array(steps.dropFirst(3))
        fixes += extras
        fixes += leftover
        let chosen = Array(fixes.prefix(maxSteps))
        let from = findings?.score
        let to = from.map { min(100, $0 + chosen.reduce(0) { $0 + $1.points }) }
        return OnboardingPlan(
            steps: chosen, from: from, to: to, reusedFound: findings?.reused ?? 0, leaksFound: findings?.leaks ?? 0)
    }

    /// The score after the ticked steps (Accueil's chip).
    public var currentScore: Int? {
        guard let from else { return nil }
        return min(100, from + steps.filter { done.contains($0.id) }.reduce(0) { $0 + $1.points })
    }

    /// The commitments signed by holding the button: two or three lines built from the plan.
    public enum Commitment: String, Codable, Sendable { case fixLeaks, onePerAccount, importItems, keepSecretKey }

    public var commitments: [Commitment] {
        var lines: [Commitment] = []
        if from == nil {
            lines.append(.importItems)
        } else {
            if leaksFound > 0 { lines.append(.fixLeaks) }
            lines.append(.onePerAccount)
        }
        lines.append(.keepSecretKey)
        return lines
    }

    /// The letter's P.S.: the first that applies.
    public func postscript(for answers: OnboardingAnswers) -> Postscript {
        if answers.reuse == .never, reusedFound > 0 { return .reuseSurprise }
        if answers.goals.contains(.travel) { return .travel }
        if answers.people.contains(.family) { return .family }
        return .fallback
    }
}
