#if os(iOS)
import DesignKit
import SwiftUI
import VaultKit

/// The founder letter: a page of text, in place when it opens. Its two buttons ("Ouvrir Cléon",
/// "Répondre à Quentin") are the bottom bar's.
struct FounderLetterStep: View {
    let model: OnboardingModel

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.l) {
            Text("onboarding.v2.letter.greeting \(model.personal.answers.firstName)")
                .font(.title2.bold())
                .accessibilityAddTraits(.isHeader)
            ForEach(Array(FounderLetter.paragraphs(model: model).enumerated()), id: \.offset) { _, paragraph in
                Text(verbatim: paragraph).fixedSize(horizontal: false, vertical: true)
            }
            Text(verbatim: "Quentin")
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("onboarding.v2.letter")
    }
}

/// The letter's text from the answers and the plan.
// DRAFT: Quentin rewrites this text
enum FounderLetter {
    @MainActor static func paragraphs(model: OnboardingModel) -> [String] {
        let answers = model.personal.answers
        let plan = model.personal.plan
        var out: [String] = []
        if let goal = answers.goals.first.flatMap(goalPhrase) {
            out.append(String(localized: "onboarding.v2.letter.goalOnly \(goal)"))
        }
        if let leaks = plan?.leaksFound, leaks > 0 {
            out.append(String(localized: "onboarding.v2.letter.leaksFirst \(leaks)"))
        } else if !model.personal.hasImport {
            out.append(answers.startsByHand
                ? String(localized: "onboarding.v2.letter.planFirstLogin")
                : String(localized: "onboarding.v2.letter.planImport"))
        }
        out.append(String(localized: "onboarding.v2.letter.why"))
        switch plan?.postscript(for: answers) ?? .fallback {
        case .travel: out.append(String(localized: "onboarding.v2.letter.psTravel"))
        case .family: out.append(String(localized: "onboarding.v2.letter.psFamily"))
        // The reuse habit is no longer asked.
        case .reuseSurprise, .fallback: out.append(String(localized: "onboarding.v2.letter.psFallback"))
        }
        return out
    }

    /// Nil: a goal the question no longer offers.
    private static func goalPhrase(_ goal: OnboardingAnswers.Goal) -> String? {
        switch goal {
        case .remember: String(localized: "onboarding.v2.letter.goal.remember")
        case .codes: String(localized: "onboarding.v2.letter.goal.codes")
        case .travel: String(localized: "onboarding.v2.letter.goal.travel")
        case .exposed, .share: nil
        }
    }

    /// The reply opens Mail to Quentin; it carries no data of the person.
    static let replyURL = URL(string: "mailto:quentin@somalabs.me?subject=Cl%C3%A9on")!
}
#endif
