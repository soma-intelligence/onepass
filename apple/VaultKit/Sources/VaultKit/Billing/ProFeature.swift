import Foundation

/// Every feature that sits behind a paid plan. The table of minimum tiers lives here, in one
/// place, so the apps never hard-code which plan unlocks what.
public enum ProFeature: String, CaseIterable, Sendable {
    case sharing, shareLink, travelMode, attachments, maskedEmail, developerTools
    case continuousWatchtower, cleonServerSync, appearance
    case familyVault, familyRecovery
    case organizations
    case privacySuite

    /// The lowest plan that unlocks this feature. Every case is listed: a new feature does not
    /// compile until someone chooses its plan.
    ///
    /// `familyRecovery` is a perk of Famille that nothing gates: a member enrolling in the family's
    /// recovery never pays (the organizer does, with the family vault).
    public var minimumTier: PlanTier {
        switch self {
        case .sharing, .shareLink, .travelMode, .attachments, .maskedEmail, .developerTools,
            .continuousWatchtower, .cleonServerSync, .appearance:
            .pro
        case .familyVault, .familyRecovery:
            .family
        case .organizations:
            .business
        case .privacySuite:
            .pro
        }
    }
}
