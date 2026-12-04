import Foundation

/// Every feature that sits behind a paid plan. The table of minimum tiers lives here, in one
/// place, so the apps never hard-code which plan unlocks what.
public enum ProFeature: String, CaseIterable, Sendable {
    case sharing, shareLink, travelMode, attachments, maskedEmail, developerTools
    case continuousWatchtower, cleonServerSync, appearance
    case familyVault, familyRecovery
    case organizations

    /// The lowest plan that unlocks this feature.
    public var minimumTier: PlanTier {
        switch self {
        case .familyVault, .familyRecovery: .family
        case .organizations: .business
        default: .pro
        }
    }
}
