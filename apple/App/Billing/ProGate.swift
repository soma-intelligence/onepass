import Foundation
import VaultKit

/// Why the paywall opens: the locked feature, or nil when the person opened it from Réglages or
/// the Home card.
struct PaywallRequest: Identifiable, Equatable {
    let id = UUID()
    let feature: ProFeature?
}

extension AppModel {
    /// The one gate of Cleon Pro. Returns whether the plan allows the feature; when it does not,
    /// the paywall opens (never during the onboarding). Call sites do
    /// `guard model.unlock(.travelMode) else { return }`. Security is never gated through here.
    @discardableResult
    func unlock(_ feature: ProFeature) -> Bool {
        if entitlement.allows(feature) { return true }
        if !onboardingInProgress { paywall = PaywallRequest(feature: feature) }
        return false
    }
}
