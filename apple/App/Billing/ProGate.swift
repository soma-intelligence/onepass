import Foundation
import SwiftUI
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

extension View {
    /// Lets this view present the paywall. A sheet cannot present over another sheet, so every
    /// view that sits in a sheet (Réglages, the Travel Mode sheet, the Mac Réglages window)
    /// registers as a host; only the most recently shown host presents `model.paywall`.
    func paywallHost() -> some View { modifier(PaywallHost()) }
}

private struct PaywallHost: ViewModifier {
    @Environment(AppModel.self) private var model
    @State private var token = UUID()

    func body(content: Content) -> some View {
        content
            .sheet(item: Binding(
                // The offer switched off while a request waits: no paywall (OP-44).
                get: { model.paywallHosts.last == token && CleonOffer.active ? model.paywall : nil },
                set: { if $0 == nil { model.paywall = nil } }
            )) { request in
                CleonPaywall(request: request)
            }
            .onAppear { model.paywallHosts.append(token) }
            .onDisappear {
                // The host going away takes its paywall with it: a stale request must not pop up
                // later in another host.
                if model.paywallHosts.last == token { model.paywall = nil }
                model.paywallHosts.removeAll { $0 == token }
            }
    }
}
