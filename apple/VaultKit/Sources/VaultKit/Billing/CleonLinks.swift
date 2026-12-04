import Foundation

/// The links of the paywall. Apple requires working terms and privacy links beside the purchase
/// buttons (guideline 3.1.2).
public enum CleonLinks {
    /// Apple's standard license agreement: Cléon has no terms page of its own, and a page that does
    /// not exist is a rejection.
    public static let terms = URL(string: "https://www.apple.com/legal/internet-services/itunes/dev/stdeula/")!
    public static let privacy = URL(string: "https://somalabs.me/onepass/privacy")!
    /// For teams, on the Business variant of the paywall only (never next to the purchase buttons:
    /// a buy link to the outside is a steering risk, guideline 3.1.1). Publishing the page is a
    /// founder step.
    public static let team = URL(string: "https://somalabs.me/onepass/business")!
}
