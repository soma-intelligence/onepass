import SwiftUI
import VaultKit

/// What the plan card of Réglages says about the plan this install runs on: the card's title and
/// the plan's name on its page. Free offers the upgrade; every other tier names the plan.
struct PlanSummary {
    let tier: PlanTier
    /// The card's line: the upgrade call to action, or the plan with its period or organisation.
    let title: Text
    /// The plan's name, big on the plan page.
    let name: Text
    /// The person has a subscription of their own the system can manage: not a lifetime purchase and
    /// not a family plan shared by an organizer.
    let managedByStore: Bool
}

extension AppModel {
    var planSummary: PlanSummary {
        let tier = entitlement.tier
        let managed = CleonProduct.isManageable(store.ownedProduct, familyShared: store.familySharedBy)
        switch tier {
        case .free:
            // swiftlint:disable:next db_unlocalized_string - product name, the same in every language
            return PlanSummary(tier: tier, title: Text("pro.settings.upgrade"), name: Text(verbatim: "Cleon"), managedByStore: false)
        case .pro:
            let title: Text
            switch store.ownedProduct?.kind {
            case .monthly?: title = Text("pro.settings.active.monthly")
            case .annual?: title = Text("pro.settings.active.annual")
            case .lifetime?: title = Text("pro.settings.active.lifetime")
            case nil: title = Text("pro.settings.name.pro")
            }
            return PlanSummary(tier: tier, title: title, name: Text("pro.settings.name.pro"), managedByStore: managed)
        case .family:
            let title = store.familySharedBy ? Text("pro.settings.familyShared") : Text("pro.settings.name.family")
            return PlanSummary(tier: tier, title: title, name: Text("pro.settings.name.family"), managedByStore: managed)
        case .business:
            let org = shownOrgSession?.state?.name ?? ""
            let title = org.isEmpty ? Text("pro.settings.name.business") : Text("pro.settings.business \(org)")
            return PlanSummary(tier: tier, title: title, name: Text("pro.settings.name.business"), managedByStore: managed)
        }
    }
}
