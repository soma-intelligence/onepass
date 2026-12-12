import Foundation
import OnePassCore

extension ItemDraft {
    /// Fills a credit card's template fields from a scanned card: number, expiry, CVV, holder and
    /// type when read, and "Carte virtuelle" for a screenshot. A field the scan did not read keeps
    /// what it had, so typing first and scanning after loses nothing. No-op on another type.
    public mutating func apply(_ card: ScannedCard, virtual: Bool) {
        guard item.itemType == .creditCard else { return }
        set("number", .concealed(value: card.groupedNumber))
        if let month = card.expiryMonth, let year = card.expiryYear {
            set("expiry", .monthYear(year: year, month: month))
        }
        if let cvv = card.cvv { set("cvv", .concealed(value: cvv)) }
        if let holder = card.cardholder { set("cardholder", .text(value: holder)) }
        if let type = card.cardType { set("card_type", .menu(value: type)) }
        if virtual { set("virtual", .menu(value: "oui")) }
    }

    private mutating func set(_ fieldID: String, _ value: FfiFieldValue) {
        guard let section = item.sections.firstIndex(where: { $0.fields.contains { $0.id == fieldID } }),
            let field = item.sections[section].fields.firstIndex(where: { $0.id == fieldID })
        else { return }
        setValue(value, sectionID: item.sections[section].id, fieldIndex: field)
    }
}
