import Foundation
import Testing

@testable import VaultKit

/// 2026-11-29: expiry dates are judged against this day.
private let now = Date(timeIntervalSince1970: 1_795_900_000)

@Suite struct CardTextParserTests {
    @Test func luhn() {
        #expect(CardTextParser.luhn("4111111111111111"))
        #expect(CardTextParser.luhn("378282246310005"))
        #expect(CardTextParser.luhn("5555555555554444"))
        #expect(!CardTextParser.luhn("4111111111111112"))
    }

    @Test func virtualCardScreenshot() throws {
        let lines = [
            "9:41", "Cartes", "Carte virtuelle", "VISA", "Débit",
            "4111 1111 1111 1111", "Expire fin", "08/29", "CVV", "123", "QUENTIN CARON", "Copier",
        ]
        let card = try #require(CardTextParser.parse(lines: lines, now: now))
        #expect(card.number == "4111111111111111")
        #expect(card.expiryMonth == 8)
        #expect(card.expiryYear == 2029)
        #expect(card.cvv == "123")
        #expect(card.cardholder == "QUENTIN CARON")
        #expect(card.cardType == "Débit")
        #expect(card.groupedNumber == "4111 1111 1111 1111")
        #expect(card.last4 == "1111")
    }

    @Test func labelsOnOneLine() throws {
        let card = try #require(
            CardTextParser.parse(
                text: "Numéro de carte : 5555-5555-5555-4444\nDate d'expiration : 11/2027  CVC : 987\nTitulaire : Camille Durand",
                now: now))
        #expect(card.number == "5555555555554444")
        #expect(card.expiryMonth == 11)
        #expect(card.expiryYear == 2027)
        #expect(card.cvv == "987")
        #expect(card.cardholder == "Camille Durand")
    }

    @Test func numberSplitOverTwoLines() throws {
        let card = try #require(CardTextParser.parse(lines: ["4111 1111", "1111 1111", "12/30"], now: now))
        #expect(card.number == "4111111111111111")
        #expect(card.expiryYear == 2030)
    }

    @Test func amexFourDigitCode() throws {
        let card = try #require(
            CardTextParser.parse(lines: ["AMERICAN EXPRESS", "3782 822463 10005", "VALID THRU 04/28", "CID 4321"], now: now))
        #expect(card.number == "378282246310005")
        #expect(card.groupedNumber == "3782 822463 10005")
        #expect(card.cvv == "4321")
        #expect(card.expiryMonth == 4)
        #expect(card.cardholder == nil)
    }

    @Test func ocrLookalikes() throws {
        // "O" read for 0, "l" for 1, "S" for 5.
        let card = try #require(CardTextParser.parse(lines: ["4lll 1111 1111 1111", "O3/29"], now: now))
        #expect(card.number == "4111111111111111")
    }

    @Test func validFromIsNotExpiry() throws {
        let card = try #require(
            CardTextParser.parse(lines: ["4111 1111 1111 1111", "Valid from 01/24", "02/31"], now: now))
        #expect(card.expiryMonth == 2)
        #expect(card.expiryYear == 2031)
    }

    @Test func noCardWithoutValidNumber() {
        #expect(CardTextParser.parse(lines: ["4111 1111 1111 1112", "08/29"], now: now) == nil)
        #expect(CardTextParser.parse(lines: ["Solde 1 234,56 €", "Mes cartes"], now: now) == nil)
    }

    @Test func phoneNumberIsNotCvv() throws {
        let card = try #require(
            CardTextParser.parse(lines: ["4111 1111 1111 1111", "Code de sécurité", "456", "Service client 0800 123 456"], now: now))
        #expect(card.cvv == "456")
    }

    @Test func uiWordsAreNoName() throws {
        let card = try #require(CardTextParser.parse(lines: ["CARTE VIRTUELLE", "4111 1111 1111 1111", "MES CARTES"], now: now))
        #expect(card.cardholder == nil)
    }
}

@Suite struct ScannedCardDraftTests {
    private func value(_ draft: ItemDraft, _ id: String) -> FfiFieldValue? {
        draft.item.sections.flatMap(\.fields).first { $0.id == id }?.value
    }

    @Test func fillsTheCardTemplate() {
        var draft = ItemDraft(item: draftItem(.creditCard, title: ""))
        let card = ScannedCard(
            number: "4111111111111111", expiryMonth: 8, expiryYear: 2029, cvv: "123",
            cardholder: "QUENTIN CARON", cardType: "Débit")
        draft.apply(card, virtual: true)
        #expect(value(draft, "number") == .concealed(value: "4111 1111 1111 1111"))
        #expect(value(draft, "expiry") == .monthYear(year: 2029, month: 8))
        #expect(value(draft, "cvv") == .concealed(value: "123"))
        #expect(value(draft, "cardholder") == .text(value: "QUENTIN CARON"))
        #expect(value(draft, "card_type") == .menu(value: "Débit"))
        #expect(value(draft, "virtual") == .menu(value: "oui"))
    }

    @Test func keepsWhatTheScanDidNotRead() {
        var draft = ItemDraft(item: draftItem(.creditCard, title: ""))
        draft.apply(ScannedCard(number: "4111111111111111", cardholder: "CAMILLE DURAND"), virtual: false)
        draft.apply(ScannedCard(number: "5555555555554444"), virtual: false)
        #expect(value(draft, "cardholder") == .text(value: "CAMILLE DURAND"))
        #expect(value(draft, "number") == .concealed(value: "5555 5555 5555 4444"))
        #expect(value(draft, "virtual") != .menu(value: "oui"))
    }

    @Test func ignoresOtherTypes() {
        var draft = ItemDraft(item: draftItem(.login, title: ""))
        let before = draft.item
        draft.apply(ScannedCard(number: "4111111111111111"), virtual: true)
        #expect(draft.item == before)
    }
}
