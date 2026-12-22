import CoreGraphics
import Testing

@testable import FillKit

@Suite struct ShownAddressTests {
    private let password = CGRect(x: 500, y: 500, width: 360, height: 40)

    private func text(_ s: String, x: CGFloat = 500, y: CGFloat = 440, isField: Bool = false) -> ShownText {
        ShownText(s, frame: CGRect(x: x, y: y, width: 200, height: 20), isField: isField)
    }

    private func near(_ texts: ShownText...) -> String? { ShownAddress.near(field: password, in: texts) }

    @Test func googleAndMicrosoftPasswordSteps() {
        #expect(near(text("Welcome"), text("ana@example.com"), text("Enter your password")) == "ana@example.com")
        // Google's account button says more than the address.
        #expect(near(text("ana@example.com selected. Switch account")) == "ana@example.com")
        #expect(near(text("Bonjour Ana (ana.b+x@work.example.co.uk).")) == "ana.b+x@work.example.co.uk")
    }

    @Test func theSameAddressTwiceIsOne() {
        #expect(near(text("ana@example.com"), text("Ana@Example.com", y: 460)) == "ana@example.com")
    }

    @Test func twoAddressesAreNone() {
        #expect(near(text("ana@example.com"), text("bob@example.com", y: 460)) == nil)
        #expect(near(text("ana@example.com or bob@example.com")) == nil)
    }

    @Test func farTextDoesNotCount() {
        #expect(near(text("ana@example.com", y: 20)) == nil)
        #expect(near(text("ana@example.com", y: 700)) == nil)
        #expect(near(text("ana@example.com", x: 1400)) == nil)
        #expect(near(text("ana@example.com"), text("bob@example.com", y: 900)) == "ana@example.com")
        #expect(near(ShownText("ana@example.com", frame: .zero)) == nil)
    }

    @Test func theIdentifierFieldWins() {
        #expect(near(text("bob@example.com"), text("ana@example.com", isField: true)) == "ana@example.com")
        #expect(near(text("ana@example.com", isField: true), text("bob@example.com", y: 460, isField: true)) == nil)
        // A username that is no address is no hint here: the texts still count.
        #expect(near(text("ana@example.com"), text("ana", isField: true)) == "ana@example.com")
    }

    @Test func masksHelpAndHalfAddressesAreNone() {
        #expect(near(text("a\u{2022}\u{2022}\u{2022}a@example.com")) == nil)
        #expect(near(text("a***a@example.com")) == nil)
        #expect(near(text("support@example.com")) == nil)
        #expect(near(text("No-Reply@example.com")) == nil)
        #expect(near(text("@handle"), text("ana@localhost"), text("a@b@example.com"), text("ana@example.1")) == nil)
        #expect(near(text(String(repeating: "a", count: 70) + "@example.com")) == nil)
    }

    @Test func scriptsWithNoSpaces() {
        #expect(near(text("请输入ana@example.com的密码")) == "ana@example.com")
        #expect(near(text("ana\u{200B}@example.com")) == "ana@example.com")
    }
}

@Suite struct PillChoiceTests {
    private func match(_ exact: Bool, code: Bool = false) -> PillChoice.Match { .init(exact: exact, hasCode: code) }

    @Test func oneClickNeedsAnExactFirstLogin() {
        #expect(PillChoice.predicted([match(true), match(true)], for: .password) == 0)
        // A login of the parent domain, or found by a title: the picker.
        #expect(PillChoice.predicted([match(false), match(true)], for: .password) == nil)
        #expect(PillChoice.predicted([], for: .username) == nil)
    }

    @Test func codeFieldsOfferLoginsWithACode() {
        let logins = [match(true), match(true, code: true), match(false, code: true)]
        #expect(PillChoice.offered(logins, for: .oneTimeCode) == [1, 2])
        #expect(PillChoice.predicted(logins, for: .oneTimeCode) == 1)
        #expect(PillChoice.offered(logins, for: .password) == [0, 1, 2])
    }

    @Test func tileInkStaysReadable() {
        #expect(TileColor(hex: "#5856D6")?.wantsDarkInk == false)
        #expect(TileColor(hex: "#34C759")?.wantsDarkInk == true)
        #expect(TileColor(hex: "#FF9500")?.wantsDarkInk == true)
        for bad in ["", "5856D6", "#5856D", "#+856D6", "#GGGGGG", "red"] { #expect(TileColor(hex: bad) == nil, "\(bad)") }
    }

    @Test func pillLeavesRoomInTheField() {
        func width(_ ideal: CGFloat, in field: CGFloat) -> CGFloat {
            ScreenGeometry.pillWidth(ideal: ideal, least: 112, compact: 56, field: field)
        }
        #expect(width(200, in: 400) == 200)
        // The account is cut before it goes.
        #expect(width(200, in: 300) == 180)
        #expect(width(200, in: 160) == 56)
        // A short account shows whole where it fits.
        #expect(width(90, in: 160) == 90)
        #expect(width(90, in: 120) == 56)
    }
}
