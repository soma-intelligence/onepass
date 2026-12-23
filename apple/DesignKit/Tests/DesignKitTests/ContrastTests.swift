import SwiftUI
import Testing

@testable import DesignKit

/// The contrast of docs/design-rules.md 3.6, measured on the tokens: 4.5:1 for a text role, 3:1 for a
/// symbol role, on every surface role, in light, dark and Increase Contrast.
@Suite("Contrast")
struct ContrastTests {
    private typealias RX = Theme.RX
    private typealias Palette = Theme.RX.Palette

    private struct Look: CustomStringConvertible {
        let scheme: ColorScheme
        let increased: Bool
        var description: String { "\(scheme)\(increased ? ", Increase Contrast" : "")" }
    }

    private let looks = [
        Look(scheme: .light, increased: false), Look(scheme: .dark, increased: false),
        Look(scheme: .light, increased: true), Look(scheme: .dark, increased: true),
    ]
    private let surfaces: [(name: String, token: RX.Token)] = [
        ("page", Palette.pageBackground), ("card", Palette.cardBackground), ("raised", Palette.raisedBackground),
        ("field", Palette.field),
    ]
    private let states: [(name: String, token: RX.Token)] = [
        ("positive", Palette.positive), ("negative", Palette.negative), ("warning", Palette.warning),
    ]

    private func luminance(_ t: RX.Tone) -> Double {
        func channel(_ c: Double) -> Double { c <= 0.03928 ? c / 12.92 : pow((c + 0.055) / 1.055, 2.4) }
        return 0.2126 * channel(t.red) + 0.7152 * channel(t.green) + 0.0722 * channel(t.blue)
    }

    private func ratio(_ a: RX.Tone, _ b: RX.Tone) -> Double {
        let (x, y) = (luminance(a), luminance(b))
        return (max(x, y) + 0.05) / (min(x, y) + 0.05)
    }

    /// `top` at `alpha` over an opaque `ground`.
    private func over(_ top: RX.Tone, alpha: Double, _ ground: RX.Tone) -> RX.Tone {
        func mix(_ a: Double, _ b: Double) -> Double { a * alpha + b * (1 - alpha) }
        return RX.Tone(
            red: mix(top.red, ground.red), green: mix(top.green, ground.green), blue: mix(top.blue, ground.blue))
    }

    private func check(
        _ roles: [(name: String, token: RX.Token)], on surfaces: [(name: String, token: RX.Token)], atLeast minimum: Double
    ) {
        for look in looks {
            for role in roles {
                for surface in surfaces {
                    let value = ratio(
                        role.token.tone(for: look.scheme, increasedContrast: look.increased),
                        surface.token.tone(for: look.scheme, increasedContrast: look.increased))
                    #expect(value >= minimum, "\(role.name) on \(surface.name), \(look): \(value)")
                }
            }
        }
    }

    @Test func textRoles() {
        check(
            [("primary", Palette.textPrimary), ("secondary", Palette.textSecondary), ("accentText", Palette.accentText)]
                + states, on: surfaces, atLeast: 4.5)
    }

    @Test func symbolRoles() {
        check([("tertiary", Palette.textTertiary)], on: surfaces, atLeast: 3)
        // A fill on the page (a progress bar, a button). On a card, marks take `controlTint`.
        check([("accent", Palette.accent)], on: Array(surfaces.prefix(1)), atLeast: 3)
    }

    @Test func textOnTheAccent() {
        check([("onAccent", Palette.onAccent)], on: [("accent", Palette.accent)], atLeast: 4.5)
    }

    /// The tint of a window colors text buttons, and the track under a switch's white knob.
    @Test func controlTint() {
        check([("controlTint", Palette.controlTint)], on: surfaces, atLeast: 4.5)
        for scheme in [ColorScheme.light, .dark] {
            let track = Palette.controlTint.tone(for: scheme)
            #expect(ratio(RX.Tone(red: 1, green: 1, blue: 1), track) >= 3, "knob, \(scheme)")
        }
    }

    /// A state on its own tint (the fill of an alert), the secondary text beside it, and the accent
    /// text on the soft accent.
    @Test func textOnTints() {
        for look in looks {
            let card = Palette.cardBackground.tone(for: look.scheme, increasedContrast: look.increased)
            let secondary = Palette.textSecondary.tone(for: look.scheme, increasedContrast: look.increased)
            for state in states {
                let tone = state.token.tone(for: look.scheme, increasedContrast: look.increased)
                let tint = over(tone, alpha: 0.12, card)
                #expect(ratio(tone, tint) >= 4.5, "\(state.name) on its tint, \(look): \(ratio(tone, tint))")
                #expect(ratio(secondary, tint) >= 4.5, "secondary on \(state.name), \(look): \(ratio(secondary, tint))")
            }
            let soft = Palette.accentSoft.tone(for: look.scheme, increasedContrast: look.increased)
            let ground = over(soft, alpha: soft.alpha, card)
            let accent = Palette.accentText.tone(for: look.scheme, increasedContrast: look.increased)
            #expect(ratio(accent, ground) >= 4.5, "accentText on accentSoft, \(look): \(ratio(accent, ground))")
        }
    }

    /// Increase Contrast never lowers a role, and gives an outline 3:1.
    @Test func increaseContrastRaises() {
        for scheme in [ColorScheme.light, .dark] {
            let page = Palette.pageBackground.tone(for: scheme)
            for entry in Palette.all where !["bg", "tab", "on"].contains(entry.name.prefix { $0 != "." }) {
                guard entry.token.tone(for: scheme).alpha == 1 else { continue }
                #expect(
                    ratio(entry.token.tone(for: scheme, increasedContrast: true), page)
                        >= ratio(entry.token.tone(for: scheme), page), "\(entry.name) \(scheme)")
            }
            for surface in surfaces {
                let line = Palette.separator.tone(for: scheme, increasedContrast: true)
                #expect(ratio(line, surface.token.tone(for: scheme)) >= 3, "separator on \(surface.name) \(scheme)")
            }
        }
    }

    /// The white glyph on each disc of the iPhone Watchtower.
    @Test func discGlyphs() {
        for tone in RX.Disc.all {
            let value = ratio(RX.Tone(red: 1, green: 1, blue: 1), tone)
            #expect(value >= 3, "\(tone): \(value)")
        }
    }

    /// The initial of a vault, white or dark, on each of the vault colors.
    @Test func vaultInitials() {
        for name in VaultBadge.colorNames {
            let c = VaultBadge.color(named: name).resolve(in: EnvironmentValues())
            let ground = RX.Tone(red: Double(c.red), green: Double(c.green), blue: Double(c.blue))
            let ink = VaultBadge.usesDarkInk(on: name)
                ? Palette.textPrimary.light : RX.Tone(red: 1, green: 1, blue: 1)
            #expect(ratio(ink, ground) >= 3, "\(name): \(ratio(ink, ground))")
        }
    }
}
