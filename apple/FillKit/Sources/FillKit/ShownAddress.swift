import CoreGraphics
import Foundation

/// One text shown on a page, with where it is (Accessibility coordinates, y down). Holds what the
/// person reads: never logged, dropped once the address is found.
public struct ShownText: Sendable, Equatable {
    public var text: String
    public var frame: CGRect
    /// What a text input holds (never a password's), stronger than a text around it.
    public var isField: Bool

    public init(_ text: String, frame: CGRect, isField: Bool = false) {
        self.text = text
        self.frame = frame
        self.isField = isField
    }
}

/// The account a password or code step says it is for: the one email address shown next to the
/// field, as Google and Microsoft do. The same rules as the extension's `shown-account.ts`. The
/// address leaves the helper as a salted hash only, and orders the logins, nothing else.
public enum ShownAddress {
    /// A page names the account above or beside the field; what is under it is help and legal text.
    static let above: CGFloat = 400
    static let beside: CGFloat = 480
    static let below: CGFloat = 120
    /// RFC 5321, and the most of one text that is read.
    static let maxAddress = 254
    static let maxText = 2000

    /// The one address near `field`, nil for none or for two different ones. An address in a text
    /// input (the identifier left in its field) wins over the texts.
    public static func near(field: CGRect, in texts: [ShownText]) -> String? {
        let close = texts.filter { isNear($0.frame, field) }
        for inputs in [true, false] {
            let found = close.filter { $0.isField == inputs }.flatMap { addresses(in: $0.text) }
            guard let first = found.first else { continue }
            let key = first.lowercased()
            return found.allSatisfy { $0.lowercased() == key } ? first : nil
        }
        return nil
    }

    static func isNear(_ text: CGRect, _ field: CGRect) -> Bool {
        guard text.width > 0, text.height > 0 else { return false }
        let aside = max(text.minX - field.maxX, field.minX - text.maxX)
        return field.minY - text.maxY <= above && text.minY - field.maxY <= below && aside <= beside
    }

    /// The addresses written in `text`, in order, the site's own mailboxes left out.
    static func addresses(in text: String) -> [String] {
        var tokens = [""]
        for scalar in text.unicodeScalars.prefix(maxText) where !scalar.properties.isDefaultIgnorableCodePoint {
            if belongs(scalar) {
                tokens[tokens.count - 1].unicodeScalars.append(scalar)
            } else if tokens.last != "" {
                tokens.append("")
            }
        }
        // The last word of a long text may be cut in two.
        if text.unicodeScalars.count > maxText { tokens.removeLast() }
        return tokens.compactMap { token in
            guard token.contains("@") else { return nil }
            var word = token[...]
            while let c = word.first, ".-".contains(c) { word.removeFirst() }
            while let c = word.last, "._%+-".contains(c) { word.removeLast() }
            let address = String(word)
            return isAddress(address) && !isSiteMailbox(address) ? address : nil
        }
    }

    /// Letters, digits and the signs of an address. A mask (`a•••z@example.com`) stays in the word, so
    /// it is refused whole instead of read as `z@example.com`; so is a letter that takes no space
    /// before an address in its script, which ends the word.
    private static func belongs(_ s: Unicode.Scalar) -> Bool {
        if "@._%+-*\u{2022}\u{25CF}\u{2219}\u{B7}\u{2026}".unicodeScalars.contains(s) { return true }
        guard s.properties.isAlphabetic || s.properties.numericType != nil || s.properties.generalCategory == .nonspacingMark
        else { return false }
        // Latin, Greek and Cyrillic: up to U+052F, and the Latin and Greek extensions.
        return s.value <= 0x052F || (0x1E00...0x1FFF).contains(s.value)
    }

    static func isAddress(_ s: String) -> Bool {
        guard s.utf8.count <= maxAddress else { return false }
        let halves = s.split(separator: "@", omittingEmptySubsequences: false)
        guard halves.count == 2, (1...64).contains(halves[0].count),
            halves[0].allSatisfy({ $0.isLetter || $0.isNumber || "._%+-".contains($0) })
        else { return false }
        let labels = halves[1].split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2, let top = labels.last, top.count >= 2, !top.allSatisfy(\.isNumber) else { return false }
        return labels.allSatisfy { label in
            (1...63).contains(label.count) && label.first != "-" && label.last != "-"
                && label.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" }
        }
    }

    /// Help and legal addresses name the site, not the person.
    private static func isSiteMailbox(_ address: String) -> Bool {
        guard let name = address.split(separator: "@").first?.lowercased() else { return false }
        return [
            "support", "help", "helpdesk", "contact", "info", "noreply", "no-reply", "privacy", "security", "abuse",
            "postmaster", "webmaster",
        ].contains(name)
    }
}
