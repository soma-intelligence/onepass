import Foundation

/// What a screenshot of a card showed: a bank app's virtual card, a card photo, or text copied
/// from one. Every field is optional except the number: without a Luhn-valid number there is no
/// card. The values are secrets: they are never logged.
public struct ScannedCard: Equatable, Sendable {
    public var number: String
    public var expiryMonth: UInt8?
    public var expiryYear: UInt16?
    public var cvv: String?
    public var cardholder: String?
    /// "Crédit", "Débit" or "Prépayée" (the core's `card_type` menu), when the card says so.
    public var cardType: String?

    public init(
        number: String, expiryMonth: UInt8? = nil, expiryYear: UInt16? = nil, cvv: String? = nil,
        cardholder: String? = nil, cardType: String? = nil
    ) {
        self.number = number
        self.expiryMonth = expiryMonth
        self.expiryYear = expiryYear
        self.cvv = cvv
        self.cardholder = cardholder
        self.cardType = cardType
    }

    /// The number in groups of four (Amex: 4-6-5), as cards print it.
    public var groupedNumber: String {
        let sizes = number.count == 15 ? [4, 6, 5] : Array(repeating: 4, count: (number.count + 3) / 4)
        var out: [String] = []
        var rest = Substring(number)
        for size in sizes where !rest.isEmpty {
            out.append(String(rest.prefix(size)))
            rest = rest.dropFirst(size)
        }
        return out.joined(separator: " ")
    }

    public var last4: String { String(number.suffix(4)) }
}

/// Reads a card out of recognized text (Vision lines, top to bottom) or pasted text. Pure and
/// platform-independent, so every rule is tested without a camera.
public enum CardTextParser {
    /// The card in `lines`, nil without a Luhn-valid number of 13 to 19 digits.
    /// `now` decides which expiry dates are plausible (an expired one is still read, a date more
    /// than 20 years ahead or 10 years back is not an expiry).
    public static func parse(lines rawLines: [String], now: Date = Date()) -> ScannedCard? {
        let lines = rawLines.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        guard let number = findNumber(in: lines) else { return nil }
        var card = ScannedCard(number: number)
        if let (month, year) = findExpiry(in: lines, now: now) {
            card.expiryMonth = month
            card.expiryYear = year
        }
        card.cvv = findCVV(in: lines, number: number)
        card.cardholder = findCardholder(in: lines)
        card.cardType = findType(in: lines)
        return card
    }

    /// Pasted text: split on new lines, then parsed as recognized lines.
    public static func parse(text: String, now: Date = Date()) -> ScannedCard? {
        parse(lines: text.components(separatedBy: .newlines), now: now)
    }

    // MARK: Number

    /// Letters OCR reads in place of digits on embossed or thin fonts.
    private static let digitLookalikes: [Character: Character] = [
        "O": "0", "o": "0", "D": "0", "Q": "0", "I": "1", "l": "1", "|": "1", "i": "1",
        "S": "5", "s": "5", "B": "8", "Z": "2", "z": "2",
    ]

    /// A run is digits (or look-alikes next to digits) with single spaces, dashes or dots between.
    static func findNumber(in lines: [String]) -> String? {
        var candidates: [String] = []
        // Line by line first, then each line joined with the next: some apps split the number
        // over two lines ("4970 1012" / "3459 7890").
        for line in lines { candidates += digitRuns(in: line) }
        for (a, b) in zip(lines, lines.dropFirst()) { candidates += digitRuns(in: a + " " + b) }
        let valid = candidates.filter { (13...19).contains($0.count) && luhn($0) }
        // 16 digits is by far the common length; then the longest.
        return valid.first { $0.count == 16 } ?? valid.max { $0.count < $1.count }
    }

    /// Every maximal run of digit groups in `line`, digits only. Look-alike letters count only
    /// inside a group that holds real digits, so words are never read as digits.
    static func digitRuns(in line: String) -> [String] {
        let tokens = line.split(whereSeparator: { $0 == " " || $0 == "-" || $0 == "." || $0 == "\u{00A0}" })
        var runs: [String] = []
        var current = ""
        func flush() {
            if !current.isEmpty { runs.append(current) }
            current = ""
        }
        for token in tokens {
            let realDigits = token.filter(\.isASCIIDigit).count
            let mapped = String(token.map { $0.isASCIIDigit ? $0 : (digitLookalikes[$0] ?? $0) })
            // A short group with one real digit may be OCR's "4lll"; a long one needs two.
            let enough = realDigits >= 2 || (realDigits == 1 && token.count <= 6)
            if enough, mapped.allSatisfy(\.isASCIIDigit) {
                current += mapped
                // A run of 20 or more digits is no card number: start over from this group.
                if current.count > 19 { current = mapped }
            } else {
                flush()
            }
        }
        flush()
        // A run longer than a card number may hold one at its start (a number glued to a code).
        return runs.flatMap { run -> [String] in
            guard run.count > 19 else { return [run] }
            return (13...19).map { String(run.prefix($0)) }
        }
    }

    public static func luhn(_ digits: String) -> Bool {
        guard digits.count >= 2, digits.allSatisfy(\.isASCIIDigit) else { return false }
        var sum = 0
        for (i, ch) in digits.reversed().enumerated() {
            var d = Int(ch.asciiValue! - 48)
            if i % 2 == 1 {
                d *= 2
                if d > 9 { d -= 9 }
            }
            sum += d
        }
        return sum % 10 == 0
    }

    // MARK: Expiry

    private static let expiryLabels = [
        "exp", "valid thru", "valid until", "good thru", "valable", "fin de validit", "date d'expiration",
        "expire", "échéance", "echeance", "mm/aa", "mm/yy", "validité", "validite",
    ]
    private static let fromLabels = ["valid from", "member since", "depuis", "émise", "emise", "valable dès", "du "]

    /// MM/YY, MM/YYYY, MM-YY, MM.YY (a space around the separator is fine). The one after an
    /// expiry label wins, then the latest date that is not after a "valid from" label.
    static func findExpiry(in lines: [String], now: Date) -> (UInt8, UInt16)? {
        let calendar = Calendar(identifier: .gregorian)
        let thisYear = calendar.component(.year, from: now)
        let pattern = #"(?<!\d)(0?[1-9]|1[0-2])\s?[/\-.]\s?((?:20)?\d{2})(?!\d)"#
        var found: [(month: UInt8, year: UInt16, labelled: Bool, from: Bool)] = []
        for (i, line) in lines.enumerated() {
            // A label alone on the line above ("Expire fin" then "02/31") names this date; a line
            // above that holds its own date ("Valid from 01/24") does not.
            let above = i > 0 ? lines[i - 1] : ""
            let previous = matches(pattern, in: above).isEmpty ? above.lowercased() : ""
            for match in matches(pattern, in: line) {
                guard let month = UInt8(match.groups[0]), let rawYear = Int(match.groups[1]) else { continue }
                let year = rawYear < 100 ? 2000 + rawYear : rawYear
                guard (thisYear - 10...thisYear + 20).contains(year) else { continue }
                let before = String(line[..<match.start]).lowercased()
                let context = before.isEmpty ? previous : before
                let labelled = expiryLabels.contains { context.contains($0) }
                let from = fromLabels.contains { context.contains($0) }
                found.append((month, UInt16(year), labelled, from))
            }
        }
        if let labelled = found.first(where: { $0.labelled && !$0.from }) {
            return (labelled.month, labelled.year)
        }
        let plain = found.filter { !$0.from }
        let best = plain.max { ($0.year, $0.month) < ($1.year, $1.month) }
        return best.map { ($0.month, $0.year) }
    }

    // MARK: CVV

    private static let cvvLabels = [
        "cvv", "cvc", "cvn", "cid", "csc", "cryptogramme", "crypto", "code de sécurité",
        "code de securite", "security code", "code sécurité", "card verification",
    ]

    /// Three or four digits on the line of a CVV label (after it) or on the next line.
    static func findCVV(in lines: [String], number: String) -> String? {
        let code = #"(?<![\d/])(\d{3,4})(?![\d/])"#
        for (i, line) in lines.enumerated() {
            let lower = line.lowercased()
            guard let label = cvvLabels.compactMap({ lower.range(of: $0) }).min(by: { $0.lowerBound < $1.lowerBound })
            else { continue }
            let offset = lower.distance(from: lower.startIndex, to: label.upperBound)
            let after = String(line.dropFirst(offset))
            if let m = matches(code, in: after).first { return m.groups[0] }
            if i + 1 < lines.count {
                let next = lines[i + 1]
                let digits = next.filter(\.isASCIIDigit)
                if (3...4).contains(digits.count), next.count <= 8, !number.hasSuffix(digits) {
                    return digits
                }
            }
        }
        return nil
    }

    // MARK: Cardholder

    private static let holderLabels = ["titulaire", "cardholder", "card holder", "name", "nom", "porteur"]

    /// Words that are on cards but never a name.
    private static let notNames: Set<String> = [
        "VISA", "MASTERCARD", "MASTER", "CARD", "CARTE", "DEBIT", "DÉBIT", "CREDIT", "CRÉDIT",
        "PREPAID", "PRÉPAYÉE", "PREPAYEE", "VIRTUAL", "VIRTUELLE", "VIRTUEL", "PLATINUM", "GOLD",
        "PREMIER", "INFINITE", "BUSINESS", "WORLD", "ELITE", "SIGNATURE", "CLASSIC", "STANDARD",
        "PREMIUM", "METAL", "BANK", "BANQUE", "VALID", "THRU", "EXPIRES", "EXP", "CVV", "CVC",
        "AMERICAN", "EXPRESS", "DISCOVER", "MAESTRO", "ELECTRON", "UNIONPAY", "JCB", "CB",
        "CONTACTLESS", "SANS", "CONTACT", "COPY", "COPIER", "COPIÉ", "AFFICHER", "MASQUER",
        "SHOW", "HIDE", "DETAILS", "DÉTAILS", "NUMÉRO", "NUMERO", "NUMBER", "DATE", "CODE",
        "MA", "MY", "MES", "CARTES", "CARDS", "REVOLUT", "QONTO", "LYDIA", "SUMERIA", "BOURSORAMA",
        "N26", "WISE", "MONZO", "CHASE", "AMEX", "APPLE", "PAY", "WALLET", "SHINE", "BUNQ",
        "FORTUNEO", "HELLO", "ONLINE", "PAIEMENT", "PAYMENT", "UNIQUE", "USAGE", "SINGLE", "USE",
        "PHYSICAL", "PHYSIQUE", "TITULAIRE", "CARDHOLDER", "NAME", "NOM", "PORTEUR", "SÉCURITÉ",
        "SECURITY", "EXPIRATION", "ÉCHÉANCE", "LIMIT", "PLAFOND", "SOLDE", "BALANCE", "FROZEN",
        "GELÉE", "BLOQUÉE", "ACTIVE",
    ]

    /// The text after a holder label, else a line of 2 to 4 words of letters only (most often
    /// capitals, as embossed) that is not a card word.
    static func findCardholder(in lines: [String]) -> String? {
        for (i, line) in lines.enumerated() {
            let lower = line.lowercased()
            guard let label = holderLabels.first(where: { lower.hasPrefix($0) }) else { continue }
            let rest = line.dropFirst(label.count).trimmingCharacters(in: CharacterSet(charactersIn: " :-"))
            if let name = nameLike(rest) { return name }
            if i + 1 < lines.count, let name = nameLike(lines[i + 1]) { return name }
        }
        for line in lines where line == line.uppercased() {
            if let name = nameLike(line) { return name }
        }
        return nil
    }

    private static func nameLike(_ text: String) -> String? {
        let words = text.split(separator: " ").map(String.init)
        guard (2...4).contains(words.count) else { return nil }
        let allowed = CharacterSet.letters.union(CharacterSet(charactersIn: "-'’."))
        for word in words {
            guard word.count >= 1, word.unicodeScalars.allSatisfy(allowed.contains),
                word.contains(where: \.isLetter)
            else { return nil }
            if notNames.contains(word.uppercased()) { return nil }
        }
        // Two one-letter words is no name ("M. A").
        guard words.filter({ $0.count > 2 }).count >= 1 else { return nil }
        return text.trimmingCharacters(in: .whitespaces)
    }

    // MARK: Regular expressions

    /// NSRegularExpression, for the look-behinds Swift's Regex does not take.
    private static func matches(_ pattern: String, in text: String) -> [(start: String.Index, groups: [String])] {
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return [] }
        let range = NSRange(text.startIndex..., in: text)
        return regex.matches(in: text, range: range).compactMap { result in
            guard let whole = Range(result.range, in: text) else { return nil }
            let groups = (1..<result.numberOfRanges).map { i in
                Range(result.range(at: i), in: text).map { String(text[$0]) } ?? ""
            }
            return (whole.lowerBound, groups)
        }
    }

    // MARK: Type

    static func findType(in lines: [String]) -> String? {
        let text = lines.joined(separator: " ").lowercased()
        if text.contains("prepaid") || text.contains("prépayée") || text.contains("prepayee") { return "Prépayée" }
        if text.contains("debit") || text.contains("débit") { return "Débit" }
        if text.contains("credit") || text.contains("crédit") { return "Crédit" }
        return nil
    }
}

extension Character {
    fileprivate var isASCIIDigit: Bool { isASCII && isNumber }
}
