import Foundation

/// A long text (a note) shown without freezing the page: its first lines, then, once opened, blocks
/// small enough to be laid out one at a time. 50 000 characters in one `Text` took the whole main
/// thread on every layout pass.
public enum LongText {
    /// A text over either limit opens folded.
    public static let previewCharacters = 400
    public static let previewLines = 8
    /// What stays hidden must be worth a button: a text just over the limit shows whole.
    static let slackCharacters = 160

    /// The beginning of `text`, cut between two words, or nil when the whole text is short enough.
    public static func preview(_ text: String) -> String? {
        // O(1) for the common case, before any walk over the characters.
        if text.utf8.count <= previewLines { return nil }
        var end = text.startIndex
        var lines = 1, characters = 0
        while end < text.endIndex, characters < previewCharacters {
            if text[end].isNewline {
                guard lines < previewLines else { break }
                lines += 1
            }
            characters += 1
            end = text.index(after: end)
        }
        let rest = text[end...]
        if rest.allSatisfy(\.isWhitespace) { return nil }
        if characters + rest.prefix(slackCharacters + 1).count <= previewCharacters + slackCharacters,
            !rest.dropFirst().contains(where: \.isNewline)
        {
            return nil
        }
        var opening = text[..<end]
        // Not in the middle of a word, unless the text is one very long word.
        if let next = rest.first, !next.isWhitespace, let space = opening.lastIndex(where: \.isWhitespace),
            opening.distance(from: space, to: opening.endIndex) < 60
        {
            opening = opening[..<space]
        }
        while let last = opening.last, last.isWhitespace { opening.removeLast() }
        return opening + "…"
    }

    /// `text` in reading order, as whole lines grouped up to about `limit` characters; a longer line
    /// is cut between two words. Nothing is dropped but the line breaks and spaces at the cuts.
    public static func blocks(_ text: String, limit: Int = 1_500) -> [String] {
        var blocks: [String] = []
        var block = "", size = 0
        func close() {
            if size > 0 { blocks.append(block) }
            block = ""
            size = 0
        }
        for line in text.split(separator: "\n", omittingEmptySubsequences: false) {
            for (index, piece) in pieces(line, limit: limit).enumerated() {
                // Bytes, not characters: `count` walks the string, and a block only has to be small.
                let length = piece.utf8.count
                if index > 0 || (size > 0 && size + length > limit) { close() }
                if size > 0 { block += "\n" }
                block += piece
                // An empty line still counts, so it is kept inside the block.
                size += length + 1
            }
        }
        close()
        return blocks
    }

    private static func pieces(_ line: Substring, limit: Int) -> [Substring] {
        guard line.utf8.count > limit else { return [line] }
        var out: [Substring] = []
        var rest = line
        while rest.utf8.count > limit {
            guard var cut = rest.index(rest.startIndex, offsetBy: limit, limitedBy: rest.endIndex), cut < rest.endIndex
            else { break }
            if let space = rest[..<cut].lastIndex(where: \.isWhitespace), space > rest.startIndex { cut = space }
            out.append(rest[..<cut])
            rest = rest[cut...].drop(while: \.isWhitespace)
        }
        if !rest.isEmpty { out.append(rest) }
        return out
    }
}
