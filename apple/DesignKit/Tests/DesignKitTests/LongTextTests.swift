import Foundation
import Testing
@testable import DesignKit

@Suite("LongText")
struct LongTextTests {
    @Test("A short note shows whole")
    func short() {
        #expect(LongText.preview("") == nil)
        #expect(LongText.preview("Compte principal du projet.") == nil)
        #expect(LongText.preview(Array(repeating: "ligne", count: LongText.previewLines).joined(separator: "\n")) == nil)
        #expect(LongText.preview(String(repeating: "mot ", count: 95)) == nil)
    }

    @Test("A note just over the limit is not folded for a few words")
    func slack() {
        let text = String(repeating: "mot ", count: LongText.previewCharacters / 4) + "encore quelques mots"
        #expect(LongText.preview(text) == nil)
    }

    @Test("A long note opens on its first words, cut between two of them")
    func long() throws {
        let text = String(repeating: "synthetic words ", count: 3_200)
        let preview = try #require(LongText.preview(text))
        #expect(preview.count <= LongText.previewCharacters + 1)
        #expect(preview.hasSuffix("synthetic…") || preview.hasSuffix("words…"))
        #expect(text.hasPrefix(preview.dropLast()))
    }

    @Test("Many short lines fold on the line limit")
    func lines() throws {
        let text = (1...200).map { "ligne \($0)" }.joined(separator: "\n")
        let preview = try #require(LongText.preview(text))
        #expect(preview.split(separator: "\n").count == LongText.previewLines)
        #expect(preview.hasSuffix("ligne \(LongText.previewLines)…"))
    }

    @Test("One word without a space is still cut")
    func oneWord() throws {
        let preview = try #require(LongText.preview(String(repeating: "x", count: 5_000)))
        #expect(preview.count == LongText.previewCharacters + 1)
    }

    @Test("Blocks stay small and lose no word")
    func blocks() {
        let line = String(repeating: "é mot 🙂 ", count: 900)
        let text = ["titre", "", line, "", "", "fin"].joined(separator: "\n")
        let blocks = LongText.blocks(text, limit: 1_000)
        #expect(blocks.count > 5)
        #expect(blocks.allSatisfy { $0.count <= 1_000 })
        #expect(blocks.joined().filter { !$0.isWhitespace } == text.filter { !$0.isWhitespace })
        #expect(LongText.blocks("a\n\nb") == ["a\n\nb"])
        #expect(LongText.blocks("") == [""] || LongText.blocks("") == [])
    }

    @Test("50 000 characters fold and split quickly")
    func speed() {
        let text = String(repeating: "0123456789 ", count: 4_546)
        let clock = ContinuousClock()
        let elapsed = clock.measure {
            _ = LongText.preview(text)
            _ = LongText.blocks(text)
        }
        #expect(elapsed < .milliseconds(500))
    }
}
