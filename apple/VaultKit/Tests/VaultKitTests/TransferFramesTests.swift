import Foundation
import Testing

@testable import VaultKit

/// Wireless transfer frames (OP-18) through `VaultSession`.
@MainActor
@Suite("Transfer frames")
struct TransferFramesTests {
    @Test func framesForSavedItemsHideTheirContent() async throws {
        let harness = try SessionHarness()
        defer { harness.cleanUp() }
        let session = harness.makeSession()
        _ = try await session.createAccount(password: testPassword, displayName: "", mode: .personal)
        let item = try await addItem(session, title: "Projet Atlas")

        let links = try await session.transferFrames(itemIDs: [item.id])
        #expect(links.count == 1)
        #expect(links[0].hasPrefix("https://somalabs.me/t/#CT1.1.1."))
        #expect(!links[0].contains("Atlas"))
        #expect(TransferQRCode.image(for: links[0]) != nil)

        await #expect(throws: (any Error).self) {
            _ = try await session.transferFrames(itemIDs: [UUID().uuidString.lowercased()])
        }
    }
}
