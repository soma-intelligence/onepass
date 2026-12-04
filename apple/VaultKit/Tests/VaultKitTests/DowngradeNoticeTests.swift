import Foundation
import Testing

@testable import VaultKit

struct DowngradeNoticeTests {
    private func store() -> DowngradeNoticeStore {
        DowngradeNoticeStore(defaults: UserDefaults(suiteName: "DowngradeNoticeTests-\(UUID())")!)
    }

    @Test func listsWhatStoppedInAStableOrder() {
        let actions: [DowngradeAction] = [.resetAppearance, .stopMCP, .stopSSH, .disableAgents]
        #expect(DowngradeNotice.items(for: actions) == [.ssh, .mcp, .agents, .appearance])
    }

    @Test func theICloudOfferStopsNothing() {
        #expect(DowngradeNotice.items(for: [.offerICloudMigration]).isEmpty)
        #expect(DowngradeNotice.items(for: []).isEmpty)
    }

    @Test func recordedUntilDismissed() {
        let notices = store()
        #expect(notices.pending().isEmpty)
        notices.record([.stopSSH])
        notices.record([.resetAppearance, .stopSSH])
        #expect(notices.pending() == [.ssh, .appearance])
        notices.dismiss()
        #expect(notices.pending().isEmpty)
    }

    @Test func nothingStoppedLeavesThePendingNoticeAlone() {
        let notices = store()
        notices.record([.stopMCP])
        notices.record([.offerICloudMigration])
        notices.record([])
        #expect(notices.pending() == [.mcp])
    }

    @Test func unknownStoredItemsAreIgnored() {
        #expect(DowngradeNoticeStore.items(from: "ssh,future,mcp") == [.ssh, .mcp])
        #expect(DowngradeNoticeStore.items(from: "").isEmpty)
    }
}

struct CleonLinksTests {
    @Test func termsAreAppleStandardLicense() {
        #expect(CleonLinks.terms.absoluteString == "https://www.apple.com/legal/internet-services/itunes/dev/stdeula/")
    }

    @Test func everyLinkIsHTTPS() {
        for url in [CleonLinks.terms, CleonLinks.privacy, CleonLinks.team] { #expect(url.scheme == "https") }
        #expect(CleonLinks.privacy.host == "somalabs.me")
    }
}
