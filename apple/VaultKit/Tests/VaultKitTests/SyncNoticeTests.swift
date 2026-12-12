import Foundation
import Testing

@testable import VaultKit

struct SyncNoticeTests {
    @Test func noProblemShowsNothing() {
        var notice = SyncNoticePolicy()
        notice.appear(.home)
        notice.update(.idle(lastSync: nil))
        #expect(notice.presentation(on: .home) == .none)
        notice.update(.syncing)
        #expect(notice.presentation(on: .items) == .none)
    }

    @Test func otherProblemsHaveTheirOwnCards() {
        #expect(SyncNoticePolicy.kind(of: .accountChanged) == nil)
        #expect(SyncNoticePolicy.kind(of: .refused(kind: "x")) == nil)
        #expect(SyncNoticePolicy.kind(of: .waitingForServer) == nil)
        #expect(SyncNoticePolicy.kind(of: .offline) == .offline)
        #expect(SyncNoticePolicy.kind(of: .error("boom")) == .failed)
    }

    @Test func firstOfflineShowsTheCardOnTheScreenInFrontOnly() {
        var notice = SyncNoticePolicy()
        notice.appear(.items)
        notice.appear(.home)
        notice.update(.offline)
        #expect(notice.presentation(on: .home) == .card)
        #expect(notice.presentation(on: .items) == .quiet)
    }

    @Test func aScreenAppearingLaterClaimsAPendingCard() {
        var notice = SyncNoticePolicy()
        notice.update(.offline)
        #expect(notice.presentation(on: .home) == .quiet)
        notice.appear(.items)
        #expect(notice.presentation(on: .items) == .card)
    }

    @Test func dismissedCardBecomesAQuietLine() {
        var notice = SyncNoticePolicy()
        notice.appear(.home)
        notice.update(.offline)
        notice.dismiss()
        #expect(notice.presentation(on: .home) == .quiet)
        notice.appear(.items)
        #expect(notice.presentation(on: .items) == .quiet)
    }

    @Test func leavingTheScreenSpendsTheCard() {
        var notice = SyncNoticePolicy()
        notice.appear(.home)
        notice.update(.offline)
        notice.disappear(.home)
        notice.appear(.items)
        #expect(notice.presentation(on: .items) == .quiet)
        notice.appear(.home)
        #expect(notice.presentation(on: .home) == .quiet)
    }

    @Test func offlineAgainLaterInTheSessionStaysQuiet() {
        var notice = SyncNoticePolicy()
        notice.appear(.home)
        notice.update(.offline)
        #expect(notice.presentation(on: .home) == .card)
        notice.update(.idle(lastSync: .now))
        #expect(notice.presentation(on: .home) == .none)
        notice.update(.offline)
        #expect(notice.presentation(on: .home) == .quiet)
    }

    @Test func offlineWithNoScreenVisibleIsNotSpent() {
        var notice = SyncNoticePolicy()
        notice.update(.offline)
        notice.update(.idle(lastSync: nil))
        notice.appear(.home)
        notice.update(.offline)
        #expect(notice.presentation(on: .home) == .card)
    }

    @Test func aFailureGetsItsOwnCardOnce() {
        var notice = SyncNoticePolicy()
        notice.appear(.home)
        notice.update(.offline)
        notice.dismiss()
        notice.update(.error("server said no"))
        #expect(notice.presentation(on: .home) == .card)
        // A new message for the same failure is not a new problem.
        notice.update(.error("server said no again"))
        #expect(notice.presentation(on: .home) == .card)
        notice.dismiss()
        notice.update(.idle(lastSync: nil))
        notice.update(.error("later"))
        #expect(notice.presentation(on: .home) == .quiet)
    }

    @Test func switchingFromOfflineToFailedSpendsTheOfflineCard() {
        var notice = SyncNoticePolicy()
        notice.appear(.home)
        notice.update(.offline)
        notice.update(.error("x"))
        #expect(notice.spent == [.offline])
        #expect(notice.presentation(on: .home) == .card)
        notice.update(.offline)
        #expect(notice.presentation(on: .home) == .quiet)
    }

    @Test func neverOnTwoScreensAtOnce() {
        var notice = SyncNoticePolicy()
        notice.appear(.home)
        notice.appear(.items)
        notice.update(.offline)
        let cards = [SyncNoticePolicy.Surface.home, .items].filter { notice.presentation(on: $0) == .card }
        #expect(cards == [.items])
    }
}
