import Foundation
import Testing
@testable import Circle6Kit

@Suite("RefreshStatus")
struct RefreshStatusTests {
    private let t1 = Date(timeIntervalSince1970: 1000)
    private let t2 = Date(timeIntervalSince1970: 2000)

    @Test func startsIdleWithoutTime() {
        let s = RefreshStatus()
        #expect(s.phase == .idle)
        #expect(s.lastGood == nil)
        #expect(!s.isRefreshing)
    }

    @Test func visibleFetchCycle() {
        var s = RefreshStatus()
        s.begin()
        #expect(s.isRefreshing)
        s.succeed(at: t1, celebrate: true)
        #expect(s.phase == .justUpdated)
        #expect(s.lastGood == t1)
        s.settle(token: s.token)
        #expect(s.phase == .idle)
    }

    @Test func silentPollKeepsIdleAndUpdatesTime() {
        var s = RefreshStatus()
        s.succeed(at: t1, celebrate: false)
        #expect(s.phase == .idle)
        #expect(s.lastGood == t1)
    }

    @Test func pollDoesNotCutShortJustUpdated() {
        var s = RefreshStatus()
        s.succeed(at: t1, celebrate: true)
        s.succeed(at: t2, celebrate: false)
        #expect(s.phase == .justUpdated)
        #expect(s.lastGood == t2)
    }

    @Test func errorKeepsLastGoodTime() {
        var s = RefreshStatus()
        s.succeed(at: t1, celebrate: false)
        s.fail("connection refused")
        #expect(s.phase == .error("connection refused"))
        #expect(s.lastGood == t1)
    }

    @Test func recoveryClearsError() {
        var s = RefreshStatus()
        s.fail("boom")
        s.succeed(at: t2, celebrate: false)
        #expect(s.phase == .idle)
        #expect(s.lastGood == t2)
    }

    @Test func errorWhileRefreshing() {
        var s = RefreshStatus()
        s.begin()
        s.fail("x")
        #expect(!s.isRefreshing)
    }

    @Test func staleSettleTokenIgnored() {
        var s = RefreshStatus()
        s.succeed(at: t1, celebrate: true)
        let old = s.token
        s.succeed(at: t2, celebrate: true)
        s.settle(token: old)
        #expect(s.phase == .justUpdated)
        s.settle(token: s.token)
        #expect(s.phase == .idle)
    }

    @Test func settleDoesNotTouchError() {
        var s = RefreshStatus()
        s.succeed(at: t1, celebrate: true)
        let token = s.token
        s.fail("late")
        s.settle(token: token)
        #expect(s.phase == .error("late"))
    }

    @Test func cancelOnlyEndsRefreshing() {
        var s = RefreshStatus()
        s.begin()
        s.cancel()
        #expect(s.phase == .idle)
        s.fail("e")
        s.cancel()
        #expect(s.phase == .error("e"))
    }
}
