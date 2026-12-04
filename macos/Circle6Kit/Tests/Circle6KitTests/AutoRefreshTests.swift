import Testing
@testable import Circle6Kit

@Suite("AutoRefresh")
struct AutoRefreshTests {
    @Test func clampPinsToRange() {
        #expect(AutoRefresh.clamp(4) == 5)
        #expect(AutoRefresh.clamp(10) == 10)
        #expect(AutoRefresh.clamp(300) == 300)
        #expect(AutoRefresh.clamp(301) == 300)
    }
}
