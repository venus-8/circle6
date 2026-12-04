import Testing
@testable import Circle6Kit

@Suite("Nat64Route")
struct Nat64RouteTests {
    @Test func okNat64IsNat64() {
        #expect(Nat64Route.isNat64(current: "circle6-nat64", remembered: nil))
    }

    @Test func failedAfterNat64StaysNat64() {
        #expect(Nat64Route.isNat64(current: nil, remembered: "circle6-nat64"))
    }

    @Test func okOtherServiceAfterNat64IsDns64() {
        #expect(!Nat64Route.isNat64(current: "circle6-dns64", remembered: "circle6-nat64"))
    }

    @Test func nothingKnownIsDns64() {
        #expect(!Nat64Route.isNat64(current: nil, remembered: nil))
    }
}
