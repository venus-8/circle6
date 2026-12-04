import Foundation
import Testing
@testable import Circle6Kit

@Suite("Nat64RefreshGate")
struct Nat64RefreshGateTests {
    @Test func metricsDisabledHidesTheSectionOnlyWhenTheGateIsHonoured() {
        #expect(Nat64RefreshGate.metricsOff(APIError.metricsDisabled, honorGate: true))
        #expect(!Nat64RefreshGate.metricsOff(APIError.metricsDisabled, honorGate: false))
    }

    @Test func otherErrorsStayToolbarErrors() {
        let http = APIError.http(status: 409, message: "something else")
        #expect(!Nat64RefreshGate.metricsOff(http, honorGate: true))
        #expect(!Nat64RefreshGate.metricsOff(APIError.unreachable("down"), honorGate: false))
    }
}
