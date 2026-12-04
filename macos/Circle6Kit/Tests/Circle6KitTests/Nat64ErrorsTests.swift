import Foundation
import Testing
@testable import Circle6Kit

private func json(_ text: String) throws -> JSONValue {
    try JSONValue.parse(Data(text.utf8))
}

@Suite("Nat64Errors")
struct Nat64ErrorsTests {
    @Test func nat64ErrorsSampleDecodes() throws {
        let report = try Nat64ErrorsReport(json: json("""
        {"minutes":5,"types":[{"type":"dial_timeout","count":9}],"destinations":{"items":[{"key":"192.0.2.1:443","count":4}],"other":0,"total":4},"clients":{"items":[{"key":"2001:db8::1","count":4}],"other":0,"total":4},"failed_total":40}
        """))
        #expect(report.minutes == 5)
        #expect(report.types == [Nat64ErrorType(type: "dial_timeout", count: 9)])
        #expect(report.types[0].displayName == "dial timeout")
        #expect(report.destinations == Nat64ErrorBucket(items: [Nat64ErrorItem(key: "192.0.2.1:443", count: 4)], other: 0, total: 4))
        #expect(report.destinations?.otherDisplayed == 0)
        #expect(report.clients == Nat64ErrorBucket(items: [Nat64ErrorItem(key: "2001:db8::1", count: 4)], other: 0, total: 4))
        #expect(report.failedTotal == 40)
    }

    @Test func nat64ErrorTypeNames() throws {
        let report = try Nat64ErrorsReport(json: json("""
        {"types":[
          {"type":"refused_non_global","count":1},{"type":"refused_own_address","count":1},
          {"type":"cap_dropped","count":1},{"type":"dial_timeout","count":1},
          {"type":"dial_refused","count":1},{"type":"dial_unreachable","count":1},
          {"type":"dial_other","count":1},{"type":"timeout","count":1}
        ]}
        """))
        #expect(report.types.map(\.displayName) == [
            "refused: not global", "refused: own address", "cap dropped", "dial timeout",
            "dial refused", "unreachable", "dial error", "timeout",
        ])
    }

    @Test func missingBucketsStayNilAndOtherFloorsAtZero() throws {
        let missing = try Nat64ErrorsReport(json: json("{}"))
        #expect(missing.minutes == 0)
        #expect(missing.types.isEmpty)
        #expect(missing.destinations == nil)
        #expect(missing.clients == nil)
        #expect(missing.failedTotal == nil)
        #expect(throws: ModelError.self) { try Nat64ErrorsReport(json: json("[]")) }

        let over = try Nat64ErrorsReport(json: json(
            #"{"destinations":{"items":[{"key":"a","count":4},{"key":"b","count":3}],"other":99,"total":5}}"#))
        #expect(over.destinations?.other == 99)
        #expect(over.destinations?.otherDisplayed == 0)
        #expect(Nat64OtherRow.remainder(total: 10, shown: [4, 3]) == 3)
    }

    @Test func dns64KeysAreIgnored() throws {
        let report = try Nat64ErrorsReport(json: json("""
        {"minutes":5,"upstreams":[{"upstream":"tls://[2001:db8::53]:853#dns.example","errors":12}],"types":[{"type":"timeout","count":9}],"domains":{"items":[{"key":"example.com.","count":4}],"other":0,"total":4},"attempts_total":40}
        """))
        #expect(report.types == [Nat64ErrorType(type: "timeout", count: 9)])
        #expect(report.destinations == nil)
        #expect(report.clients == nil)
        #expect(report.failedTotal == nil)
    }
}
