import Foundation
import Testing
@testable import Circle6Kit

private func json(_ text: String) throws -> JSONValue {
    try JSONValue.parse(Data(text.utf8))
}

@Suite("ErrorsReport")
struct ErrorsReportTests {
    @Test func decodesOneOfEachAndIgnoresUnknownFields() throws {
        let report = try ErrorsReport(json: json("""
        {"minutes":5,"future":true,"upstreams":[
          {"upstream":"tls://[2001:db8::53]:853#dns.example","errors":12,"extra":1}
        ],"types":[{"type":"timeout","count":9}],
         "domains":{"items":[{"key":"example.com.","count":4,"x":1}],"other":2,"total":6},
         "upstreams_other":3}
        """))
        #expect(report.minutes == 5)
        #expect(report.upstreams == [UpstreamError(upstream: "tls://[2001:db8::53]:853#dns.example", errors: 12)])
        #expect(report.types == [ErrorTypeCount(type: "timeout", count: 9)])
        #expect(report.domains == ErrorDomains(items: [TopItem(key: "example.com.", count: 4)], other: 2, total: 6))
        #expect(report.upstreamsOther == 3)
        #expect(report.attemptsTotal == nil)
        #expect(report.windowAttempts == 9)
    }

    @Test func attemptsTotalIsNilWhenAbsentOrNullAndSetWhenPresent() throws {
        let seven = try ErrorsReport(json: json(
            #"{"attempts_total":7,"types":[{"type":"timeout","count":2},{"type":"servfail","count":1}]}"#))
        #expect(seven.attemptsTotal == 7)
        #expect(seven.windowAttempts == 3)

        let zero = try ErrorsReport(json: json(#"{"attempts_total":0}"#))
        #expect(zero.attemptsTotal == 0)
        #expect(zero.windowAttempts == 0)

        let null = try ErrorsReport(json: json(#"{"attempts_total":null,"types":[{"type":"timeout","count":4}]}"#))
        #expect(null.attemptsTotal == nil)
        #expect(null.windowAttempts == 4)
    }

    @Test func emptyArraysDecodeAndMissingArraysAreEmpty() throws {
        let empty = try ErrorsReport(json: json(
            #"{"minutes":5,"upstreams":[],"types":[],"domains":{"items":[],"other":0,"total":0},"upstreams_other":0}"#))
        #expect(empty.upstreams.isEmpty)
        #expect(empty.types.isEmpty)
        #expect(empty.domains.items.isEmpty)
        #expect(empty.domains.other == 0)
        #expect(empty.domains.total == 0)
        #expect(empty.upstreamsOther == 0)

        let missing = try ErrorsReport(json: json("{}"))
        #expect(missing.minutes == 0)
        #expect(missing.upstreams.isEmpty)
        #expect(missing.types.isEmpty)
        #expect(missing.domains.items.isEmpty)
        #expect(missing.domains.other == 0)
        #expect(missing.domains.total == 0)
        #expect(missing.upstreamsOther == 0)
        #expect(missing.attemptsTotal == nil)
        #expect(missing.windowAttempts == 0)
        #expect(throws: ModelError.self) { try ErrorsReport(json: json("[]")) }
    }

    /// dns64 sample from api-endpoints-dns64.md.
    @Test func dns64ErrorsSampleDecodesAsBefore() throws {
        let report = try ErrorsReport(json: json("""
        {"minutes":5,"upstreams":[{"upstream":"tls://[2001:db8::53]:853#dns.example","errors":12}],"types":[{"type":"timeout","count":9}],"domains":{"items":[{"key":"example.com.","count":4}],"other":0,"total":4},"upstreams_other":0,"attempts_total":40}
        """))
        #expect(report.upstreams == [UpstreamError(upstream: "tls://[2001:db8::53]:853#dns.example", errors: 12)])
        #expect(report.types == [ErrorTypeCount(type: "timeout", count: 9)])
        #expect(report.types[0].displayName == "timeout")
        #expect(report.domains == ErrorDomains(items: [TopItem(key: "example.com.", count: 4)], other: 0, total: 4))
        #expect(report.attemptsTotal == 40)
        #expect(report.windowAttempts == 9)
    }
}
