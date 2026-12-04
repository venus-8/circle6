import Foundation
import Testing
@testable import Circle6Kit

private func json(_ text: String) throws -> JSONValue {
    try JSONValue.parse(Data(text.utf8))
}

private func date(_ text: String) throws -> Date {
    try #require(Nat64Time.parse(text))
}

private func health(_ text: String, now: String) throws -> Nat64HealthReport {
    let layout = try Nat64StatusLayout(try json(text))
    return try #require(layout.health(at: try date(now)))
}

private func line(_ health: Nat64HealthReport, _ id: String) throws -> Nat64HealthLine {
    try #require(health.lines.first { $0.id == id })
}

@Suite("Nat64Status")
struct Nat64StatusTests {
    private let now = "2026-11-17T10:00:10Z"

    @Test func statusSampleBuildsHealthAndHidesTheObjects() throws {
        let layout = try Nat64StatusLayout(try json("""
        {"uptime_s":42,"tun":"utun7","prefix":"64:ff9b::/96","mark":"0x1","route_table":100,
         "flows":{"tcp_live":2,"udp_live":1,"max":1024,"pings_in_flight":0},
         "route":{"reassert":true,"checked_at":"2026-11-17T10:00:05Z","present":true,"restored":3,"last_restored_at":"2026-11-17T09:12:00Z","failing":false,"last_error":null,"last_error_at":null},
         "egress":{"minutes":5,"dials_ok":120,"dials_failed":2,"last_ok_at":"2026-11-17T10:00:04Z","last_failed_at":"2026-11-17T09:58:00Z","last_error":"dial tcp 192.0.2.1:443: i/o timeout"},
         "own_addresses":{"count":3,"refreshed_at":"2026-11-17T10:00:00Z","error":null}}
        """))
        #expect(layout.uptimeS == 42)
        #expect(layout.flows?.live == 3)
        #expect(layout.fields == [
            Nat64StatusField(key: "tun", value: "utun7"),
            Nat64StatusField(key: "prefix", value: "64:ff9b::/96"),
            Nat64StatusField(key: "mark", value: "0x1"),
            Nat64StatusField(key: "route_table", value: "100"),
        ])
        let card = try #require(layout.health(at: try date(now)))
        #expect(card.lines.map(\.title) == ["Route", "Egress, last 5 min", "Capacity", "Own addresses"])
        #expect(try line(card, "route").text == "in place, checked 5 s ago, restored 3 times")
        #expect(try line(card, "egress").text == "120 ok, 2 failed (1.6%)")
        #expect(try line(card, "egress").help == "dial tcp 192.0.2.1:443: i/o timeout · 2026-11-17T09:58:00Z")
        #expect(try line(card, "capacity").text == "3 live of 1024")
        #expect(try line(card, "own").text == "3, refreshed 10 s ago")
        #expect(card.worst == .green)
    }

    @Test func nonObjectHealthKeysAreNotGenericFields() throws {
        let layout = try Nat64StatusLayout(try json(#"{"flows":"nope","route":null,"egress":[1],"own_addresses":1,"tun":"utun7"}"#))
        #expect(layout.health(at: try date(now)) == nil)
        #expect(layout.fields == [Nat64StatusField(key: "tun", value: "utun7")])
    }

    @Test func routeRules() throws {
        let main = try health(#"{"route":{"reassert":false,"present":false,"failing":true,"last_error":"ignored"}}"#, now: now)
        #expect(try line(main, "route") == Nat64HealthLine(id: "route", title: "Route", text: "main table", help: nil, level: .green))

        let absent = try health(
            #"{"route":{"reassert":true,"present":false,"failing":false,"last_error":"route missing"}}"#, now: now)
        #expect(try line(absent, "route").text == "route missing")
        #expect(try line(absent, "route").level == .red)

        let absentNoError = try health(#"{"route":{"reassert":true,"present":false,"failing":true}}"#, now: now)
        #expect(try line(absentNoError, "route").text == "absent")

        let failingNoError = try health(#"{"route":{"reassert":true,"present":true,"failing":true}}"#, now: now)
        #expect(try line(failingNoError, "route").text == "failing")
    }

    @Test func egressTwentyPercentBoundary() throws {
        let exactly = try health(#"{"egress":{"dials_ok":80,"dials_failed":20}}"#, now: now)
        #expect(try line(exactly, "egress").level == .green)
        let over = try health(#"{"egress":{"dials_ok":79,"dials_failed":21}}"#, now: now)
        #expect(try line(over, "egress").level == .yellow)
        let quiet = try health(#"{"egress":{"minutes":5,"dials_ok":0,"dials_failed":0}}"#, now: now)
        #expect(try line(quiet, "egress").level == .grey)
        #expect(try line(quiet, "egress").text == "no traffic")
        let allFailed = try health(#"{"egress":{"dials_ok":0,"dials_failed":1}}"#, now: now)
        #expect(try line(allFailed, "egress").level == .red)
    }

    @Test func capacityBoundaries() throws {
        func capacity(_ flows: String) throws -> Nat64HealthLine {
            try line(try health(#"{"flows":\#(flows)}"#, now: now), "capacity")
        }
        #expect(try capacity(#"{"tcp_live":9,"udp_live":0,"max":10}"#).level == .yellow)
        #expect(try capacity(#"{"tcp_live":5,"udp_live":5,"max":10}"#).level == .red)
        #expect(try capacity(#"{"tcp_live":0,"udp_live":0,"max":0}"#).text == "0 live, no cap")
        #expect(try capacity(#"{"tcp_live":4,"udp_live":0,"max":0,"pings_in_flight":9}"#).text == "4 live, no cap")
    }

    @Test func ownAddressErrorIsYellowEvenWhenEmpty() throws {
        let broken = try health(
            #"{"own_addresses":{"count":3,"refreshed_at":"2026-11-17T10:00:00Z","error":"refresh failed"}}"#, now: now)
        #expect(try line(broken, "own").level == .yellow)
        #expect(try line(broken, "own").text == "refresh failed")
        let emptyError = try health(#"{"own_addresses":{"count":1,"error":""}}"#, now: now)
        #expect(try line(emptyError, "own").level == .yellow)
        #expect(try line(emptyError, "own").text == "")
        let never = try health(#"{"own_addresses":{"count":3,"refreshed_at":null,"error":null}}"#, now: now)
        #expect(try line(never, "own").text == "3, not refreshed")
    }
}
