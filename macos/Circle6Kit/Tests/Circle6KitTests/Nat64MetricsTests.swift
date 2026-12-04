import Foundation
import Testing
@testable import Circle6Kit

private func json(_ text: String) throws -> JSONValue {
    try JSONValue.parse(Data(text.utf8))
}

private func sample(_ name: String, _ value: Int, _ type: String = "counter") -> Nat64MetricSample {
    Nat64MetricSample(name: name, type: type, value: Double(value), rawValue: String(value))
}

@Suite("Nat64MetricsCopy")
struct Nat64MetricsCopyTests {
    @Test func displayValueFormatsRatioIntegerAndFloat() throws {
        let samples = try Nat64MetricSample.parseList(json("""
        {"metrics":[
          {"name":"queries","value":1200,"type":"counter"},
          {"name":"cache_hit_share","value":0.8131,"type":"ratio"},
          {"name":"mystery","value":2.5,"type":"histogram"},
          {"name":"text","value":"n/a","type":"gauge"}
        ]}
        """))
        #expect(samples[0].displayValue == "1200")
        #expect(samples[1].displayValue == "81.3%")
        #expect(samples[2].displayValue == "2.500")
        #expect(samples[3].displayValue == "n/a")
    }

    @Test func mapsKnownNamesToCardsAndKeepsTheRestInOrder() {
        let layout = Nat64MetricCards([
            sample("flows_tcp_live", 3, "gauge"), sample("flows_udp_live", 1, "gauge"), sample("flows_max", 4096, "gauge"),
            sample("flows_tcp_total", 30), sample("flows_udp_total", 10), sample("flows_refused_total", 2),
            sample("flows_dial_failed_total", 5), sample("flows_cap_dropped_total", 0),
            sample("bytes_to_ipv4_total", 1536), sample("bytes_from_ipv4_total", 3 * 1024 * 1024),
            sample("pings_in_flight", 1, "gauge"), sample("pings_total", 7), sample("pings_failed_total", 2),
            sample("zeta_future", 9), sample("alpha_future", 8),
        ])
        #expect(layout.cards.map(\.title) == ["Flows", "Totals", "Traffic", "Ping"])
        #expect(layout.cards[0].rows == [
            Nat64MetricCardRow(label: "TCP live", value: "3"), Nat64MetricCardRow(label: "UDP live", value: "1"),
            Nat64MetricCardRow(label: "of max", value: "4096"),
        ])
        #expect(layout.cards[2].rows == [
            Nat64MetricCardRow(label: "to IPv4", value: "1.5 KiB"), Nat64MetricCardRow(label: "from IPv4", value: "3.0 MiB"),
        ])
        #expect(layout.others.map(\.name) == ["zeta_future", "alpha_future"])
    }

    @Test func humanBytesUsesBinaryUnits() {
        #expect(Nat64Bytes.text(0) == "0 B")
        #expect(Nat64Bytes.text(1023) == "1023 B")
        #expect(Nat64Bytes.text(1024) == "1.0 KiB")
        #expect(Nat64Bytes.text(5.5 * 1024 * 1024 * 1024) == "5.5 GiB")
    }

    @Test func historyDropsTheOpenMinuteAndRatesTheLastCompleteOne() throws {
        let history = try Nat64HistoryReport(json: json("""
        {"minutes":60,"buckets":[
          {"minute":"2026-11-17T09:59:00Z","flows_tcp":1,"flows_udp":0,"bytes_to_ipv4":92160,"bytes_from_ipv4":61440},
          {"minute":"2026-11-17T10:00:00Z","flows_tcp":0,"flows_udp":0,"bytes_to_ipv4":1,"bytes_from_ipv4":1}
        ]}
        """))
        #expect(history.completeBuckets.map(\.minuteText) == ["2026-11-17T09:59:00Z"])
        #expect(history.nowLine == "now: 1.5 KiB/s to · 1.0 KiB/s from")
        #expect(history.buckets[0].flows == 1)
    }

    @Test func oneBucketHasNoRate() throws {
        let history = try Nat64HistoryReport(json: json("""
        {"minutes":60,"buckets":[{"minute":"2026-11-17T10:00:00Z","flows_tcp":12,"flows_udp":4,"bytes_to_ipv4":1024,"bytes_from_ipv4":65536,"refused":0,"dial_failed":1,"cap_dropped":0,"pings":2}]}
        """))
        #expect(history.completeBuckets.isEmpty)
        #expect(history.nowLine == nil)
        #expect(history.buckets[0].flows == 16)
        #expect(history.buckets[0].dialFailed == 1)
    }

    @Test func historyQueryClampsToTheAPIRange() {
        #expect(Nat64HistoryQuery().minutes == 60)
        #expect(Nat64HistoryQuery(minutes: 0).minutes == 1)
        #expect(Nat64HistoryQuery(minutes: 100).queryItems == [URLQueryItem(name: "minutes", value: "60")])
    }
}
