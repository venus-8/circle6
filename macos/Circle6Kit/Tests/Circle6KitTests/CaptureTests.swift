import Foundation
import Testing
@testable import Circle6Kit

@Suite("Capture")
struct CaptureTests {
    private let addr = "2001:db8::1"
    private let other = "2001:db8::2"

    @Test func parsesOneDataEvent() {
        var parser = SSEParser()
        let lines = [
            ": ping",
            #"data: {"time":"2026-11-28T12:00:00.123456789Z","client":"2001:db8::1","qname":"example.test","qtype":"AAAA","rcode":"NOERROR"}"#,
        ]
        let feeds = lines.compactMap { parser.feed(line: $0) }.compactMap { CaptureFeed($0) }
        #expect(feeds.count == 1)
        guard case .row(let row) = feeds.first else {
            Issue.record("expected one capture row")
            return
        }
        #expect(row.client == addr)
        #expect(row.qname == "example.test")
        #expect(row.qtype == "AAAA")
        #expect(row.rcode == "NOERROR")
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        let parts = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: row.time)
        #expect(parts.year == 2026)
        #expect(parts.month == 11)
        #expect(parts.day == 28)
        #expect(parts.hour == 12)
        #expect(parts.minute == 0)
        #expect(parts.second == 0)
    }

    @Test func groupsTwoQnames() {
        var table = CaptureTable()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        table.ingest(row("a.example", at: t0, qtype: "A", rcode: "NOERROR"), client: addr, now: t0)
        table.ingest(row("b.example", at: t0.addingTimeInterval(1), qtype: "AAAA", rcode: "NXDOMAIN"),
                     client: addr, now: t0.addingTimeInterval(1))
        table.ingest(row("a.example", at: t0.addingTimeInterval(2), qtype: "AAAA", rcode: "NOERROR"),
                     client: addr, now: t0.addingTimeInterval(2))
        let groups = table.groups(now: t0.addingTimeInterval(2))
        #expect(groups.count == 2)
        let a = groups.first { $0.qname == "a.example" }
        let b = groups.first { $0.qname == "b.example" }
        #expect(a?.count == 2)
        #expect(a?.lastQtype == "AAAA")
        #expect(a?.lastRcode == "NOERROR")
        #expect(a?.lastTime == t0.addingTimeInterval(2))
        #expect(b?.count == 1)
        #expect(b?.lastQtype == "AAAA")
        #expect(b?.lastRcode == "NXDOMAIN")
        #expect(b?.lastTime == t0.addingTimeInterval(1))
    }

    @Test func ignoresAnotherAddress() {
        var table = CaptureTable()
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        table.ingest(CaptureRow(time: now, client: other, qname: "other.example", qtype: "A", rcode: "NOERROR"),
                     client: addr, now: now)
        #expect(table.rows.isEmpty)
        #expect(table.groups(now: now).isEmpty)
        table.ingest(row("kept.example", at: now, qtype: "A", rcode: "NOERROR"), client: addr, now: now)
        #expect(table.rows.map(\.qname) == ["kept.example"])
    }

    @Test func sameAddressIgnoresCompressionAndBrackets() {
        #expect(CaptureAddress.wire("  [2001:0db8::1]  ") == "2001:0db8::1")
        #expect(CaptureAddress.same("2001:0db8:0000::1", "2001:db8::1"))
        #expect(CaptureAddress.same("[2001:DB8::1]", "2001:db8::1"))
        #expect(!CaptureAddress.same("2001:db8::1", "2001:db8::2"))
        var table = CaptureTable()
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        table.ingest(CaptureRow(time: now, client: "2001:db8::1", qname: "folded.example", qtype: "AAAA", rcode: "NOERROR"),
                     client: "[2001:0db8::1]", now: now)
        #expect(table.rows.map(\.qname) == ["folded.example"])
    }

    @Test func dropsRowOlderThanTenMinutes() {
        var table = CaptureTable()
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        table.ingest(row("old.example", at: now.addingTimeInterval(-(CaptureTable.maxAge + 1)), qtype: "A", rcode: "NOERROR"),
                     client: addr, now: now)
        #expect(table.rows.isEmpty)
        #expect(table.groups(now: now).isEmpty)
        table.ingest(row("edge.example", at: now.addingTimeInterval(-CaptureTable.maxAge), qtype: "A", rcode: "NOERROR"),
                     client: addr, now: now)
        #expect(table.rows.map(\.qname) == ["edge.example"])
        #expect(CaptureTable.maxAge == 10 * 60)
    }

    @Test func capsStoredRowsAt4096() {
        var table = CaptureTable()
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        #expect(CaptureTable.rowCap == 4096)
        for i in 0..<(CaptureTable.rowCap + 1) {
            table.ingest(row("n\(i).example", at: now, qtype: "A", rcode: "NOERROR"), client: addr, now: now)
        }
        #expect(table.rows.count == 4096)
        #expect(table.rows.first?.qname == "n1.example")
        #expect(table.rows.last?.qname == "n4096.example")
    }

    private func row(_ qname: String, at time: Date, qtype: String, rcode: String) -> CaptureRow {
        CaptureRow(time: time, client: addr, qname: qname, qtype: qtype, rcode: rcode)
    }
}
