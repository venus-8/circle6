import Foundation
import Testing
@testable import Circle6Kit

@Suite("Logs")
struct LogTests {
    private func events(_ lines: [String]) -> [LogEvent] {
        var parser = SSEParser()
        return lines.compactMap { parser.feed(line: $0) }.map(LogEvent.init)
    }

    @Test func dataLines() {
        #expect(events(["data: level=INFO msg=started", "", "data:no-space", "data:  two spaces"])
            == [.line("level=INFO msg=started"), .line("no-space"), .line(" two spaces")])
    }

    @Test func droppedEvent() {
        #expect(events(["event: dropped", "data: 17", "", "data: next"]) == [.dropped(17), .line("next")])
        #expect(events(["event: dropped", "data: junk"]) == [.dropped(0)])
    }

    @Test func eventNameDoesNotLeakToNextData() {
        #expect(events(["event: dropped", "data: 3", "data: after"]) == [.dropped(3), .line("after")])
        #expect(events(["event: dropped", "", "data: x"]) == [.line("x")])
    }

    @Test func commentsAndUnknownFieldsIgnored() {
        #expect(events([": ping", "id: 5", "retry: 100", "data: a", ": ping"]) == [.line("a")])
    }

    @Test func crlf() {
        #expect(events(["data: a\r", "\r", "event: dropped\r", "data: 2\r"]) == [.line("a"), .dropped(2)])
    }

    @Test func dataWithColonsKeptWhole() {
        #expect(events(["data: time=12:00:01 addr=[::1]:5300"]) == [.line("time=12:00:01 addr=[::1]:5300")])
    }

    @Test func bufferCapsAtCapacityDroppingOldest() {
        var buffer = LogBuffer(capacity: 3)
        for i in 0..<5 { buffer.apply(.line("l\(i)")) }
        #expect(buffer.lines.map(\.text) == ["l2", "l3", "l4"])
        #expect(buffer.lines.map(\.id) == [2, 3, 4])
    }

    @Test func defaultCapacityIs5000() {
        var buffer = LogBuffer()
        for i in 0..<5100 { buffer.append("l\(i)") }
        #expect(LogBuffer.capacity == 5000)
        #expect(buffer.lines.count == 5000)
        #expect(buffer.lines.first?.text == "l100")
        #expect(buffer.lines.last?.text == "l5099")
    }

    @Test func droppedBadgeResetsOnNewConnection() {
        var buffer = LogBuffer()
        buffer.apply(.dropped(9))
        #expect(buffer.droppedOnConnection == 9)
        buffer.apply(.connected)
        #expect(buffer.droppedOnConnection == 0)
    }

    @Test func joinedTextIsEachLineAndNothingElse() {
        var buffer = LogBuffer()
        #expect(buffer.joinedText == "")
        #expect(LogLine.joinedText(buffer.lines) == "")
        buffer.append("alpha")
        #expect(buffer.joinedText == "alpha")
        buffer.append("  beta  ")
        buffer.append("")
        buffer.append("gamma")
        let joined = buffer.joinedText
        #expect(joined == "alpha\n  beta  \n\ngamma")
        #expect(LogLine.joinedText(buffer.lines) == joined)
        #expect(!joined.hasSuffix("\n"))
        #expect(joined.split(separator: "\n", omittingEmptySubsequences: false).map(String.init) == buffer.lines.map(\.text))
    }

    @Test func backoffSequence() {
        var backoff = ReconnectBackoff()
        #expect([backoff.next(), backoff.next(), backoff.next(), backoff.next(), backoff.next(), backoff.next()]
            == [1, 2, 5, 10, 10, 10])
        backoff.reset()
        #expect(backoff.next() == 1)
    }
}
