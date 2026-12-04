import Foundation
import Network

/// One `data:` object from `GET /v1/capture`. Not a `LogEvent`.
public struct CaptureRow: Sendable, Equatable {
    public let time: Date
    public let client: String
    public let qname: String
    public let qtype: String
    public let rcode: String

    public init(time: Date, client: String, qname: String, qtype: String, rcode: String) {
        self.time = time
        self.client = client
        self.qname = qname
        self.qtype = qtype
        self.rcode = rcode
    }

    /// `data` is the SSE data field, one JSON object. Nil when it is not that object.
    public init?(data: String) {
        guard let json = try? JSONValue.parse(Data(data.utf8)), json.isObject,
              let timeText = json["time"]?.stringValue, let time = CaptureTime.parse(timeText),
              let client = json["client"]?.stringValue,
              let qname = json["qname"]?.stringValue,
              let qtype = json["qtype"]?.stringValue,
              let rcode = json["rcode"]?.stringValue
        else { return nil }
        self.init(time: time, client: client, qname: qname, qtype: qtype, rcode: rcode)
    }
}

/// Capture SSE, separate from `LogEvent`. `: ping` never arrives here (`SSEParser` drops comments).
public enum CaptureFeed: Sendable, Equatable {
    case connected
    case row(CaptureRow)
    case dropped(Int)

    public init?(_ event: SSEEvent) {
        if event.name == "dropped" {
            self = .dropped(Int(event.data.trimmingCharacters(in: .whitespaces)) ?? 0)
            return
        }
        guard event.name == "message", let row = CaptureRow(data: event.data) else { return nil }
        self = .row(row)
    }
}

/// One qname for the address the view asked for.
public struct CaptureGroup: Sendable, Equatable, Identifiable {
    public var id: String { qname }
    public let qname: String
    public let count: Int
    public let lastQtype: String
    public let lastRcode: String
    public let lastTime: Date
}

/// Raw capture rows for one address. Other addresses are not stored. Rows older than 10 minutes
/// are dropped, then the oldest rows go until `rowCap` remain.
public struct CaptureTable: Sendable, Equatable {
    public static let rowCap = 4096
    public static let maxAge: TimeInterval = 10 * 60

    public private(set) var rows: [CaptureRow] = []

    public init() {}

    public mutating func ingest(_ row: CaptureRow, client wanted: String, now: Date) {
        guard CaptureAddress.same(row.client, wanted) else { return }
        rows.append(row)
        let cutoff = now.addingTimeInterval(-Self.maxAge)
        rows.removeAll { $0.time < cutoff }
        if rows.count > Self.rowCap { rows.removeFirst(rows.count - Self.rowCap) }
    }

    /// Groups still inside the 10-minute window at `now`, newest last time first.
    public func groups(now: Date) -> [CaptureGroup] {
        let cutoff = now.addingTimeInterval(-Self.maxAge)
        var buckets: [String: Bucket] = [:]
        var order: [String] = []
        for row in rows where row.time >= cutoff {
            if buckets[row.qname] == nil { order.append(row.qname) }
            var bucket = buckets[row.qname] ?? Bucket()
            bucket.count += 1
            if row.time >= bucket.lastTime {
                bucket.lastTime = row.time
                bucket.lastQtype = row.qtype
                bucket.lastRcode = row.rcode
            }
            buckets[row.qname] = bucket
        }
        return order.compactMap { name in
            guard let bucket = buckets[name] else { return nil }
            return CaptureGroup(qname: name, count: bucket.count, lastQtype: bucket.lastQtype,
                                lastRcode: bucket.lastRcode, lastTime: bucket.lastTime)
        }
        .sorted { lhs, rhs in
            if lhs.lastTime != rhs.lastTime { return lhs.lastTime > rhs.lastTime }
            return lhs.qname < rhs.qname
        }
    }

    private struct Bucket {
        var count = 0
        var lastQtype = ""
        var lastRcode = ""
        var lastTime = Date.distantPast
    }
}

/// Address text on the wire and in a row. Compression and one pair of brackets do not make a
/// different address.
public enum CaptureAddress {
    public static func same(_ a: String, _ b: String) -> Bool {
        let left = unwrap(a)
        let right = unwrap(b)
        if left == right { return true }
        guard let la = IPv6Address(left), let ra = IPv6Address(right) else { return false }
        return la == ra
    }

    /// Trimmed, with one surrounding `[]` removed. This is the `client` query value.
    public static func wire(_ text: String) -> String {
        unwrap(text.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    private static func unwrap(_ text: String) -> String {
        guard text.first == "[", text.last == "]", text.count >= 2 else { return text }
        let inner = text.dropFirst().dropLast()
        guard !inner.contains(where: { $0 == "[" || $0 == "]" }) else { return text }
        return String(inner)
    }
}

enum CaptureTime {
    /// RFC3339Nano, including a 9-digit fraction. `ISO8601DateFormatter` rejects some of those, so
    /// a long fraction is cut to microseconds and then dropped.
    static func parse(_ text: String) -> Date? {
        if let date = iso(text, fraction: true) { return date }
        if let shortened = microseconds(text), let date = iso(shortened, fraction: true) { return date }
        return iso(stripFraction(text), fraction: false)
    }

    private static func iso(_ text: String, fraction: Bool) -> Date? {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = fraction ? [.withInternetDateTime, .withFractionalSeconds] : [.withInternetDateTime]
        return formatter.date(from: text)
    }

    private static func microseconds(_ text: String) -> String? {
        guard let dot = text.firstIndex(of: ".") else { return nil }
        let digitsStart = text.index(after: dot)
        var end = digitsStart
        while end < text.endIndex, text[end].isNumber { end = text.index(after: end) }
        guard text.distance(from: digitsStart, to: end) > 6 else { return nil }
        let cut = text.index(digitsStart, offsetBy: 6)
        return String(text[..<cut] + text[end...])
    }

    private static func stripFraction(_ text: String) -> String {
        guard let dot = text.firstIndex(of: ".") else { return text }
        var end = text.index(after: dot)
        while end < text.endIndex, text[end].isNumber { end = text.index(after: end) }
        return String(text[..<dot] + text[end...])
    }
}
