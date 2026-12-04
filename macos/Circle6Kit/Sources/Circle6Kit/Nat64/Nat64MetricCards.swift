import Foundation

/// One entry of nat64 `/v1/metrics`. `type` is the raw string; unknown types show as a number.
public struct Nat64MetricSample: Sendable, Equatable, Identifiable {
    public enum Kind: Sendable, Equatable {
        case counter, gauge, ratio, other
    }

    public var id: String { name }
    public let name: String
    public let type: String
    public let value: Double?
    public let rawValue: String

    public var kind: Kind {
        switch type {
        case "counter": return .counter
        case "gauge": return .gauge
        case "ratio": return .ratio
        default: return .other
        }
    }

    /// Ratios as `%.1f%%`, whole numbers as integers, others as `%.3f`. Non-numbers stay as sent.
    public var displayValue: String {
        guard let value else { return rawValue }
        if kind == .ratio { return String(format: "%.1f%%", value * 100) }
        if value == value.rounded(), abs(value) < 1e15 { return String(Int64(value)) }
        return String(format: "%.3f", value)
    }

    public static func parseList(_ json: JSONValue) throws -> [Nat64MetricSample] {
        guard json.isObject else { throw ModelError.notAnObject("metrics") }
        let entries = json["metrics"]?.arrayValue ?? []
        return entries.compactMap { entry in
            guard let name = entry["name"]?.stringValue else { return nil }
            let type = entry["type"]?.stringValue ?? ""
            switch entry["value"] {
            case .some(.number(let text)): return Nat64MetricSample(name: name, type: type, value: Double(text), rawValue: text)
            case .some(.string(let text)): return Nat64MetricSample(name: name, type: type, value: nil, rawValue: text)
            case .some(.bool(let on)): return Nat64MetricSample(name: name, type: type, value: nil, rawValue: on ? "true" : "false")
            default: return Nat64MetricSample(name: name, type: type, value: nil, rawValue: "")
            }
        }
    }
}

public struct Nat64MetricCardRow: Sendable, Equatable {
    public let label: String
    public let value: String
}

public struct Nat64MetricCard: Sendable, Equatable, Identifiable {
    public var id: String { title }
    public let title: String
    public let rows: [Nat64MetricCardRow]
}

/// nat64 `/v1/metrics` as cards. Names the app does not know land in `others`, in server order.
/// A card shows only the rows whose metric the server sent; a card with no rows is dropped.
public struct Nat64MetricCards: Sendable, Equatable {
    public let cards: [Nat64MetricCard]
    public let others: [Nat64MetricSample]

    public init(_ samples: [Nat64MetricSample]) {
        let byName = Dictionary(samples.map { ($0.name, $0) }, uniquingKeysWith: { _, last in last })
        var used = Set<String>()
        func row(_ label: String, _ name: String, bytes: Bool = false) -> Nat64MetricCardRow? {
            guard let sample = byName[name] else { return nil }
            used.insert(name)
            if bytes, let value = sample.value { return Nat64MetricCardRow(label: label, value: Nat64Bytes.text(value)) }
            return Nat64MetricCardRow(label: label, value: sample.displayValue)
        }
        let flows = [
            row("TCP live", "flows_tcp_live"), row("UDP live", "flows_udp_live"), row("of max", "flows_max"),
        ].compactMap { $0 }
        let totals = [
            row("TCP", "flows_tcp_total"), row("UDP", "flows_udp_total"), row("refused", "flows_refused_total"),
            row("dial failed", "flows_dial_failed_total"), row("cap dropped", "flows_cap_dropped_total"),
        ].compactMap { $0 }
        let traffic = [
            row("to IPv4", "bytes_to_ipv4_total", bytes: true), row("from IPv4", "bytes_from_ipv4_total", bytes: true),
        ].compactMap { $0 }
        let ping = [
            row("in flight", "pings_in_flight"), row("total", "pings_total"), row("failed", "pings_failed_total"),
        ].compactMap { $0 }
        cards = [
            Nat64MetricCard(title: "Flows", rows: flows), Nat64MetricCard(title: "Totals", rows: totals),
            Nat64MetricCard(title: "Traffic", rows: traffic), Nat64MetricCard(title: "Ping", rows: ping),
        ].filter { !$0.rows.isEmpty }
        others = samples.filter { !used.contains($0.name) }
    }
}

/// One minute of nat64 `GET /v1/history`. The last bucket of a reply is the open minute.
public struct Nat64HistoryMinute: Sendable, Equatable, Identifiable {
    public var id: String { minuteText }
    public let minute: Date?
    public let minuteText: String
    public let flowsTCP: Int
    public let flowsUDP: Int
    public let bytesToIPv4: Int
    public let bytesFromIPv4: Int
    public let refused: Int
    public let dialFailed: Int
    public let capDropped: Int
    public let pings: Int

    public var flows: Int { flowsTCP + flowsUDP }

    init?(_ value: JSONValue) {
        guard case .object = value else { return nil }
        minuteText = value["minute"]?.stringValue ?? ""
        minute = minuteText.isEmpty ? nil : Nat64Time.parse(minuteText)
        flowsTCP = value["flows_tcp"]?.intValue ?? 0
        flowsUDP = value["flows_udp"]?.intValue ?? 0
        bytesToIPv4 = value["bytes_to_ipv4"]?.intValue ?? 0
        bytesFromIPv4 = value["bytes_from_ipv4"]?.intValue ?? 0
        refused = value["refused"]?.intValue ?? 0
        dialFailed = value["dial_failed"]?.intValue ?? 0
        capDropped = value["cap_dropped"]?.intValue ?? 0
        pings = value["pings"]?.intValue ?? 0
    }
}

/// `minutes` query for nat64 `GET /v1/history`, clamped to 1...60. The chart asks for 60.
public struct Nat64HistoryQuery: Sendable, Equatable {
    public static let range = 1...60
    public static let defaultMinutes = 60

    public let minutes: Int

    public init(minutes: Int = Nat64HistoryQuery.defaultMinutes) {
        self.minutes = min(max(minutes, Self.range.lowerBound), Self.range.upperBound)
    }

    public var queryItems: [URLQueryItem] {
        [URLQueryItem(name: "minutes", value: String(minutes))]
    }
}

/// nat64 `GET /v1/history`. Buckets are oldest first; the last one is the current partial minute.
public struct Nat64HistoryReport: Sendable, Equatable {
    public let minutes: Int
    public let buckets: [Nat64HistoryMinute]

    /// Every bucket except the last. The contract's last bucket is still open, so a per-second
    /// rate taken from it would treat a partial minute as a full one.
    public var completeBuckets: [Nat64HistoryMinute] {
        guard buckets.count >= 2 else { return [] }
        return Array(buckets.dropLast())
    }

    /// "now: X/s to · Y/s from" from the last complete minute, nil when there is none.
    public var nowLine: String? {
        guard let bucket = completeBuckets.last else { return nil }
        return Self.rateLine(to: bucket.bytesToIPv4, from: bucket.bytesFromIPv4)
    }

    public static func rateLine(to bytesTo: Int, from bytesFrom: Int) -> String {
        let to = Nat64Bytes.text(Double(bytesTo) / 60)
        let from = Nat64Bytes.text(Double(bytesFrom) / 60)
        return "now: \(to)/s to · \(from)/s from"
    }

    public init(json: JSONValue) throws {
        guard json.isObject else { throw ModelError.notAnObject("history") }
        minutes = json["minutes"]?.intValue ?? 0
        buckets = (json["buckets"]?.arrayValue ?? []).compactMap(Nat64HistoryMinute.init)
    }
}
