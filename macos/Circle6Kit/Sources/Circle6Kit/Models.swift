import Foundation

/// Endpoint names from `info.endpoints`. Unknown names in a reply are ignored.
public enum Endpoint: String, CaseIterable, Sendable {
    case info, config, status, logs, metrics, errors, top, clients, runtime, flows, history, lists, capture
}

public enum ModelError: Error, Equatable, LocalizedError {
    case notAnObject(String)

    public var errorDescription: String? {
        switch self {
        case .notAnObject(let what): return "\(what): reply is not a JSON object"
        }
    }
}

/// `/v1/info`. Every field is optional on the wire; unknown fields are ignored.
public struct ServerInfo: Sendable, Equatable {
    public var service: String?
    public var version: String?
    public var build: String?
    public var commit: String?
    public var ref: String?
    public var builtAt: String?
    public var go: String?
    public var startedAtText: String?
    public var startedAt: Date?
    /// Raw names, including ones this build does not know.
    public var endpoints: [String]

    public init(json: JSONValue) throws {
        guard json.isObject else { throw ModelError.notAnObject("info") }
        service = json["service"]?.stringValue
        version = json["version"]?.stringValue
        build = json["build"]?.stringValue
        commit = json["commit"]?.stringValue
        ref = json["ref"]?.stringValue
        builtAt = json["built_at"]?.stringValue
        go = json["go"]?.stringValue
        startedAtText = json["started_at"]?.stringValue
        startedAt = startedAtText.flatMap(Self.parseDate)
        endpoints = json["endpoints"]?.arrayValue?.compactMap(\.stringValue) ?? []
    }

    /// `circle6-dns64` -> `dns64`; anything else is shown as sent.
    public var kind: String? {
        guard let service else { return nil }
        let prefix = "circle6-"
        return service.hasPrefix(prefix) ? String(service.dropFirst(prefix.count)) : service
    }

    public func serves(_ endpoint: Endpoint) -> Bool {
        endpoints.contains(endpoint.rawValue)
    }

    static func parseDate(_ text: String) -> Date? {
        let withFraction = ISO8601DateFormatter()
        withFraction.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = withFraction.date(from: text) { return d }
        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        return plain.date(from: text)
    }
}

/// One entry of `/v1/metrics`. `type` is the raw string; unknown types show as a number.
public struct MetricSample: Sendable, Equatable, Identifiable {
    public enum Kind: Sendable, Equatable {
        case counter, gauge, ratio, other
    }

    public var id: String { name }
    public let name: String
    public let type: String
    /// Numeric value, nil when the server sent a non-number.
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

    public var displayValue: String {
        guard let value else { return rawValue }
        if kind == .ratio { return String(format: "%.1f%%", value * 100) }
        if value == value.rounded(), abs(value) < 1e15 { return String(Int64(value)) }
        return String(format: "%.3f", value)
    }

    public static func parseList(_ json: JSONValue) throws -> [MetricSample] {
        guard json.isObject else { throw ModelError.notAnObject("metrics") }
        let entries = json["metrics"]?.arrayValue ?? []
        return entries.compactMap { entry in
            guard let name = entry["name"]?.stringValue else { return nil }
            let type = entry["type"]?.stringValue ?? ""
            switch entry["value"] {
            case .some(.number(let text)): return MetricSample(name: name, type: type, value: Double(text), rawValue: text)
            case .some(.string(let s)): return MetricSample(name: name, type: type, value: nil, rawValue: s)
            case .some(.bool(let b)): return MetricSample(name: name, type: type, value: nil, rawValue: b ? "true" : "false")
            default: return MetricSample(name: name, type: type, value: nil, rawValue: "")
            }
        }
    }
}

public struct TopItem: Sendable, Equatable, Identifiable {
    public var id: String { key }
    public let key: String
    public let count: Int
}

public struct TopList: Sendable, Equatable, Identifiable {
    public var id: String { name }
    public let name: String
    public let items: [TopItem]
    public let other: Int
    public let total: Int

    /// Total minus the shown items, never negative. The server's `other` is not trusted for display.
    public var otherDisplayed: Int { OtherRow.remainder(total: total, shown: items.map(\.count)) }

    public func countText(_ count: Int) -> String { String(count) }
}

/// `/v1/top`: every list in `tops` is kept, whatever its name.
public struct TopResponse: Sendable, Equatable {
    public let minutes: Int?
    public let tops: [TopList]

    public init(json: JSONValue) throws {
        guard json.isObject else { throw ModelError.notAnObject("top") }
        minutes = json["minutes"]?.intValue
        tops = (json["tops"]?.arrayValue ?? []).compactMap { entry in
            guard let name = entry["name"]?.stringValue else { return nil }
            let items = (entry["items"]?.arrayValue ?? []).compactMap { item -> TopItem? in
                guard let key = item["key"]?.stringValue else { return nil }
                return TopItem(key: key, count: item["count"]?.intValue ?? 0)
            }
            return TopList(name: name, items: items, other: entry["other"]?.intValue ?? 0, total: entry["total"]?.intValue ?? 0)
        }
    }
}

/// Queries of one client over one transport; the transport name is whatever the server sent.
public struct TransportCount: Sendable, Equatable {
    public let name: String
    public let count: Int
}

/// One client of `/v1/clients`; `transports` keeps the server's key order.
public struct ClientRow: Sendable, Equatable, Identifiable {
    public var id: String { address }
    public let address: String
    public let transports: [TransportCount]
    public let ddr: Int
    public let total: Int
    public let lastSeen: Date?

    public func count(for transport: String) -> Int {
        transports.first(where: { $0.name == transport })?.count ?? 0
    }
}

/// The `other` aggregate of `/v1/clients`: clients beyond the server's per-client cap.
public struct ClientsOther: Sendable, Equatable {
    public let clients: Int
    public let transports: [TransportCount]
    public let ddr: Int
    public let total: Int

    public init(clients: Int, transports: [TransportCount], ddr: Int, total: Int) {
        self.clients = clients
        self.transports = transports
        self.ddr = ddr
        self.total = total
    }

    public func count(for transport: String) -> Int {
        transports.first(where: { $0.name == transport })?.count ?? 0
    }
}

/// `/v1/clients`: unknown fields are ignored, missing ones default.
public struct ClientsResponse: Sendable, Equatable {
    /// `udp`, `tcp`, `dot` first, in that order; other names after them alphabetically.
    public static let knownTransports = ["udp", "tcp", "dot"]

    public let since: Date?
    public let clients: [ClientRow]
    public let other: ClientsOther

    public init(json: JSONValue) throws {
        guard json.isObject else { throw ModelError.notAnObject("clients") }
        since = json["since"]?.stringValue.flatMap(ServerInfo.parseDate)
        clients = (json["clients"]?.arrayValue ?? []).compactMap { entry in
            guard let address = entry["address"]?.stringValue else { return nil }
            return ClientRow(
                address: address,
                transports: Self.transportCounts(entry["transports"]),
                ddr: entry["ddr"]?.intValue ?? 0,
                total: entry["total"]?.intValue ?? 0,
                lastSeen: entry["last_seen"]?.stringValue.flatMap(ServerInfo.parseDate))
        }
        let o = json["other"]
        other = ClientsOther(
            clients: o?["clients"]?.intValue ?? 0,
            transports: Self.transportCounts(o?["transports"]),
            ddr: o?["ddr"]?.intValue ?? 0,
            total: o?["total"]?.intValue ?? 0)
    }

    private static func transportCounts(_ value: JSONValue?) -> [TransportCount] {
        guard case .object(let members)? = value else { return [] }
        return members.compactMap { member in
            member.value.intValue.map { TransportCount(name: member.key, count: $0) }
        }
    }

    /// Union of transport names over all rows and `other`: `knownTransports` first, the rest alphabetical.
    public var transportNames: [String] {
        var names = Set(clients.flatMap { $0.transports.map(\.name) })
        names.formUnion(other.transports.map(\.name))
        let known = Self.knownTransports.filter { names.contains($0) }
        return known + names.subtracting(known).sorted()
    }
}

public struct UpstreamError: Sendable, Equatable, Identifiable {
    public var id: String { upstream }
    public let upstream: String
    public let errors: Int
}

public struct ErrorTypeCount: Sendable, Equatable, Identifiable {
    public var id: String { type }
    public let type: String
    public let count: Int

    /// The type string as sent. The dns64 Types card shows `type`; this is the same text.
    public var displayName: String { type }
}

public struct ErrorDomains: Sendable, Equatable {
    public let items: [TopItem]
    public let other: Int
    public let total: Int

    /// Total minus the shown items, never negative.
    public var otherDisplayed: Int { OtherRow.remainder(total: total, shown: items.map(\.count)) }
}

public enum OtherRow {
    /// The "other" row of a top list: `total` minus the shown rows, floored at 0.
    public static func remainder(total: Int, shown: [Int]) -> Int {
        max(0, total - shown.reduce(0, +))
    }
}

/// `/v1/errors`. A missing array is empty. Unknown fields are ignored.
public struct ErrorsReport: Sendable, Equatable {
    public let minutes: Int
    public let upstreams: [UpstreamError]
    public let types: [ErrorTypeCount]
    public let domains: ErrorDomains
    public let upstreamsOther: Int
    /// Nil when `attempts_total` is absent or null. A present number, including 0, is non-nil.
    public let attemptsTotal: Int?

    /// Failed attempts in the window: the sum of `types[].count`, not `domains.total`.
    public var windowAttempts: Int { types.reduce(0) { $0 + $1.count } }

    public init(json: JSONValue) throws {
        guard json.isObject else { throw ModelError.notAnObject("errors") }
        minutes = json["minutes"]?.intValue ?? 0
        upstreams = (json["upstreams"]?.arrayValue ?? []).compactMap { entry in
            guard let upstream = entry["upstream"]?.stringValue else { return nil }
            return UpstreamError(upstream: upstream, errors: entry["errors"]?.intValue ?? 0)
        }
        types = (json["types"]?.arrayValue ?? []).compactMap { entry in
            guard let type = entry["type"]?.stringValue else { return nil }
            return ErrorTypeCount(type: type, count: entry["count"]?.intValue ?? 0)
        }
        let domainsJSON = json["domains"]
        domains = ErrorDomains(
            items: (domainsJSON?["items"]?.arrayValue ?? []).compactMap { item in
                guard let key = item["key"]?.stringValue else { return nil }
                return TopItem(key: key, count: item["count"]?.intValue ?? 0)
            },
            other: domainsJSON?["other"]?.intValue ?? 0,
            total: domainsJSON?["total"]?.intValue ?? 0)
        upstreamsOther = json["upstreams_other"]?.intValue ?? 0
        attemptsTotal = json["attempts_total"]?.intValue
    }
}

/// Window and size of a `/v1/top` request, clamped to the API's ranges.
public struct TopQuery: Sendable, Equatable {
    public static let minutesRange = 1...60
    public static let countRange = 1...100
    public static let defaultMinutes = 10
    public static let defaultCount = 10

    public let minutes: Int
    public let n: Int

    public init(minutes: Int = TopQuery.defaultMinutes, n: Int = TopQuery.defaultCount) {
        self.minutes = min(max(minutes, Self.minutesRange.lowerBound), Self.minutesRange.upperBound)
        self.n = min(max(n, Self.countRange.lowerBound), Self.countRange.upperBound)
    }

    public var queryItems: [URLQueryItem] {
        [URLQueryItem(name: "minutes", value: String(minutes)), URLQueryItem(name: "n", value: String(n))]
    }
}
