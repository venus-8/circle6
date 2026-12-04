import Foundation

public struct Nat64StatusField: Sendable, Equatable {
    public let key: String
    public let value: String
}

public struct Nat64StatusListener: Sendable, Equatable {
    public let address: String
    public let dns64: String
}

public struct Nat64StatusUpstream: Sendable, Equatable {
    public let upstream: String
    public let up: Bool
    public let rttMS: Int?
}

public struct Nat64StatusCache: Sendable, Equatable {
    public let entries: Int
    public let bytes: Int
    public let maxBytes: Int
}

/// `status.flows`: live gauges, not the flow list.
public struct Nat64StatusFlows: Sendable, Equatable {
    public let tcpLive: Int
    public let udpLive: Int
    public let max: Int
    public let pingsInFlight: Int

    /// TCP plus UDP. An ICMP echo is not a flow, so `pingsInFlight` is not included.
    public var live: Int { tcpLive + udpLive }

    public init?(_ value: JSONValue) {
        guard case .object = value else { return nil }
        tcpLive = value["tcp_live"]?.intValue ?? 0
        udpLive = value["udp_live"]?.intValue ?? 0
        max = value["max"]?.intValue ?? 0
        pingsInFlight = value["pings_in_flight"]?.intValue ?? 0
    }
}

/// `status.route`. Dates keep the server's text for help; `checkedAt` drives "N s ago".
public struct Nat64StatusRoute: Sendable, Equatable {
    public let reassert: Bool
    public let checkedAt: Date?
    public let present: Bool
    public let restored: Int
    public let failing: Bool
    public let lastError: String?

    public init?(_ value: JSONValue) {
        guard case .object = value else { return nil }
        reassert = Self.bool(value["reassert"], default: false)
        checkedAt = value["checked_at"]?.stringValue.flatMap(Nat64Time.parse)
        present = Self.bool(value["present"], default: true)
        restored = value["restored"]?.intValue ?? 0
        failing = Self.bool(value["failing"], default: false)
        lastError = value["last_error"]?.stringValue
    }

    static func bool(_ value: JSONValue?, default def: Bool) -> Bool {
        if case .bool(let on)? = value { return on }
        return def
    }
}

/// `status.egress`. Dials over `minutes` (the server sends 5); not gated by metrics.
public struct Nat64StatusEgress: Sendable, Equatable {
    public let minutes: Int
    public let dialsOK: Int
    public let dialsFailed: Int
    public let lastFailedAtText: String?
    public let lastError: String?

    public init?(_ value: JSONValue) {
        guard case .object = value else { return nil }
        minutes = value["minutes"]?.intValue ?? 5
        dialsOK = value["dials_ok"]?.intValue ?? 0
        dialsFailed = value["dials_failed"]?.intValue ?? 0
        lastFailedAtText = value["last_failed_at"]?.stringValue
        lastError = value["last_error"]?.stringValue
    }
}

/// `status.own_addresses`. The address list itself is not in the body.
public struct Nat64StatusOwnAddresses: Sendable, Equatable {
    public let count: Int
    public let refreshedAt: Date?
    public let error: String?

    public init?(_ value: JSONValue) {
        guard case .object = value else { return nil }
        count = value["count"]?.intValue ?? 0
        refreshedAt = value["refreshed_at"]?.stringValue.flatMap(Nat64Time.parse)
        error = value["error"]?.stringValue
    }
}

/// Severity of one health line. The card's dot is the maximum: grey carries no alarm.
public enum Nat64HealthLevel: String, Sendable, Equatable, Comparable {
    case grey, green, yellow, red

    private var rank: Int {
        switch self {
        case .grey: return 0
        case .green: return 1
        case .yellow: return 2
        case .red: return 3
        }
    }

    public static func < (lhs: Nat64HealthLevel, rhs: Nat64HealthLevel) -> Bool { lhs.rank < rhs.rank }
}

/// One row of the Health card. `help` is the full string when the line itself truncates.
public struct Nat64HealthLine: Sendable, Equatable, Identifiable {
    public let id: String
    public let title: String
    public let text: String
    public let help: String?
    public let level: Nat64HealthLevel
}

/// The four nat64 health lines, in card order. Nil when the status had none of the four objects.
public struct Nat64HealthReport: Sendable, Equatable {
    public let lines: [Nat64HealthLine]

    public var worst: Nat64HealthLevel { lines.map(\.level).max() ?? .grey }

    public init?(flows: Nat64StatusFlows?, route: Nat64StatusRoute?, egress: Nat64StatusEgress?, ownAddresses: Nat64StatusOwnAddresses?, now: Date) {
        var lines: [Nat64HealthLine] = []
        if let route { lines.append(Self.route(route, now: now)) }
        if let egress { lines.append(Self.egress(egress)) }
        if let flows { lines.append(Self.capacity(flows)) }
        if let ownAddresses { lines.append(Self.own(ownAddresses, now: now)) }
        if lines.isEmpty { return nil }
        self.lines = lines
    }

    /// `reassert` false is the main table, whatever `present` and `failing` say.
    /// A true reassert is red when the route is absent or the re-assert loop is failing.
    static func route(_ route: Nat64StatusRoute, now: Date) -> Nat64HealthLine {
        if !route.reassert {
            return Nat64HealthLine(id: "route", title: "Route", text: "main table", help: nil, level: .green)
        }
        if !route.present || route.failing {
            let text = route.lastError ?? (route.present ? "failing" : "absent")
            return Nat64HealthLine(id: "route", title: "Route", text: text, help: route.lastError, level: .red)
        }
        let checked: String
        if let seconds = wholeSeconds(from: route.checkedAt, to: now) {
            checked = "checked \(seconds) s ago"
        } else {
            checked = "not checked"
        }
        return Nat64HealthLine(
            id: "route", title: "Route",
            text: "in place, \(checked), restored \(route.restored) times",
            help: nil, level: .green)
    }

    /// Both counters 0 is grey, before the red "no successes" rule. Share uses integer arithmetic:
    /// `failed * 5 > ok + failed` is strictly above 20%, so 20% stays green. Double is not exact there.
    static func egress(_ egress: Nat64StatusEgress) -> Nat64HealthLine {
        let ok = egress.dialsOK
        let failed = egress.dialsFailed
        let title = "Egress, last \(egress.minutes) min"
        let help = egressHelp(egress)
        if ok == 0, failed == 0 {
            return Nat64HealthLine(id: "egress", title: title, text: "no traffic", help: help, level: .grey)
        }
        let total = ok + failed
        let level: Nat64HealthLevel
        if failed > 0, ok == 0 {
            level = .red
        } else if failed * 5 > total {
            level = .yellow
        } else {
            level = .green
        }
        let pct = String(format: "%.1f", locale: Locale(identifier: "en_US_POSIX"), (Double(failed) / Double(total)) * 100)
        return Nat64HealthLine(id: "egress", title: title, text: "\(ok) ok, \(failed) failed (\(pct)%)", help: help, level: level)
    }

    /// `max` 0 is no cap (green), checked before the at-max rule so 0 of 0 is not red.
    /// At or over max is red; at or over 90% of a positive max is yellow.
    static func capacity(_ flows: Nat64StatusFlows) -> Nat64HealthLine {
        let live = flows.live
        let max = flows.max
        let text: String
        let level: Nat64HealthLevel
        if max == 0 {
            text = "\(live) live, no cap"
            level = .green
        } else if live >= max {
            text = "\(live) live of \(max)"
            level = .red
        } else if live * 10 >= max * 9 {
            text = "\(live) live of \(max)"
            level = .yellow
        } else {
            text = "\(live) live of \(max)"
            level = .green
        }
        return Nat64HealthLine(id: "capacity", title: "Capacity", text: text, help: nil, level: level)
    }

    /// A non-null `error` is yellow even when the string is empty. Null is the green refreshed line.
    static func own(_ own: Nat64StatusOwnAddresses, now: Date) -> Nat64HealthLine {
        if let error = own.error {
            return Nat64HealthLine(id: "own", title: "Own addresses", text: error, help: error.isEmpty ? nil : error, level: .yellow)
        }
        let text: String
        if let seconds = wholeSeconds(from: own.refreshedAt, to: now) {
            text = "\(own.count), refreshed \(seconds) s ago"
        } else {
            text = "\(own.count), not refreshed"
        }
        return Nat64HealthLine(id: "own", title: "Own addresses", text: text, help: nil, level: .green)
    }

    private static func egressHelp(_ egress: Nat64StatusEgress) -> String? {
        var parts: [String] = []
        if let error = egress.lastError, !error.isEmpty { parts.append(error) }
        if let at = egress.lastFailedAtText, !at.isEmpty { parts.append(at) }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    private static func wholeSeconds(from date: Date?, to now: Date) -> Int? {
        guard let date else { return nil }
        return max(0, Int(now.timeIntervalSince(date)))
    }
}

/// nat64 `/v1/status`. Health objects are not generic fields. Listeners, upstreams and cache
/// stay so a body that carries them still renders the cards the shared status screen shows today.
public struct Nat64StatusLayout: Sendable, Equatable {
    public let uptimeS: Int?
    public let listeners: [Nat64StatusListener]?
    public let upstreams: [Nat64StatusUpstream]?
    public let cache: Nat64StatusCache?
    public let flows: Nat64StatusFlows?
    public let route: Nat64StatusRoute?
    public let egress: Nat64StatusEgress?
    public let ownAddresses: Nat64StatusOwnAddresses?
    public let fields: [Nat64StatusField]

    /// Nil when none of the four nat64 objects was present. `now` is the clock for "N s ago".
    public func health(at now: Date) -> Nat64HealthReport? {
        Nat64HealthReport(flows: flows, route: route, egress: egress, ownAddresses: ownAddresses, now: now)
    }

    public init(_ root: JSONValue) throws {
        guard case .object(let members) = root else { throw ModelError.notAnObject("status") }
        var uptime: Int?
        var listeners: [Nat64StatusListener]?
        var upstreams: [Nat64StatusUpstream]?
        var cache: Nat64StatusCache?
        var flows: Nat64StatusFlows?
        var route: Nat64StatusRoute?
        var egress: Nat64StatusEgress?
        var ownAddresses: Nat64StatusOwnAddresses?
        var fields: [Nat64StatusField] = []
        for member in members {
            switch member.key {
            case "uptime_s":
                uptime = member.value.intValue
            case "listeners":
                listeners = Self.listeners(member.value)
            case "upstreams":
                upstreams = Self.upstreams(member.value)
            case "cache":
                cache = Self.cache(member.value)
            case "flows":
                flows = Nat64StatusFlows(member.value)
            case "route":
                route = Nat64StatusRoute(member.value)
            case "egress":
                egress = Nat64StatusEgress(member.value)
            case "own_addresses":
                ownAddresses = Nat64StatusOwnAddresses(member.value)
            default:
                if let text = Self.fieldText(member.value) {
                    fields.append(Nat64StatusField(key: member.key, value: text))
                }
            }
        }
        self.uptimeS = uptime
        self.listeners = listeners
        self.upstreams = upstreams
        self.cache = cache
        self.flows = flows
        self.route = route
        self.egress = egress
        self.ownAddresses = ownAddresses
        self.fields = fields
    }

    private static func listeners(_ value: JSONValue) -> [Nat64StatusListener] {
        guard case .array(let items) = value else { return [] }
        return items.map { item in
            Nat64StatusListener(address: item["address"]?.stringValue ?? "", dns64: item["dns64"]?.stringValue ?? "")
        }
    }

    private static func upstreams(_ value: JSONValue) -> [Nat64StatusUpstream] {
        guard case .array(let items) = value else { return [] }
        return items.map { item in
            let up: Bool
            if case .bool(let on)? = item["up"] { up = on } else { up = false }
            return Nat64StatusUpstream(upstream: item["upstream"]?.stringValue ?? "", up: up, rttMS: item["rtt_ms"]?.intValue)
        }
    }

    /// Absent or JSON null is no cache. Any other value is a cache; a missing number is 0.
    private static func cache(_ value: JSONValue) -> Nat64StatusCache? {
        if case .null = value { return nil }
        guard case .object = value else { return Nat64StatusCache(entries: 0, bytes: 0, maxBytes: 0) }
        return Nat64StatusCache(
            entries: value["entries"]?.intValue ?? 0,
            bytes: value["bytes"]?.intValue ?? 0,
            maxBytes: value["max_bytes"]?.intValue ?? 0)
    }

    /// Source text for a leftover field. Null is omitted. An object or array is the word, so it is not dropped.
    private static func fieldText(_ value: JSONValue) -> String? {
        switch value {
        case .string(let text): return text
        case .number(let text): return text
        case .bool(let on): return on ? "true" : "false"
        case .object: return "object"
        case .array: return "array"
        case .null: return nil
        }
    }
}
