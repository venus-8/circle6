import Foundation

public struct StatusField: Sendable, Equatable {
    public let key: String
    public let value: String
}

public struct StatusListener: Sendable, Equatable {
    public let address: String
    public let dns64: String
}

/// One upstream in `/v1/status` array order (the server's try order). `rttMS` is nil when `rtt_ms` is absent.
public struct StatusUpstream: Sendable, Equatable {
    public let upstream: String
    public let up: Bool
    public let rttMS: Int?
}

public struct StatusCache: Sendable, Equatable {
    public let entries: Int
    public let bytes: Int
    public let maxBytes: Int
}

/// `/v1/status` as cards. `listeners` / `upstreams` are nil when the key is absent.
/// `cache` is nil when the key is absent or JSON null. `fields` is every other top-level key, in server order.
public struct StatusLayout: Sendable, Equatable {
    public let uptimeS: Int?
    public let listeners: [StatusListener]?
    public let upstreams: [StatusUpstream]?
    public let cache: StatusCache?
    public let fields: [StatusField]

    public init(_ root: JSONValue) throws {
        guard case .object(let members) = root else { throw ModelError.notAnObject("status") }
        var uptime: Int?
        var listeners: [StatusListener]?
        var upstreams: [StatusUpstream]?
        var cache: StatusCache?
        var fields: [StatusField] = []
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
            default:
                if let text = Self.fieldText(member.value) {
                    fields.append(StatusField(key: member.key, value: text))
                }
            }
        }
        self.uptimeS = uptime
        self.listeners = listeners
        self.upstreams = upstreams
        self.cache = cache
        self.fields = fields
    }

    private static func listeners(_ value: JSONValue) -> [StatusListener] {
        guard case .array(let items) = value else { return [] }
        return items.map { item in
            StatusListener(address: item["address"]?.stringValue ?? "", dns64: item["dns64"]?.stringValue ?? "")
        }
    }

    private static func upstreams(_ value: JSONValue) -> [StatusUpstream] {
        guard case .array(let items) = value else { return [] }
        return items.map { item in
            let up: Bool
            if case .bool(let on)? = item["up"] { up = on } else { up = false }
            return StatusUpstream(upstream: item["upstream"]?.stringValue ?? "", up: up, rttMS: item["rtt_ms"]?.intValue)
        }
    }

    /// Absent or JSON null is no cache. Any other value is a cache; a missing number is 0.
    private static func cache(_ value: JSONValue) -> StatusCache? {
        if case .null = value { return nil }
        guard case .object = value else { return StatusCache(entries: 0, bytes: 0, maxBytes: 0) }
        return StatusCache(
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
