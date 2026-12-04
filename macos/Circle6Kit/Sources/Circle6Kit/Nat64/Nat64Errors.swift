import Foundation

public struct Nat64ErrorType: Sendable, Equatable, Identifiable {
    public var id: String { type }
    public let type: String
    public let count: Int

    /// nat64 `/v1/errors` type, as words. A type not in the map stays as sent.
    public var displayName: String {
        switch type {
        case "refused_non_global": return "refused: not global"
        case "refused_own_address": return "refused: own address"
        case "cap_dropped": return "cap dropped"
        case "dial_timeout": return "dial timeout"
        case "dial_refused": return "dial refused"
        case "dial_unreachable": return "unreachable"
        case "dial_other": return "dial error"
        default: return type
        }
    }
}

public struct Nat64ErrorItem: Sendable, Equatable, Identifiable {
    public var id: String { key }
    public let key: String
    public let count: Int
}

/// A nat64 `destinations` or `clients` bucket. Same shape as a top list.
public struct Nat64ErrorBucket: Sendable, Equatable {
    public let items: [Nat64ErrorItem]
    public let other: Int
    public let total: Int

    public var otherDisplayed: Int { Nat64OtherRow.remainder(total: total, shown: items.map(\.count)) }
}

/// nat64 `/v1/errors`: types, destinations, clients, `failed_total`. dns64 keys are ignored.
public struct Nat64ErrorsReport: Sendable, Equatable {
    public let minutes: Int
    public let types: [Nat64ErrorType]
    public let destinations: Nat64ErrorBucket?
    public let clients: Nat64ErrorBucket?
    /// Nil when `failed_total` is absent or null.
    public let failedTotal: Int?

    public init(json: JSONValue) throws {
        guard json.isObject else { throw ModelError.notAnObject("errors") }
        minutes = json["minutes"]?.intValue ?? 0
        types = (json["types"]?.arrayValue ?? []).compactMap { entry in
            guard let type = entry["type"]?.stringValue else { return nil }
            return Nat64ErrorType(type: type, count: entry["count"]?.intValue ?? 0)
        }
        destinations = Self.bucket(json["destinations"])
        clients = Self.bucket(json["clients"])
        failedTotal = json["failed_total"]?.intValue
    }

    /// Nil when the key is absent or not an object.
    private static func bucket(_ value: JSONValue?) -> Nat64ErrorBucket? {
        guard let value, value.isObject else { return nil }
        return Nat64ErrorBucket(
            items: (value["items"]?.arrayValue ?? []).compactMap { item in
                guard let key = item["key"]?.stringValue else { return nil }
                return Nat64ErrorItem(key: key, count: item["count"]?.intValue ?? 0)
            },
            other: value["other"]?.intValue ?? 0,
            total: value["total"]?.intValue ?? 0)
    }
}
