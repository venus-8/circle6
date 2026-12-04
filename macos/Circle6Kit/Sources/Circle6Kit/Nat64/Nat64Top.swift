import Foundation

public struct Nat64TopItem: Sendable, Equatable, Identifiable {
    public var id: String { key }
    public let key: String
    public let count: Int
}

public struct Nat64TopList: Sendable, Equatable, Identifiable {
    public var id: String { name }
    public let name: String
    public let items: [Nat64TopItem]
    public let other: Int
    public let total: Int

    /// Total minus the shown items, never negative. The server's `other` is not trusted for display.
    public var otherDisplayed: Int { Nat64OtherRow.remainder(total: total, shown: items.map(\.count)) }

    /// `bytes_destinations` counts payload bytes. Every other top counts events.
    public var countsAreBytes: Bool { name == "bytes_destinations" }

    public func countText(_ count: Int) -> String {
        countsAreBytes ? Nat64Bytes.text(Double(count)) : String(count)
    }
}

/// `/v1/top`: every list in `tops` is kept, whatever its name.
public struct Nat64TopResponse: Sendable, Equatable {
    public let minutes: Int?
    public let tops: [Nat64TopList]

    public init(json: JSONValue) throws {
        guard json.isObject else { throw ModelError.notAnObject("top") }
        minutes = json["minutes"]?.intValue
        tops = (json["tops"]?.arrayValue ?? []).compactMap { entry in
            guard let name = entry["name"]?.stringValue else { return nil }
            let items = (entry["items"]?.arrayValue ?? []).compactMap { item -> Nat64TopItem? in
                guard let key = item["key"]?.stringValue else { return nil }
                return Nat64TopItem(key: key, count: item["count"]?.intValue ?? 0)
            }
            return Nat64TopList(name: name, items: items, other: entry["other"]?.intValue ?? 0, total: entry["total"]?.intValue ?? 0)
        }
    }
}

/// Window and size of a `/v1/top` request, clamped to the API's ranges.
public struct Nat64TopQuery: Sendable, Equatable {
    public static let minutesRange = 1...60
    public static let countRange = 1...100
    public static let defaultMinutes = 10
    public static let defaultCount = 10

    public let minutes: Int
    public let n: Int

    public init(minutes: Int = Nat64TopQuery.defaultMinutes, n: Int = Nat64TopQuery.defaultCount) {
        self.minutes = min(max(minutes, Self.minutesRange.lowerBound), Self.minutesRange.upperBound)
        self.n = min(max(n, Self.countRange.lowerBound), Self.countRange.upperBound)
    }

    public var queryItems: [URLQueryItem] {
        [URLQueryItem(name: "minutes", value: String(minutes)), URLQueryItem(name: "n", value: String(n))]
    }
}
