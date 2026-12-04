import Foundation

public struct Nat64TransportCount: Sendable, Equatable {
    public let name: String
    public let count: Int
}

/// One nat64 client. Flow counters are nil when the key is absent; a present 0 is non-nil.
public struct Nat64ClientRow: Sendable, Equatable, Identifiable {
    public var id: String { address }
    public let address: String
    public let transports: [Nat64TransportCount]
    public let total: Int
    public let lastSeen: Date?
    public let live: Int?
    public let bytesToIPv4: Int?
    public let bytesFromIPv4: Int?
    public let refused: Int?

    public func count(for transport: String) -> Int {
        transports.first(where: { $0.name == transport })?.count ?? 0
    }
}

/// Clients beyond the server's per-client cap.
public struct Nat64ClientsOther: Sendable, Equatable {
    public let clients: Int
    public let transports: [Nat64TransportCount]
    public let total: Int
    public let live: Int?
    public let bytesToIPv4: Int?
    public let bytesFromIPv4: Int?
    public let refused: Int?
}

/// nat64 `/v1/clients`. Column order is `tcp`, `udp`, `icmp`, then any other name alphabetically.
public struct Nat64ClientsResponse: Sendable, Equatable {
    public static let transports = ["tcp", "udp", "icmp"]

    public let since: Date?
    public let clients: [Nat64ClientRow]
    public let other: Nat64ClientsOther

    public init(json: JSONValue) throws {
        guard json.isObject else { throw ModelError.notAnObject("clients") }
        since = json["since"]?.stringValue.flatMap(Nat64Time.parse)
        clients = (json["clients"]?.arrayValue ?? []).compactMap { entry in
            guard let address = entry["address"]?.stringValue else { return nil }
            return Nat64ClientRow(
                address: address,
                transports: Self.transportCounts(entry["transports"]),
                total: entry["total"]?.intValue ?? 0,
                lastSeen: entry["last_seen"]?.stringValue.flatMap(Nat64Time.parse),
                live: entry["live"]?.intValue,
                bytesToIPv4: entry["bytes_to_ipv4"]?.intValue,
                bytesFromIPv4: entry["bytes_from_ipv4"]?.intValue,
                refused: entry["refused"]?.intValue)
        }
        let otherJSON = json["other"]
        other = Nat64ClientsOther(
            clients: otherJSON?["clients"]?.intValue ?? 0,
            transports: Self.transportCounts(otherJSON?["transports"]),
            total: otherJSON?["total"]?.intValue ?? 0,
            live: otherJSON?["live"]?.intValue,
            bytesToIPv4: otherJSON?["bytes_to_ipv4"]?.intValue,
            bytesFromIPv4: otherJSON?["bytes_from_ipv4"]?.intValue,
            refused: otherJSON?["refused"]?.intValue)
    }

    private static func transportCounts(_ value: JSONValue?) -> [Nat64TransportCount] {
        guard case .object(let members)? = value else { return [] }
        return members.compactMap { member in
            member.value.intValue.map { Nat64TransportCount(name: member.key, count: $0) }
        }
    }

    /// Union of transport names over all rows and `other`: `transports` that occur first, then the rest alphabetical.
    public var transportNames: [String] {
        var names = Set(clients.flatMap { $0.transports.map(\.name) })
        names.formUnion(other.transports.map(\.name))
        let known = Self.transports.filter { names.contains($0) }
        return known + names.subtracting(known).sorted()
    }
}
