import Foundation

/// One live NAT64 flow from `GET /v1/flows`. An ICMP echo is not a flow.
public struct Nat64Flow: Sendable, Equatable, Identifiable {
    public var id: String { proto + "\u{1}" + client + "\u{1}" + destination + "\u{1}" + startedAtText }
    public let proto: String
    public let client: String
    public let destination: String
    public let startedAt: Date?
    public let startedAtText: String
    /// Missing start sorts as the oldest row, so newest-first keeps it last.
    public var startedAtSort: Date { startedAt ?? .distantPast }
    public let idleS: Int
    public let bytesToIPv4: Int
    public let bytesFromIPv4: Int

    init?(_ value: JSONValue) {
        guard case .object = value else { return nil }
        proto = value["proto"]?.stringValue ?? ""
        client = value["client"]?.stringValue ?? ""
        destination = value["dst"]?.stringValue ?? ""
        startedAtText = value["started_at"]?.stringValue ?? ""
        startedAt = startedAtText.isEmpty ? nil : Nat64Time.parse(startedAtText)
        idleS = value["idle_s"]?.intValue ?? 0
        bytesToIPv4 = value["bytes_to_ipv4"]?.intValue ?? 0
        bytesFromIPv4 = value["bytes_from_ipv4"]?.intValue ?? 0
    }

    /// Whole units from `started_at`. Nil when the server sent no time.
    public func ageText(at now: Date) -> String {
        guard let startedAt else { return "—" }
        let seconds = max(0, Int(now.timeIntervalSince(startedAt)))
        if seconds < 60 { return "\(seconds) s" }
        let minutes = seconds / 60
        if minutes < 60 { return "\(minutes) min" }
        let hours = minutes / 60
        if hours < 24 { return "\(hours) h" }
        return "\(hours / 24) d"
    }

    public var idleText: String { "\(idleS) s" }
    public var toText: String { Nat64Bytes.text(Double(bytesToIPv4)) }
    public var fromText: String { Nat64Bytes.text(Double(bytesFromIPv4)) }
}

/// nat64 `GET /v1/flows`. `summary` is the section line "TCP n · UDP n · of max".
public struct Nat64FlowsReport: Sendable, Equatable {
    public let tcpLive: Int
    public let udpLive: Int
    public let max: Int
    public let flows: [Nat64Flow]
    public let truncated: Bool

    public var summary: String { "TCP \(tcpLive) · UDP \(udpLive) · of \(max)" }

    public init(json: JSONValue) throws {
        guard json.isObject else { throw ModelError.notAnObject("flows") }
        tcpLive = json["tcp_live"]?.intValue ?? 0
        udpLive = json["udp_live"]?.intValue ?? 0
        max = json["max"]?.intValue ?? 0
        truncated = {
            if case .bool(let on)? = json["truncated"] { return on }
            return false
        }()
        flows = (json["flows"]?.arrayValue ?? []).compactMap(Nat64Flow.init)
    }
}
