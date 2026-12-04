import Foundation

public enum Nat64LogLevel: String, CaseIterable, Sendable, Identifiable {
    case debug, info, warn, error

    public var id: String { rawValue }
}

/// nat64 `GET /v1/runtime`. `logQueries` is nil when the server omits it. `logFlows` is nil when omitted.
public struct Nat64RuntimeState: Sendable, Equatable {
    public let logLevel: String
    public let logQueries: Bool?
    public let metrics: Bool
    public let logFlows: Bool?

    public init(logLevel: String, logQueries: Bool?, metrics: Bool, logFlows: Bool? = nil) {
        self.logLevel = logLevel
        self.logQueries = logQueries
        self.metrics = metrics
        self.logFlows = logFlows
    }

    public init(json: JSONValue) throws {
        guard json.isObject else { throw ModelError.notAnObject("runtime") }
        logLevel = json["log_level"]?.stringValue ?? ""
        if case .bool(let on)? = json["log_queries"] { logQueries = on } else { logQueries = nil }
        if case .bool(let on)? = json["metrics"] { metrics = on } else { metrics = false }
        if case .bool(let on)? = json["log_flows"] { logFlows = on } else { logFlows = nil }
    }

    public var level: Nat64LogLevel? { Nat64LogLevel(rawValue: logLevel) }
}

/// Body of nat64 `PUT /v1/runtime`: only the keys that are set are sent.
public struct Nat64RuntimeChange: Sendable, Equatable {
    public var logLevel: Nat64LogLevel?
    public var logQueries: Bool?
    public var metrics: Bool?
    public var logFlows: Bool?

    public init(logLevel: Nat64LogLevel? = nil, logQueries: Bool? = nil, metrics: Bool? = nil, logFlows: Bool? = nil) {
        self.logLevel = logLevel
        self.logQueries = logQueries
        self.metrics = metrics
        self.logFlows = logFlows
    }

    public func body() throws -> Data {
        var object: [String: Any] = [:]
        if let logLevel { object["log_level"] = logLevel.rawValue }
        if let logQueries { object["log_queries"] = logQueries }
        if let logFlows { object["log_flows"] = logFlows }
        if let metrics { object["metrics"] = metrics }
        return try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }
}
