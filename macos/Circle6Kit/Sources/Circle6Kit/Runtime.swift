import Foundation

public enum LogLevel: String, CaseIterable, Sendable, Identifiable {
    case debug, info, warn, error

    public var id: String { rawValue }
}

/// `GET /v1/runtime` and the reply to `PUT`. `logQueries` is nil when the server omits it.
/// `logLevel` is kept as sent, so a level this build does not know still shows.
public struct RuntimeState: Sendable, Equatable {
    public let logLevel: String
    public let logQueries: Bool?
    public let metrics: Bool

    public init(logLevel: String, logQueries: Bool?, metrics: Bool) {
        self.logLevel = logLevel
        self.logQueries = logQueries
        self.metrics = metrics
    }

    public init(json: JSONValue) throws {
        guard json.isObject else { throw ModelError.notAnObject("runtime") }
        logLevel = json["log_level"]?.stringValue ?? ""
        if case .bool(let on)? = json["log_queries"] { logQueries = on } else { logQueries = nil }
        if case .bool(let on)? = json["metrics"] { metrics = on } else { metrics = false }
    }

    public var level: LogLevel? { LogLevel(rawValue: logLevel) }
}

/// Body of `PUT /v1/runtime`: only the keys that are set are sent.
public struct RuntimeChange: Sendable, Equatable {
    public var logLevel: LogLevel?
    public var logQueries: Bool?
    public var metrics: Bool?

    public init(logLevel: LogLevel? = nil, logQueries: Bool? = nil, metrics: Bool? = nil) {
        self.logLevel = logLevel
        self.logQueries = logQueries
        self.metrics = metrics
    }

    public func body() throws -> Data {
        var object: [String: Any] = [:]
        if let logLevel { object["log_level"] = logLevel.rawValue }
        if let logQueries { object["log_queries"] = logQueries }
        if let metrics { object["metrics"] = metrics }
        return try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }
}
