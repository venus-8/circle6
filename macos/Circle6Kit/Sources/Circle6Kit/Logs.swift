import Foundation

public struct SSEEvent: Sendable, Equatable {
    public let name: String
    public let data: String
}

/// Line-based SSE reader. A `data:` line is one event (the daemon sends one line per event), named
/// by the `event:` line before it, else `message`. `:` comments and other fields are ignored.
public struct SSEParser: Sendable {
    private var pendingName: String?

    public init() {}

    public mutating func feed(line rawLine: String) -> SSEEvent? {
        var line = rawLine
        while line.hasSuffix("\r") { line.removeLast() }
        if line.isEmpty {
            pendingName = nil
            return nil
        }
        if line.hasPrefix(":") { return nil }
        let field: String
        var value: String
        if let colon = line.firstIndex(of: ":") {
            field = String(line[..<colon])
            value = String(line[line.index(after: colon)...])
            if value.hasPrefix(" ") { value.removeFirst() }
        } else {
            field = line
            value = ""
        }
        switch field {
        case "event":
            pendingName = value
            return nil
        case "data":
            let name = pendingName.flatMap { $0.isEmpty ? nil : $0 } ?? "message"
            pendingName = nil
            return SSEEvent(name: name, data: value)
        default:
            return nil
        }
    }
}

public enum LogEvent: Sendable, Equatable {
    case connected
    case line(String)
    case dropped(Int)

    public init(_ event: SSEEvent) {
        if event.name == "dropped" {
            self = .dropped(Int(event.data.trimmingCharacters(in: .whitespaces)) ?? 0)
        } else {
            self = .line(event.data)
        }
    }
}

public struct LogLine: Sendable, Equatable, Identifiable {
    public let id: Int
    public let text: String

    /// Shown lines as one block: each `text`, joined by `\n`, no extra row. Empty is `""`.
    public static func joinedText(_ lines: [LogLine]) -> String {
        lines.map(\.text).joined(separator: "\n")
    }
}

/// Client-side log buffer, capped; the oldest lines go first.
public struct LogBuffer: Sendable, Equatable {
    public static let capacity = 5000

    public private(set) var lines: [LogLine] = []
    /// `dropped` total of the current connection, as the server reported it.
    public private(set) var droppedOnConnection = 0
    private var nextID = 0
    private let capacity: Int

    public init(capacity: Int = LogBuffer.capacity) {
        self.capacity = max(1, capacity)
    }

    public mutating func append(_ text: String) {
        lines.append(LogLine(id: nextID, text: text))
        nextID += 1
        if lines.count > capacity { lines.removeFirst(lines.count - capacity) }
    }

    public mutating func apply(_ event: LogEvent) {
        switch event {
        case .connected: droppedOnConnection = 0
        case .line(let text): append(text)
        case .dropped(let n): droppedOnConnection = n
        }
    }

    /// Lines held now. Same join as `LogLine.joinedText`; the view passes `displayed` (the pause snapshot).
    public var joinedText: String { LogLine.joinedText(lines) }
}

/// Reconnect delays 1, 2, 5, 10 s, then 10 s until a connection succeeds.
public struct ReconnectBackoff: Sendable, Equatable {
    public static let delays: [Double] = [1, 2, 5, 10]
    private var attempt = 0

    public init() {}

    public mutating func next() -> Double {
        let delay = Self.delays[min(attempt, Self.delays.count - 1)]
        attempt += 1
        return delay
    }

    public mutating func reset() {
        attempt = 0
    }
}
