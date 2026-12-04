import Foundation

/// State of the section toolbar's status slot: idle, refreshing, just updated, error.
/// `lastGood` survives an error so the slot can say "last update HH:mm:ss".
public struct RefreshStatus: Equatable, Sendable {
    public enum Phase: Equatable, Sendable {
        case idle
        case refreshing
        case justUpdated
        case error(String)
    }

    /// How long the "just updated" state lasts before the slot returns to idle.
    public static let justUpdatedSeconds = 1.5

    public private(set) var phase: Phase = .idle
    public private(set) var lastGood: Date?
    /// Bumped on every `.justUpdated`; `settle(token:)` ignores a stale one.
    public private(set) var token = 0

    public init() {}

    public var isRefreshing: Bool { phase == .refreshing }

    /// A visible fetch starts (first load, button, changed query). Polls do not call this.
    public mutating func begin() {
        phase = .refreshing
    }

    /// `celebrate`: show "just updated" (visible fetches); a silent poll keeps `.idle`.
    public mutating func succeed(at date: Date, celebrate: Bool) {
        lastGood = date
        if celebrate {
            token += 1
            phase = .justUpdated
        } else if phase != .justUpdated {
            phase = .idle
        }
    }

    public mutating func fail(_ message: String) {
        phase = .error(message)
    }

    /// A fetch that was cancelled (view left, query changed) leaves no trace.
    public mutating func cancel() {
        if phase == .refreshing { phase = .idle }
    }

    /// Ends `.justUpdated` of that token only.
    public mutating func settle(token: Int) {
        if phase == .justUpdated, token == self.token { phase = .idle }
    }
}
