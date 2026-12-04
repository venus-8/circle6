import Foundation

enum Nat64Time {
    /// Same two ISO-8601 passes as `ServerInfo.parseDate`. Copied so nat64 decoding does not call it.
    static func parse(_ text: String) -> Date? {
        let withFraction = ISO8601DateFormatter()
        withFraction.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = withFraction.date(from: text) { return date }
        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        return plain.date(from: text)
    }
}

/// Binary units, one decimal from KiB up: `0 B`, `1.5 KiB`. Locale-independent.
public enum Nat64Bytes {
    public static func text(_ bytes: Double) -> String {
        let units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]
        var value = max(0, bytes)
        var index = 0
        while value >= 1024, index < units.count - 1 {
            value /= 1024
            index += 1
        }
        if index == 0 { return "\(Int64(value)) B" }
        return String(format: "%.1f %@", locale: Locale(identifier: "en_US_POSIX"), value, units[index])
    }
}

/// Binary identity on the nat64 bar. `version`, or `build` when version is empty.
/// A tag build's `version` is `X.Y.Z` with no `-g<sha>` (`scripts/version.ts` drops the hash
/// when the count since the tag is 0); the commit is a separate `/v1/info` field. Append it
/// unless it is already inside the chosen string, or it is the link-time placeholder.
public enum Nat64ServerVersion {
    public static func text(version: String?, build: String?, commit: String?) -> String {
        let version = version?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let build = build?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let base = !version.isEmpty ? version : build
        guard !base.isEmpty else { return "—" }
        let commit = commit?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !commit.isEmpty, commit != "unknown", commit != "dev", !base.contains(commit) else { return base }
        return "\(base) · \(commit)"
    }
}

/// The "other" row: `total` minus the shown rows, floored at 0.
public enum Nat64OtherRow {
    public static func remainder(total: Int, shown: [Int]) -> Int {
        max(0, total - shown.reduce(0, +))
    }
}

/// A 409 `metrics disabled` hides the section only when the section honours the gate.
/// The flows section passes `honorGate: false`, so the same 409 stays a toolbar error.
public enum Nat64RefreshGate {
    public static func metricsOff(_ error: Error, honorGate: Bool) -> Bool {
        if case APIError.metricsDisabled = error { return honorGate }
        return false
    }
}
