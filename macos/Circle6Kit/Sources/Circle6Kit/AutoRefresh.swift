/// Seconds for the server view's auto-refresh. Off is the app's default; the range is enforced here
/// so the UI and the poll agree without a SwiftUI test.
public enum AutoRefresh {
    public static let range = 5...300
    public static let defaultSeconds = 10
    public static let enabledKey = "circle6.autoRefresh"
    public static let secondsKey = "circle6.autoRefreshSeconds"

    public static func clamp(_ seconds: Int) -> Int {
        min(max(seconds, range.lowerBound), range.upperBound)
    }
}
