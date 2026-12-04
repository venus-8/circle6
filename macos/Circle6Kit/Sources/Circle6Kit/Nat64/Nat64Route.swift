/// Which detail stays on screen. `current` is the service from the latest `.ok`
/// info (nil while that entry is loading or failed). `remembered` is the last
/// non-nil service for the same entry. Current wins; both nil is the dns64 detail.
public enum Nat64Route {
    /// Exact `service` string from `/v1/info`. Not `ServerInfo.kind`.
    public static let service = "circle6-nat64"

    public static func isNat64(current: String?, remembered: String?) -> Bool {
        (current ?? remembered) == service
    }
}
