import Foundation

/// The running app's build stamp for the window's bottom-right label (#87). Shape
/// `X (N) · rev`. Info.plist keys: `CFBundleShortVersionString`
/// (MARKETING_VERSION, same number as `bun scripts/version.ts`), `CFBundleVersion` (commit count),
/// `GitRevision` (short sha, project-generation.sh).
public struct BuildInfo: Equatable, Sendable {
    public let shortVersion: String
    public let build: String
    public let gitRevision: String

    /// Fallbacks match project-generation.sh, so a plist missing a key shows what the xcconfig would.
    public static let unknownShortVersion = "0.0.0"
    public static let unknownBuild = "1"
    public static let unknownGitRevision = "dev"

    public init(shortVersion: String, build: String, gitRevision: String) {
        self.shortVersion = shortVersion
        self.build = build
        self.gitRevision = gitRevision
    }

    public static func current(infoDictionary: [String: Any]? = Bundle.main.infoDictionary) -> BuildInfo {
        BuildInfo(
            shortVersion: infoDictionary?["CFBundleShortVersionString"] as? String ?? unknownShortVersion,
            build: infoDictionary?["CFBundleVersion"] as? String ?? unknownBuild,
            gitRevision: infoDictionary?["GitRevision"] as? String ?? unknownGitRevision)
    }

    public var shortLabel: String {
        "\(shortVersion) (\(build)) · \(gitRevision)"
    }
}
