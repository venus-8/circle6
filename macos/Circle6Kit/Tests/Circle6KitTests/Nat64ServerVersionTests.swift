import Testing
@testable import Circle6Kit

@Suite("Nat64ServerVersion")
struct Nat64ServerVersionTests {
    @Test func bareVersionGainsTheCommit() {
        #expect(Nat64ServerVersion.text(version: "0.7.0", build: "local-36342b6", commit: "36342b6") == "0.7.0 · 36342b6")
    }

    @Test func versionThatAlreadyContainsTheCommitStays() {
        #expect(Nat64ServerVersion.text(version: "0.3.35-g0c35409", build: "local-0c35409", commit: "0c35409") == "0.3.35-g0c35409")
    }

    @Test func emptyVersionFallsBackToBuild() {
        #expect(Nat64ServerVersion.text(version: "  ", build: "local-36342b6", commit: "unknown") == "local-36342b6")
        #expect(Nat64ServerVersion.text(version: nil, build: "dev", commit: "abcdef1") == "dev · abcdef1")
    }

    @Test func placeholderCommitIsNotAppended() {
        #expect(Nat64ServerVersion.text(version: "dev", build: "dev", commit: "unknown") == "dev")
        #expect(Nat64ServerVersion.text(version: "dev", build: "dev", commit: "dev") == "dev")
        #expect(Nat64ServerVersion.text(version: "dev", build: "dev", commit: " ") == "dev")
    }

    @Test func bothEmptyIsADash() {
        #expect(Nat64ServerVersion.text(version: nil, build: nil, commit: "36342b6") == "—")
        #expect(Nat64ServerVersion.text(version: "", build: "", commit: nil) == "—")
    }
}
