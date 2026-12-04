import Testing
@testable import Circle6Kit

@Suite struct BuildInfoTests {
    @Test func labelFromPlist() {
        let info = BuildInfo.current(infoDictionary: [
            "CFBundleShortVersionString": "0.3.5", "CFBundleVersion": "90", "GitRevision": "abc1234",
        ])
        #expect(info.shortLabel == "0.3.5 (90) · abc1234")
    }

    @Test func missingKeysFallBack() {
        #expect(BuildInfo.current(infoDictionary: [:]).shortLabel == "0.0.0 (1) · dev")
        #expect(BuildInfo.current(infoDictionary: nil).shortLabel == "0.0.0 (1) · dev")
    }

    @Test func wrongTypeFallsBack() {
        let info = BuildInfo.current(infoDictionary: ["CFBundleShortVersionString": 123, "GitRevision": "abc1234"])
        #expect(info.shortLabel == "0.0.0 (1) · abc1234")
    }
}
