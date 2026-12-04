import Foundation
import Testing
@testable import Circle6Kit

@Suite("Nat64Runtime")
struct Nat64RuntimeCopyTests {
    @Test func nat64RuntimeDecodesLogFlows() throws {
        let state = try Nat64RuntimeState(json: JSONValue.parse(Data(#"{"log_level":"info","log_flows":false,"metrics":false}"#.utf8)))
        #expect(state == Nat64RuntimeState(logLevel: "info", logQueries: nil, metrics: false, logFlows: false))
        let on = try Nat64RuntimeState(json: JSONValue.parse(Data(#"{"log_level":"debug","log_flows":true,"metrics":true}"#.utf8)))
        #expect(on.logFlows == true)
        #expect(on.logQueries == nil)
    }

    @Test func omittedLogFlowsStaysNil() throws {
        let state = try Nat64RuntimeState(json: JSONValue.parse(Data(#"{"log_level":"warn","metrics":false}"#.utf8)))
        #expect(state.logFlows == nil)
        #expect(state.logQueries == nil)
        #expect(state.metrics == false)
    }

    @Test func flowLogChangeSendsOnlyLogFlows() throws {
        #expect(try Nat64RuntimeChange(logFlows: true).body() == Data(#"{"log_flows":true}"#.utf8))
        #expect(try Nat64RuntimeChange(logFlows: false).body() == Data(#"{"log_flows":false}"#.utf8))
        #expect(try Nat64RuntimeChange(metrics: true).body() == Data(#"{"metrics":true}"#.utf8))
    }

    @Test func notAnObjectThrows() {
        #expect(throws: ModelError.self) {
            try Nat64RuntimeState(json: JSONValue.parse(Data("[]".utf8)))
        }
    }
}
