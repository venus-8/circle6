import Foundation
import Testing
@testable import Circle6Kit

private func json(_ text: String) throws -> JSONValue {
    try JSONValue.parse(Data(text.utf8))
}

private func date(_ text: String) throws -> Date {
    try #require(Nat64Time.parse(text))
}

@Suite("Nat64Flows")
struct Nat64FlowsTests {
    @Test func flowsDecodesTheContractSample() throws {
        let snapshot = try Nat64FlowsReport(json: json("""
        {"tcp_live":2,"udp_live":1,"max":1024,"flows":[{"proto":"tcp","client":"[2001:db8::1]:51000","dst":"192.0.2.1:443","started_at":"2026-11-17T10:00:00Z","idle_s":3,"bytes_to_ipv4":1234,"bytes_from_ipv4":56789}],"truncated":false}
        """))
        #expect(snapshot.summary == "TCP 2 · UDP 1 · of 1024")
        #expect(snapshot.truncated == false)
        let row = try #require(snapshot.flows.first)
        #expect(row.proto == "tcp")
        #expect(row.destination == "192.0.2.1:443")
        #expect(row.idleText == "3 s")
        #expect(row.toText == "1.2 KiB")
        #expect(row.fromText == "55.5 KiB")
        #expect(row.ageText(at: try date("2026-11-17T10:01:30Z")) == "1 min")
        #expect(row.ageText(at: try date("2026-11-17T10:00:59Z")) == "59 s")
        #expect(row.ageText(at: try date("2026-11-17T11:00:00Z")) == "1 h")
        #expect(row.ageText(at: try date("2026-11-18T10:00:00Z")) == "1 d")
    }

    @Test func ageIsDashWithoutAStart() throws {
        let snapshot = try Nat64FlowsReport(json: json(#"{"flows":[{}]}"#))
        let row = try #require(snapshot.flows.first)
        #expect(row.ageText(at: try date("2026-11-17T10:00:10Z")) == "—")
        #expect(row.idleText == "0 s")
        #expect(row.toText == "0 B")
    }

    @Test func flowsNotAnObjectThrows() {
        #expect(throws: ModelError.self) { try Nat64FlowsReport(json: try json("[]")) }
    }

    @Test func flowsRoundTripUsesTheFlowsPath() async throws {
        let host = "nat64-flows-copy.test"
        StubProtocol.register(host: host) { _ in
            StubProtocol.Reply(status: 200, body: Data(#"{"tcp_live":1,"udp_live":0,"max":8,"flows":[],"truncated":true}"#.utf8))
        }
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [StubProtocol.self]
        let client = APIClient(baseURL: URL(string: "https://\(host):8443")!, token: "tok", session: URLSession(configuration: config))
        let snapshot = try await client.nat64Flows()
        #expect(snapshot.summary == "TCP 1 · UDP 0 · of 8")
        #expect(snapshot.truncated == true)
        let req = try #require(StubProtocol.requests(host: host).first)
        #expect(req.url?.path == "/v1/flows")
        #expect(req.value(forHTTPHeaderField: "Authorization") == "Bearer tok")
    }

    @Test func historyRoundTripRequestsSixtyMinutes() async throws {
        let host = "nat64-history-copy.test"
        StubProtocol.register(host: host) { _ in
            StubProtocol.Reply(status: 200, body: Data(#"{"minutes":60,"buckets":[]}"#.utf8))
        }
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [StubProtocol.self]
        let client = APIClient(baseURL: URL(string: "https://\(host):8443")!, token: "tok", session: URLSession(configuration: config))
        let history = try await client.nat64History(Nat64HistoryQuery(minutes: 100))
        #expect(history.minutes == 60)
        #expect(history.buckets.isEmpty)
        let url = try #require(StubProtocol.requests(host: host).first?.url)
        #expect(url.path == "/v1/history")
        #expect(url.query == "minutes=60")
    }

    @Test func historyMetricsDisabledIsTheOffError() async {
        let host = "nat64-history-409-copy.test"
        StubProtocol.register(host: host) { _ in
            StubProtocol.Reply(status: 409, body: Data(#"{"error":"metrics disabled"}"#.utf8))
        }
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [StubProtocol.self]
        let client = APIClient(baseURL: URL(string: "https://\(host):8443")!, token: "tok", session: URLSession(configuration: config))
        await #expect(throws: APIError.metricsDisabled) { try await client.nat64History() }
    }
}
