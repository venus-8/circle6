import Foundation
import Testing
@testable import Circle6Kit

private func client(host: String, handler: @escaping @Sendable (URLRequest) -> StubProtocol.Reply) -> APIClient {
    StubProtocol.register(host: host, handler: handler)
    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [StubProtocol.self]
    return APIClient(baseURL: URL(string: "https://\(host):8443")!, token: "tok", session: URLSession(configuration: config))
}

private func reply(_ status: Int, _ text: String) -> StubProtocol.Reply { .init(status: status, body: Data(text.utf8)) }

/// URLSession hands a stub protocol the body as a stream.
private func bodyText(_ request: URLRequest) -> String {
    if let data = request.httpBody { return String(decoding: data, as: UTF8.self) }
    guard let stream = request.httpBodyStream else { return "" }
    stream.open()
    defer { stream.close() }
    var data = Data()
    var buffer = [UInt8](repeating: 0, count: 1024)
    while stream.hasBytesAvailable {
        let n = stream.read(&buffer, maxLength: buffer.count)
        if n <= 0 { break }
        data.append(buffer, count: n)
    }
    return String(decoding: data, as: UTF8.self)
}

@Suite("Runtime")
struct RuntimeTests {
    @Test func getDecodesStateAndNat64OmitsLogQueries() async throws {
        let dns = client(host: "rt-get.test") { _ in reply(200, #"{"log_level":"info","log_queries":false,"metrics":true,"x":1}"#) }
        let state = try await dns.runtime()
        #expect(state == RuntimeState(logLevel: "info", logQueries: false, metrics: true))
        #expect(state.level == .info)
        let req = try #require(StubProtocol.requests(host: "rt-get.test").first)
        #expect(req.httpMethod == "GET")
        #expect(req.url?.path == "/v1/runtime")

        let nat = client(host: "rt-nat.test") { _ in reply(200, #"{"log_level":"warn","metrics":false}"#) }
        let natState = try await nat.runtime()
        #expect(natState.logQueries == nil)
        #expect(natState.metrics == false)
    }

    /// dns64 runtime sample.
    @Test func dns64RuntimeDecodes() throws {
        let state = try RuntimeState(json: JSONValue.parse(Data(#"{"log_level":"info","log_queries":false,"metrics":false}"#.utf8)))
        #expect(state == RuntimeState(logLevel: "info", logQueries: false, metrics: false))
    }

    @Test func queryLogChangeSendsOnlyLogQueries() throws {
        #expect(try RuntimeChange(logQueries: true).body() == Data(#"{"log_queries":true}"#.utf8))
    }

    @Test func putSendsJSONWithContentTypeAndOnlySetKeys() async throws {
        let c = client(host: "rt-put.test") { _ in reply(200, #"{"log_level":"debug","log_queries":true,"metrics":false}"#) }
        let state = try await c.setRuntime(RuntimeChange(logLevel: .debug, metrics: false))
        #expect(state == RuntimeState(logLevel: "debug", logQueries: true, metrics: false))
        let req = try #require(StubProtocol.requests(host: "rt-put.test").first)
        #expect(req.httpMethod == "PUT")
        #expect(req.url?.path == "/v1/runtime")
        #expect(req.value(forHTTPHeaderField: "Content-Type") == "application/json")
        #expect(req.value(forHTTPHeaderField: "Authorization") == "Bearer tok")
        #expect(bodyText(req) == #"{"log_level":"debug","metrics":false}"#)
    }

    @Test func putFailureCarriesTheServerMessage() async throws {
        let c = client(host: "rt-400.test") { _ in reply(400, #"{"error":"unknown level"}"#) }
        await #expect(throws: APIError.http(status: 400, message: "unknown level")) {
            _ = try await c.setRuntime(RuntimeChange(logQueries: true))
        }
    }

    @Test func conflictWithMetricsDisabledMapsToItsOwnCase() async throws {
        let c = client(host: "rt-409.test") { _ in reply(409, #"{"error":"metrics disabled"}"#) }
        await #expect(throws: APIError.metricsDisabled) { _ = try await c.metrics() }
        await #expect(throws: APIError.metricsDisabled) { _ = try await c.errors() }
        let other = client(host: "rt-409b.test") { _ in reply(409, #"{"error":"something else"}"#) }
        await #expect(throws: APIError.http(status: 409, message: "something else")) { _ = try await other.metrics() }
    }

    @Test func runtimeIsAnEndpointName() throws {
        let info = try ServerInfo(json: JSONValue.parse(Data(#"{"endpoints":["info","runtime"]}"#.utf8)))
        #expect(info.serves(.runtime))
    }
}

@Suite("OtherRow")
struct OtherRowTests {
    @Test func otherIsTotalMinusShownRowsAndNeverNegative() throws {
        #expect(OtherRow.remainder(total: 10, shown: [4, 3]) == 3)
        #expect(OtherRow.remainder(total: 5, shown: [4, 3]) == 0)

        let top = try TopResponse(json: JSONValue.parse(Data(
            #"{"tops":[{"name":"domains","items":[{"key":"a","count":4},{"key":"b","count":3}],"other":99,"total":10}]}"#.utf8)))
        #expect(top.tops[0].other == 99)
        #expect(top.tops[0].otherDisplayed == 3)

        let errors = try ErrorsReport(json: JSONValue.parse(Data(
            #"{"domains":{"items":[{"key":"a","count":4}],"other":0,"total":9}}"#.utf8)))
        #expect(errors.domains.otherDisplayed == 5)
    }
}

@Suite("ServerAddress")
struct ServerAddressTests {
    private func entry(_ url: String) -> ServerEntry { ServerEntry(id: "1", name: "n", baseURL: url, pinSHA256: "") }

    @Test func formatsHostAndPort() {
        #expect(entry("https://[2001:db8::1]:8443").address == "[2001:db8::1]:8443")
        #expect(entry("https://[2001:db8::1]").address == "[2001:db8::1]:443")
        #expect(entry("https://router.example:9443").address == "router.example:9443")
    }
}
