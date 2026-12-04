import Foundation
import Testing
@testable import Circle6Kit

/// Answers every request from an in-process handler: no socket, no network.
final class StubProtocol: URLProtocol, @unchecked Sendable {
    struct Reply {
        var status: Int
        var body: Data
    }

    // Each test uses its own host name as the key, so parallel tests do not collide.
    nonisolated(unsafe) static var handlers: [String: @Sendable (URLRequest) -> Reply] = [:]
    nonisolated(unsafe) static var seen: [String: [URLRequest]] = [:]
    static let lock = NSLock()

    static func register(host: String, handler: @escaping @Sendable (URLRequest) -> Reply) {
        lock.lock()
        handlers[host] = handler
        seen[host] = []
        lock.unlock()
    }

    static func requests(host: String) -> [URLRequest] {
        lock.lock()
        defer { lock.unlock() }
        return seen[host] ?? []
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let host = request.url?.host ?? ""
        Self.lock.lock()
        let handler = Self.handlers[host]
        Self.seen[host, default: []].append(request)
        Self.lock.unlock()
        let reply = handler?(request) ?? Reply(status: 599, body: Data())
        let response = HTTPURLResponse(url: request.url!, statusCode: reply.status, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: reply.body)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

private func client(host: String, token: String = "tok", handler: @escaping @Sendable (URLRequest) -> StubProtocol.Reply) -> APIClient {
    StubProtocol.register(host: host, handler: handler)
    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [StubProtocol.self]
    return APIClient(baseURL: URL(string: "https://\(host):8443")!, token: token, session: URLSession(configuration: config))
}

private func ok(_ text: String) -> StubProtocol.Reply { .init(status: 200, body: Data(text.utf8)) }

@Suite("APIClient")
struct ClientTests {
    @Test func infoSendsBearerAndDecodes() async throws {
        let c = client(host: "info.test") { _ in ok(#"{"service":"circle6-dns64","version":"1","endpoints":["info"],"extra":1}"#) }
        let info = try await c.info()
        #expect(info.kind == "dns64")
        let req = try #require(StubProtocol.requests(host: "info.test").first)
        #expect(req.value(forHTTPHeaderField: "Authorization") == "Bearer tok")
        #expect(req.httpMethod == "GET")
        #expect(req.url?.path == "/v1/info")
    }

    @Test func topSendsClampedQuery() async throws {
        let c = client(host: "top.test") { _ in ok(#"{"minutes":60,"tops":[]}"#) }
        _ = try await c.top(TopQuery(minutes: 999, n: 0))
        let url = try #require(StubProtocol.requests(host: "top.test").first?.url)
        #expect(url.path == "/v1/top")
        #expect(url.query == "minutes=60&n=1")
    }

    @Test func configAndStatusAreGenericTrees() async throws {
        let c = client(host: "tree.test") { _ in ok(#"{"b":1,"a":{"c":[1,2]}}"#) }
        let config = try await c.config()
        #expect(JSONNode.roots(of: config).map(\.label) == ["b", "a"])
        let status = try await c.status()
        #expect(status == config)
        #expect(StubProtocol.requests(host: "tree.test").map { $0.url?.path } == ["/v1/config", "/v1/status"])
    }

    @Test func unauthorizedIsTokenRejected() async {
        let c = client(host: "401.test") { _ in .init(status: 401, body: Data(#"{"error":"bad token"}"#.utf8)) }
        await #expect(throws: APIError.tokenRejected) { try await c.info() }
    }

    @Test func httpErrorCarriesServerText() async {
        let c = client(host: "400.test") { _ in .init(status: 400, body: Data(#"{"error":"minutes out of range"}"#.utf8)) }
        await #expect(throws: APIError.http(status: 400, message: "minutes out of range")) { try await c.metrics() }
    }

    @Test func httpErrorWithoutJSONBody() async {
        let c = client(host: "502.test") { _ in .init(status: 502, body: Data("<html>".utf8)) }
        await #expect(throws: APIError.http(status: 502, message: nil)) { try await c.info() }
    }

    @Test func garbageBodyIsDecodingError() async {
        let c = client(host: "garbage.test") { _ in ok("not json") }
        await #expect(throws: APIError.self) { try await c.info() }
        let c2 = client(host: "array.test") { _ in ok("[1]") }
        await #expect(throws: APIError.self) { try await c2.info() }
    }

    @Test func metricsDecodeThroughClient() async throws {
        let c = client(host: "metrics.test") { _ in ok(#"{"metrics":[{"name":"queries","value":3,"type":"counter"}]}"#) }
        let samples = try await c.metrics()
        #expect(samples.map(\.name) == ["queries"])
    }

    @Test func productionInitRejectsNonHTTPS() {
        #expect(throws: APIError.invalidURL) { try APIClient(baseURL: "http://[::1]:1", token: "t", pinSHA256: String(repeating: "a", count: 64)) }
        #expect(throws: APIError.invalidURL) { try APIClient(baseURL: "not a url", token: "t", pinSHA256: String(repeating: "a", count: 64)) }
    }

    @Test func errorTextsForTheUI() {
        #expect(APIError.tokenRejected.errorDescription == "Token rejected.")
        #expect(APIError.http(status: 500, message: "boom").errorDescription == "HTTP 500: boom")
        #expect(APIError.http(status: 500, message: nil).errorDescription == "HTTP 500")
        #expect(APIError.pinMismatch(seen: "ab").errorDescription == "Certificate does not match the pin.")
    }
}
