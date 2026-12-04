import Foundation
import Security

public enum APIError: Error, Equatable, LocalizedError, Sendable {
    case noToken
    case invalidURL
    case unreachable(String)
    case pinMismatch(seen: String)
    case tokenRejected
    case http(status: Int, message: String?)
    case decoding(String)
    /// 409 `metrics disabled`: the endpoint exists but the server is not counting.
    case metricsDisabled

    public var errorDescription: String? {
        switch self {
        case .noToken: return "No token stored for this server."
        case .invalidURL: return "Invalid server URL."
        case .unreachable(let why): return "Server unreachable: \(why)"
        case .pinMismatch: return "Certificate does not match the pin."
        case .tokenRejected: return "Token rejected."
        case .http(let status, let message):
            if let message, !message.isEmpty { return "HTTP \(status): \(message)" }
            return "HTTP \(status)"
        case .decoding(let why): return "Unreadable reply: \(why)"
        case .metricsDisabled: return "Metrics are off."
        }
    }

    /// Maps a non-2xx reply: 401 is "token rejected", else status plus the body's `error` text.
    static func fromReply(status: Int, body: Data) -> APIError {
        if status == 401 { return .tokenRejected }
        let message = (try? JSONValue.parse(body))?["error"]?.stringValue
        if status == 409, message == "metrics disabled" { return .metricsDisabled }
        return .http(status: status, message: message)
    }
}

/// Server-trust challenge handler: the leaf certificate's SHA-256 must equal the pin; no other
/// trust path exists. On a mismatch the challenge is cancelled and the seen fingerprint kept.
final class PinningDelegate: NSObject, URLSessionDelegate, @unchecked Sendable {
    private let pin: String
    private let lock = NSLock()
    private var mismatchSeen: String?

    init(pin: String) {
        self.pin = pin
    }

    func takeMismatch() -> String? {
        lock.lock()
        defer { lock.unlock() }
        let value = mismatchSeen
        mismatchSeen = nil
        return value
    }

    private func setMismatch(_ seen: String) {
        lock.lock()
        mismatchSeen = seen
        lock.unlock()
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust
        else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        guard let seen = CertificatePin.leafFingerprint(of: trust) else {
            setMismatch("(no certificate)")
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        if CertificatePin.matches(seen: seen, pinned: pin) {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            setMismatch(seen)
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

/// Client for the circle6 `/v1` API: GET everywhere, PUT on `runtime`. Every request carries `Authorization: Bearer`.
public final class APIClient: Sendable {
    private let baseURL: URL
    private let token: String
    private let session: URLSession
    private let pinDelegate: PinningDelegate?
    private let ownsSession: Bool

    /// Production: pinned TLS session.
    public convenience init(baseURL: String, token: String, pinSHA256: String) throws {
        guard let url = URL(string: baseURL), url.scheme == "https", url.host != nil else { throw APIError.invalidURL }
        let delegate = PinningDelegate(pin: pinSHA256)
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 15
        config.waitsForConnectivity = false
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        self.init(baseURL: url, token: token, session: session, pinDelegate: delegate, ownsSession: true)
    }

    /// Tests: any session (a stubbed protocol), no pinning.
    public convenience init(baseURL: URL, token: String, session: URLSession) {
        self.init(baseURL: baseURL, token: token, session: session, pinDelegate: nil, ownsSession: false)
    }

    private init(baseURL: URL, token: String, session: URLSession, pinDelegate: PinningDelegate?, ownsSession: Bool) {
        self.baseURL = baseURL
        self.token = token
        self.session = session
        self.pinDelegate = pinDelegate
        self.ownsSession = ownsSession
    }

    deinit {
        if ownsSession { session.invalidateAndCancel() }
    }

    /// `item` is one path segment after the endpoint (`/v1/lists/<item>`); it is percent-encoded.
    /// `more` are further path segments after `item`, each percent-encoded as one segment.
    func request(_ endpoint: Endpoint, item: String? = nil, more: [String] = [], query: [URLQueryItem] = [], method: String = "GET",
                 body: Data? = nil, contentType: String = "application/json") throws -> URLRequest {
        guard var comps = URLComponents(url: baseURL, resolvingAgainstBaseURL: false) else { throw APIError.invalidURL }
        comps.path = "/v1/" + endpoint.rawValue
        if let item {
            for part in [item] + more {
                guard let segment = part.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed.subtracting(CharacterSet(charactersIn: "/"))) else {
                    throw APIError.invalidURL
                }
                comps.percentEncodedPath += "/" + segment
            }
        }
        comps.queryItems = query.isEmpty ? nil : query
        guard let url = comps.url else { throw APIError.invalidURL }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        if let body {
            req.httpBody = body
            req.setValue(contentType, forHTTPHeaderField: "Content-Type")
        }
        return req
    }

    private func map(_ error: Error) -> Error {
        if let api = error as? APIError { return api }
        if error is CancellationError { return error }
        if let seen = pinDelegate?.takeMismatch() { return APIError.pinMismatch(seen: seen) }
        if let urlError = error as? URLError, urlError.code == .cancelled, Task.isCancelled { return CancellationError() }
        return APIError.unreachable((error as? URLError)?.localizedDescription ?? error.localizedDescription)
    }

    /// Internal so the nat64 copies under `Nat64/` can decode a reply themselves.
    /// dns64 methods in this file call it the same way.
    func fetch(_ endpoint: Endpoint, item: String? = nil, more: [String] = [], query: [URLQueryItem] = [], method: String = "GET",
               body: Data? = nil, contentType: String = "application/json") async throws -> Data {
        let (data, status) = try await send(endpoint, item: item, more: more, query: query, method: method, body: body, contentType: contentType)
        guard (200..<300).contains(status) else { throw APIError.fromReply(status: status, body: data) }
        return data
    }

    /// The reply's body and status whatever the status is; only a transport failure throws.
    /// For a caller that reads more from a refusal than `APIError.fromReply` keeps.
    func send(_ endpoint: Endpoint, item: String? = nil, more: [String] = [], query: [URLQueryItem] = [], method: String = "GET",
              body: Data? = nil, contentType: String = "application/json") async throws -> (Data, Int) {
        let req = try request(endpoint, item: item, more: more, query: query, method: method, body: body, contentType: contentType)
        do {
            let (data, response) = try await session.data(for: req)
            guard let http = response as? HTTPURLResponse else { throw APIError.unreachable("not an HTTP reply") }
            return (data, http.statusCode)
        } catch {
            throw map(error)
        }
    }

    func fetchJSON(_ endpoint: Endpoint, query: [URLQueryItem] = []) async throws -> JSONValue {
        let data = try await fetch(endpoint, query: query)
        do {
            return try JSONValue.parse(data)
        } catch {
            throw APIError.decoding(error.localizedDescription)
        }
    }

    public func info() async throws -> ServerInfo {
        do { return try ServerInfo(json: try await fetchJSON(.info)) } catch let e as ModelError { throw APIError.decoding(e.localizedDescription) }
    }

    public func runtime() async throws -> RuntimeState {
        do { return try RuntimeState(json: try await fetchJSON(.runtime)) } catch let e as ModelError { throw APIError.decoding(e.localizedDescription) }
    }

    /// `PUT /v1/runtime`; returns the full state after the change.
    public func setRuntime(_ change: RuntimeChange) async throws -> RuntimeState {
        let data = try await fetch(.runtime, method: "PUT", body: try change.body())
        do { return try RuntimeState(json: try JSONValue.parse(data)) } catch let e as ModelError {
            throw APIError.decoding(e.localizedDescription)
        } catch { throw APIError.decoding(error.localizedDescription) }
    }

    public func config() async throws -> JSONValue { try await fetchJSON(.config) }

    public func status() async throws -> JSONValue { try await fetchJSON(.status) }

    public func metrics() async throws -> [MetricSample] {
        do { return try MetricSample.parseList(try await fetchJSON(.metrics)) } catch let e as ModelError { throw APIError.decoding(e.localizedDescription) }
    }

    public func top(_ query: TopQuery) async throws -> TopResponse {
        do { return try TopResponse(json: try await fetchJSON(.top, query: query.queryItems)) } catch let e as ModelError { throw APIError.decoding(e.localizedDescription) }
    }

    public func errors() async throws -> ErrorsReport {
        do { return try ErrorsReport(json: try await fetchJSON(.errors)) } catch let e as ModelError { throw APIError.decoding(e.localizedDescription) }
    }

    public func clients() async throws -> ClientsResponse {
        do { return try ClientsResponse(json: try await fetchJSON(.clients)) } catch let e as ModelError { throw APIError.decoding(e.localizedDescription) }
    }

    /// `/v1/logs` as events: `.connected` once the reply headers arrive, then lines and drop
    /// counts. The stream ends (throwing) when the connection ends; cancelling the consumer
    /// cancels the request.
    public func logEvents() -> AsyncThrowingStream<LogEvent, Error> {
        AsyncThrowingStream { continuation in
            let task = Task {
                do {
                    var req = try request(.logs)
                    req.setValue("text/event-stream", forHTTPHeaderField: "Accept")
                    req.timeoutInterval = 45
                    let (bytes, response) = try await session.bytes(for: req)
                    guard let http = response as? HTTPURLResponse else { throw APIError.unreachable("not an HTTP reply") }
                    guard (200..<300).contains(http.statusCode) else {
                        var body = Data()
                        for try await byte in bytes { body.append(byte); if body.count > 4096 { break } }
                        throw APIError.fromReply(status: http.statusCode, body: body)
                    }
                    continuation.yield(.connected)
                    var parser = SSEParser()
                    for try await line in bytes.lines {
                        if let event = parser.feed(line: line) { continuation.yield(LogEvent(event)) }
                    }
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: map(error))
                }
            }
            continuation.onTermination = { _ in task.cancel() }
        }
    }

    /// `GET /v1/capture?client=<address>`. `.connected` once the reply headers arrive, then rows and
    /// drop counts. The stream ends (throwing) when the connection ends; cancelling the consumer
    /// cancels the request. Not `LogEvent`: a capture row is its own type.
    public func captureEvents(client address: String) -> AsyncThrowingStream<CaptureFeed, Error> {
        AsyncThrowingStream { continuation in
            let task = Task {
                do {
                    var req = try request(.capture, query: [URLQueryItem(name: "client", value: address)])
                    req.setValue("text/event-stream", forHTTPHeaderField: "Accept")
                    req.timeoutInterval = 45
                    let (bytes, response) = try await session.bytes(for: req)
                    guard let http = response as? HTTPURLResponse else { throw APIError.unreachable("not an HTTP reply") }
                    guard (200..<300).contains(http.statusCode) else {
                        var body = Data()
                        for try await byte in bytes { body.append(byte); if body.count > 4096 { break } }
                        throw APIError.fromReply(status: http.statusCode, body: body)
                    }
                    continuation.yield(.connected)
                    var parser = SSEParser()
                    for try await line in bytes.lines {
                        if let event = parser.feed(line: line), let feed = CaptureFeed(event) {
                            continuation.yield(feed)
                        }
                    }
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: map(error))
                }
            }
            continuation.onTermination = { _ in task.cancel() }
        }
    }
}
