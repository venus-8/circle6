import Foundation

extension APIClient {
    public func nat64Runtime() async throws -> Nat64RuntimeState {
        do { return try Nat64RuntimeState(json: try await fetchJSON(.runtime)) } catch let error as ModelError {
            throw APIError.decoding(error.localizedDescription)
        }
    }

    /// `PUT /v1/runtime`; returns the full state after the change.
    public func nat64SetRuntime(_ change: Nat64RuntimeChange) async throws -> Nat64RuntimeState {
        let data = try await fetch(.runtime, method: "PUT", body: try change.body())
        do { return try Nat64RuntimeState(json: try JSONValue.parse(data)) } catch let error as ModelError {
            throw APIError.decoding(error.localizedDescription)
        } catch {
            throw APIError.decoding(error.localizedDescription)
        }
    }

    public func nat64Metrics() async throws -> [Nat64MetricSample] {
        do { return try Nat64MetricSample.parseList(try await fetchJSON(.metrics)) } catch let error as ModelError {
            throw APIError.decoding(error.localizedDescription)
        }
    }

    public func nat64Top(_ query: Nat64TopQuery) async throws -> Nat64TopResponse {
        do { return try Nat64TopResponse(json: try await fetchJSON(.top, query: query.queryItems)) } catch let error as ModelError {
            throw APIError.decoding(error.localizedDescription)
        }
    }

    public func nat64Errors() async throws -> Nat64ErrorsReport {
        do { return try Nat64ErrorsReport(json: try await fetchJSON(.errors)) } catch let error as ModelError {
            throw APIError.decoding(error.localizedDescription)
        }
    }

    public func nat64Clients() async throws -> Nat64ClientsResponse {
        do { return try Nat64ClientsResponse(json: try await fetchJSON(.clients)) } catch let error as ModelError {
            throw APIError.decoding(error.localizedDescription)
        }
    }

    public func nat64Flows() async throws -> Nat64FlowsReport {
        do { return try Nat64FlowsReport(json: try await fetchJSON(.flows)) } catch let error as ModelError {
            throw APIError.decoding(error.localizedDescription)
        }
    }

    /// `GET /v1/history?minutes=`. Metrics-gated on the server: 409 `metrics disabled` while off.
    public func nat64History(_ query: Nat64HistoryQuery = Nat64HistoryQuery()) async throws -> Nat64HistoryReport {
        do { return try Nat64HistoryReport(json: try await fetchJSON(.history, query: query.queryItems)) } catch let error as ModelError {
            throw APIError.decoding(error.localizedDescription)
        }
    }
}
