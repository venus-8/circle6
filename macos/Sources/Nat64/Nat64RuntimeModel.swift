import Circle6Kit
import Foundation
import Observation

/// Runtime state of the selected nat64 server (`GET /v1/runtime`) and its changes (`PUT`).
/// `state` is always what the server last reported, so a control bound to it returns to the
/// server's value when a PUT fails; the failure text is in `error`.
@MainActor
@Observable
final class Nat64RuntimeModel {
    private(set) var state: Nat64RuntimeState?
    private(set) var error: String?
    private(set) var busy = false
    /// Bumped after every accepted PUT that carried `metrics`; the detail view rebuilds the
    /// sections with it, so a section that was "off" (or on) reloads.
    private(set) var metricsRevision = 0

    func load(_ client: APIClient) async {
        do {
            state = try await client.nat64Runtime()
            error = nil
        } catch is CancellationError {
            return
        } catch {
            self.error = AppModel.apiError(error).localizedDescription
        }
    }

    /// Returns the error text, nil when the server accepted the change.
    @discardableResult
    func apply(_ change: Nat64RuntimeChange, client: APIClient) async -> String? {
        busy = true
        defer { busy = false }
        do {
            state = try await client.nat64SetRuntime(change)
            error = nil
            if change.metrics != nil { metricsRevision += 1 }
            return nil
        } catch is CancellationError {
            return nil
        } catch {
            let text = AppModel.apiError(error).localizedDescription
            self.error = text
            if let current = try? await client.nat64Runtime() { state = current }
            return text
        }
    }
}
