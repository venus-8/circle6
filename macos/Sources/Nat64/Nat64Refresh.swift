import Circle6Kit
import Observation
import SwiftUI

/// Nat64 copy of `RefreshModel`. The metrics-gate opt-out lives here, not on the dns64 refresh path.
@MainActor
@Observable
final class Nat64RefreshModel {
    private(set) var status = RefreshStatus()
    /// The last fetch answered 409 `metrics disabled` and this section honours the gate.
    private(set) var metricsOff = false

    var hasData: Bool { status.lastGood != nil }
    var failed: Bool {
        if case .error = status.phase { return true }
        return false
    }

    /// `honorMetricsGate` is false for flows: a 409 is then a toolbar error, not `MetricsOffView`.
    func perform(manual: Bool = false, honorMetricsGate: Bool = true, _ work: () async throws -> Void) async {
        let visible = manual || !hasData
        if visible { status.begin() }
        do {
            try await work()
            metricsOff = false
            status.succeed(at: Date(), celebrate: visible)
            if visible {
                let token = status.token
                Task {
                    try? await Task.sleep(for: .seconds(RefreshStatus.justUpdatedSeconds))
                    status.settle(token: token)
                }
            }
        } catch is CancellationError {
            status.cancel()
        } catch {
            if Nat64RefreshGate.metricsOff(error, honorGate: honorMetricsGate) {
                metricsOff = true
                status.cancel()
            } else {
                status.fail(Self.message(AppModel.apiError(error)))
            }
        }
    }

    private static func message(_ error: APIError) -> String {
        if case .pinMismatch(let seen) = error {
            return "\(error.localizedDescription) Fingerprint the server presented: \(seen)"
        }
        return error.localizedDescription
    }
}

/// The shared toolbar chrome, bound to `Nat64RefreshModel`.
struct Nat64SectionToolbar<Trailing: View>: View {
    let refresh: Nat64RefreshModel
    let refreshHelp: String
    let action: () -> Void
    @ViewBuilder let trailing: Trailing

    init(refresh: Nat64RefreshModel, refreshHelp: String = "Refresh (⌘R)", action: @escaping () -> Void,
         @ViewBuilder trailing: () -> Trailing) {
        self.refresh = refresh
        self.refreshHelp = refreshHelp
        self.action = action
        self.trailing = trailing()
    }

    var body: some View {
        SectionToolbar(
            busy: refresh.status.isRefreshing,
            refreshHelp: refreshHelp,
            action: action,
            status: { RefreshStatusLabel(status: refresh.status) },
            trailing: { trailing })
    }
}

extension Nat64SectionToolbar where Trailing == EmptyView {
    init(refresh: Nat64RefreshModel, action: @escaping () -> Void) {
        self.init(refresh: refresh, action: action) { EmptyView() }
    }
}
