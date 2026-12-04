import Circle6Kit
import Observation
import SwiftUI

/// Drives a section's `RefreshStatus`. A fetch is visible (spinner, then "just updated") on the first
/// load, after an error-only history, and on `manual`; later polls only update the time or the error.
@MainActor
@Observable
final class RefreshModel {
    private(set) var status = RefreshStatus()
    /// The last fetch answered 409 `metrics disabled`: the section shows `MetricsOffView`, not an error.
    private(set) var metricsOff = false

    var hasData: Bool { status.lastGood != nil }
    var failed: Bool {
        if case .error = status.phase { return true }
        return false
    }

    /// A 409 `metrics disabled` shows `MetricsOffView` instead of a toolbar error.
    func perform(manual: Bool = false, _ work: () async throws -> Void) async {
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
        } catch APIError.metricsDisabled {
            metricsOff = true
            status.cancel()
        } catch {
            status.fail(Self.message(AppModel.apiError(error)))
        }
    }

    private static func message(_ error: APIError) -> String {
        if case .pinMismatch(let seen) = error {
            return "\(error.localizedDescription) Fingerprint the server presented: \(seen)"
        }
        return error.localizedDescription
    }
}

/// The one row under the section picker: Refresh left, status text, section controls trailing.
/// 28 pt high in every state.
struct SectionToolbar<Status: View, Trailing: View>: View {
    let busy: Bool
    let refreshHelp: String
    let action: () -> Void
    @ViewBuilder let status: Status
    @ViewBuilder let trailing: Trailing
    @Environment(\.theme) private var theme

    static var height: CGFloat { 28 }

    var body: some View {
        HStack(spacing: 10) {
            Button(action: action) {
                Group {
                    if busy {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: "arrow.clockwise")
                    }
                }
                .frame(width: 30 - 16, height: 24 - 8)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .keyboardShortcut("r", modifiers: .command)
            .disabled(busy)
            .help(refreshHelp)
            .accessibilityLabel("Refresh")
            status
                .font(theme.callout)
                .lineLimit(1)
                .truncationMode(.tail)
                .layoutPriority(-1)
            Spacer(minLength: 0)
            HStack(spacing: 14) { trailing }
                .fixedSize()
        }
        .frame(height: Self.height)
        .clipped()
    }
}

/// Status slot for `RefreshStatus`.
struct RefreshStatusLabel: View {
    let status: RefreshStatus

    var body: some View {
        switch status.phase {
        case .idle:
            if let last = status.lastGood {
                Text(verbatim: "Updated \(clockText(last))").foregroundStyle(.secondary)
            } else {
                Text(verbatim: "")
            }
        case .refreshing:
            Text("Refreshing…").foregroundStyle(.secondary)
        case .justUpdated:
            HStack(spacing: 6) {
                Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                if let last = status.lastGood {
                    Text(verbatim: "Updated \(clockText(last))")
                }
            }
        case .error(let message):
            HStack(spacing: 6) {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.red)
                errorText(message)
            }
            .help(message)
        }
    }

    private func errorText(_ message: String) -> Text {
        let head = Text(verbatim: message).foregroundStyle(.red)
        guard let last = status.lastGood else { return head }
        return head + Text(verbatim: " · last update \(clockText(last))").foregroundStyle(.secondary)
    }
}

extension SectionToolbar where Status == RefreshStatusLabel {
    init(refresh: RefreshModel, refreshHelp: String = "Refresh (⌘R)", action: @escaping () -> Void,
         @ViewBuilder trailing: () -> Trailing) {
        self.init(busy: refresh.status.isRefreshing, refreshHelp: refreshHelp, action: action,
                  status: { RefreshStatusLabel(status: refresh.status) }, trailing: trailing)
    }
}

extension SectionToolbar where Status == RefreshStatusLabel, Trailing == EmptyView {
    init(refresh: RefreshModel, action: @escaping () -> Void) {
        self.init(refresh: refresh, action: action) { EmptyView() }
    }
}
