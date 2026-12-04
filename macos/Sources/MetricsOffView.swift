import SwiftUI

/// Sends `PUT {"metrics":true}` for the selected server; returns the error text, nil on success.
/// Set by `ServerDetailView`; a section that answered 409 `metrics disabled` shows `MetricsOffView`.
private struct TurnMetricsOnKey: EnvironmentKey {
    static let defaultValue: (@MainActor () async -> String?)? = nil
}

extension EnvironmentValues {
    var turnMetricsOn: (@MainActor () async -> String?)? {
        get { self[TurnMetricsOnKey.self] }
        set { self[TurnMetricsOnKey.self] = newValue }
    }
}

/// Shown instead of data when the server is not counting (409 `metrics disabled`): not an error.
/// "Turn on" changes the runtime state; the section is then rebuilt and reloads (`ServerDetailView`).
struct MetricsOffView: View {
    @Environment(\.theme) private var theme
    @Environment(\.turnMetricsOn) private var turnOn
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: "chart.bar").font(.largeTitle).foregroundStyle(.secondary)
            Text("Metrics are off").font(theme.headline)
            Text("The server is not counting. Turning on starts counting from zero.")
                .font(theme.callout).foregroundStyle(.secondary)
            if let turnOn {
                Button("Turn on") {
                    busy = true
                    error = nil
                    Task {
                        error = await turnOn()
                        busy = false
                    }
                }
                .disabled(busy)
            }
            if let error {
                Text(verbatim: error).font(theme.callout).foregroundStyle(.red)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
