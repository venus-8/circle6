import Circle6Kit
import SwiftUI

struct MetricsSection: View {
    let client: APIClient
    let pollSeconds: Double?
    @State private var samples: [MetricSample] = []
    @State private var refresh = RefreshModel()
    @Environment(\.theme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionToolbar(refresh: refresh) { Task { await load(manual: true) } }
            if refresh.metricsOff {
                MetricsOffView()
            } else if refresh.hasData {
                Table(samples) {
                    TableColumn("Name") { Text($0.name).textSelection(.enabled) }
                    TableColumn("Value") { Text($0.displayValue).monospacedDigit().textSelection(.enabled) }
                    TableColumn("Type") { Text($0.type.isEmpty ? "-" : $0.type).foregroundStyle(.secondary) }
                }
                .font(theme.body)
            } else if !refresh.failed {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Spacer()
            }
        }
        .task(id: pollSeconds) { await pollLoop(every: pollSeconds) { await load() } }
    }

    private func load(manual: Bool = false) async {
        await refresh.perform(manual: manual) {
            samples = try await client.metrics()
        }
    }
}
