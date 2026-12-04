import Circle6Kit
import SwiftUI

/// Live NAT64 flows. Shown when `info.endpoints` lists `flows`. Not metrics-gated.
struct Nat64FlowsSection: View {
    let client: APIClient
    let pollSeconds: Double?
    @State private var snapshot: Nat64FlowsReport?
    @State private var refresh = Nat64RefreshModel()
    @Environment(\.theme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Nat64SectionToolbar(refresh: refresh) { Task { await load(manual: true) } }
            if let snapshot {
                Text(verbatim: snapshot.summary)
                    .font(theme.callout)
                    .foregroundStyle(.secondary)
                if snapshot.truncated {
                    Text("showing the first 4096 flows")
                        .font(theme.callout)
                        .foregroundStyle(.secondary)
                }
                if snapshot.flows.isEmpty {
                    Text("No live flows")
                        .font(theme.body)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                } else {
                    Nat64FlowsTable(rows: snapshot.flows, now: Date())
                }
            } else if !refresh.failed {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Spacer()
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .task(id: pollSeconds) { await pollLoop(every: pollSeconds) { await load() } }
    }

    private func load(manual: Bool = false) async {
        await refresh.perform(manual: manual, honorMetricsGate: false) {
            snapshot = try await client.nat64Flows()
        }
    }
}

/// Sortable by every column. The default comparator is newest `startedAt` first.
private struct Nat64FlowsTable: View {
    let rows: [Nat64Flow]
    let now: Date
    @State private var sortOrder = [KeyPathComparator(\Nat64Flow.startedAtSort, order: .reverse)]
    @Environment(\.theme) private var theme

    private var sorted: [Nat64Flow] { rows.sorted(using: sortOrder) }

    var body: some View {
        Table(sorted, sortOrder: $sortOrder) {
            TableColumn("Proto", value: \.proto) { row in
                Text(verbatim: row.proto).lineLimit(1)
            }
            TableColumn("Client", value: \.client) { row in
                Text(verbatim: row.client)
                    .font(theme.body.monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(row.client)
                    .textSelection(.enabled)
            }
            TableColumn("Destination", value: \.destination) { row in
                Text(verbatim: row.destination)
                    .font(theme.body.monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(row.destination)
                    .textSelection(.enabled)
            }
            TableColumn("Age", value: \.startedAtSort) { row in
                Text(verbatim: row.ageText(at: now)).monospacedDigit().lineLimit(1)
            }
            TableColumn("Idle", value: \.idleS) { row in
                Text(verbatim: row.idleText).monospacedDigit().lineLimit(1)
            }
            TableColumn("To IPv4", value: \.bytesToIPv4) { row in
                Text(verbatim: row.toText).monospacedDigit().lineLimit(1)
            }
            TableColumn("From IPv4", value: \.bytesFromIPv4) { row in
                Text(verbatim: row.fromText).monospacedDigit().lineLimit(1)
            }
        }
        .font(theme.body)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
