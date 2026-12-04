import Circle6Kit
import SwiftUI

struct ClientsSection: View {
    let client: APIClient
    let pollSeconds: Double?
    @State private var response: ClientsResponse?
    @State private var refresh = RefreshModel()
    @Environment(\.theme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionToolbar(refresh: refresh, action: { Task { await load(manual: true) } }) {
                if let since = response?.since {
                    HStack(spacing: 6) {
                        Text("Counting since").foregroundStyle(.secondary)
                        Text(verbatim: sinceText(since)).monospacedDigit()
                    }
                    .font(theme.callout)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 3)
                    .background(.quaternary, in: Capsule())
                    .help("Counters in the table cover queries since this time")
                }
                Label {
                    Text(verbatim: "ddr")
                } icon: {
                    Image(systemName: "questionmark.circle")
                }
                .font(theme.callout)
                .foregroundStyle(.secondary)
                .help(ClientsTable.ddrHelp)
            }
            if refresh.metricsOff {
                MetricsOffView()
            } else if let response {
                ClientsTable(response: response)
            } else if !refresh.failed {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Spacer()
            }
        }
        .font(theme.body)
        .task(id: pollSeconds) { await pollLoop(every: pollSeconds) { await load() } }
    }

    private func load(manual: Bool = false) async {
        await refresh.perform(manual: manual) { response = try await client.clients() }
    }
}

struct ClientsTable: View {
    struct Row: Identifiable {
        let id: String
        let label: String
        let isOther: Bool
        let counts: [TransportCount]
        let ddr: Int
        let total: Int
        let lastSeen: Date?

        func count(for transport: String) -> Int {
            counts.first(where: { $0.name == transport })?.count ?? 0
        }
    }

    static let ddrHelp = "Queries for _dns.resolver.arpa: the client looks for an encrypted resolver (DDR, RFC 9462). Non-zero with dot = 0 means the client probes but does not switch to DoT. A ddr query is also counted in its transport column and in Total."

    let response: ClientsResponse
    @Environment(\.theme) private var theme

    private var rows: [Row] {
        var out = response.clients.map {
            Row(id: $0.address, label: $0.address, isOther: false, counts: $0.transports,
                ddr: $0.ddr, total: $0.total, lastSeen: $0.lastSeen)
        }
        let other = response.other
        if other.total > 0 {
            out.append(Row(id: "\u{0}other", label: "other (\(other.clients) clients)", isOther: true,
                           counts: other.transports, ddr: other.ddr, total: other.total, lastSeen: nil))
        }
        return out
    }

    private var columnCount: Int { 4 + response.transportNames.count }

    var body: some View {
        ScrollView {
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 14, verticalSpacing: 6) {
                GridRow {
                    Text("Address")
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .gridColumnAlignment(.leading)
                    ForEach(response.transportNames, id: \.self) { name in
                        Text(name).gridColumnAlignment(.trailing)
                    }
                    Text("Total").gridColumnAlignment(.trailing)
                    Text("ddr").gridColumnAlignment(.trailing)
                    Text("Last seen").gridColumnAlignment(.leading)
                }
                .font(theme.callout).fontWeight(.medium).foregroundStyle(.secondary)
                ForEach(rows) { row in
                    Divider().gridCellColumns(columnCount)
                    GridRow {
                        address(row)
                        ForEach(response.transportNames, id: \.self) { name in
                            countText(row.count(for: name))
                        }
                        countText(row.total)
                        countText(row.ddr, secondary: true)
                        lastSeen(row)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .topLeading)
        }
        .font(theme.body)
    }

    @ViewBuilder private func address(_ row: Row) -> some View {
        if row.isOther {
            Text(row.label).foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
        } else {
            Text(row.label)
                .font(theme.body.monospaced())
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func countText(_ value: Int, secondary: Bool = false) -> some View {
        Text(verbatim: String(value))
            .monospacedDigit()
            .foregroundStyle(secondary ? .secondary : .primary)
            .gridColumnAlignment(.trailing)
    }

    @ViewBuilder private func lastSeen(_ row: Row) -> some View {
        if let seen = row.lastSeen {
            Text(seen.formatted(.relative(presentation: .numeric, unitsStyle: .abbreviated)))
                .foregroundStyle(.secondary)
        } else {
            Text(verbatim: "-").foregroundStyle(.secondary)
        }
    }
}
