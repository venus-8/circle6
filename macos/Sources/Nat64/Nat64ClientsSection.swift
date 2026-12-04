import Circle6Kit
import SwiftUI

struct Nat64ClientsSection: View {
    let client: APIClient
    let pollSeconds: Double?
    @State private var response: Nat64ClientsResponse?
    @State private var refresh = Nat64RefreshModel()
    @Environment(\.theme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Nat64SectionToolbar(refresh: refresh, action: { Task { await load(manual: true) } }) {
                if let since = response?.since {
                    HStack(spacing: 6) {
                        Text("Counting since").foregroundStyle(.secondary)
                        Text(verbatim: sinceText(since)).monospacedDigit()
                    }
                    .font(theme.callout)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 3)
                    .background(.quaternary, in: Capsule())
                    .help("Counters in the table cover flows since this time")
                }
            }
            if refresh.metricsOff {
                MetricsOffView()
            } else if let response {
                Nat64ClientsTable(response: response)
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
        await refresh.perform(manual: manual) { response = try await client.nat64Clients() }
    }
}

struct Nat64ClientsTable: View {
    struct Row: Identifiable {
        let id: String
        let label: String
        let isOther: Bool
        let counts: [Nat64TransportCount]
        let total: Int
        let lastSeen: Date?
        var live = 0
        var bytesToIPv4 = 0
        var bytesFromIPv4 = 0
        var refused = 0

        func count(for transport: String) -> Int {
            counts.first(where: { $0.name == transport })?.count ?? 0
        }
    }

    let response: Nat64ClientsResponse
    @Environment(\.theme) private var theme

    private var rows: [Row] {
        var out = response.clients.map {
            Row(id: $0.address, label: $0.address, isOther: false, counts: $0.transports,
                total: $0.total, lastSeen: $0.lastSeen,
                live: $0.live ?? 0, bytesToIPv4: $0.bytesToIPv4 ?? 0, bytesFromIPv4: $0.bytesFromIPv4 ?? 0,
                refused: $0.refused ?? 0)
        }
        let other = response.other
        let showOther = other.total > 0 || (other.live ?? 0) > 0 || (other.bytesToIPv4 ?? 0) > 0
            || (other.bytesFromIPv4 ?? 0) > 0 || (other.refused ?? 0) > 0
        if showOther {
            out.append(Row(id: "\u{0}other", label: "other (\(other.clients) clients)", isOther: true,
                           counts: other.transports, total: other.total, lastSeen: nil,
                           live: other.live ?? 0, bytesToIPv4: other.bytesToIPv4 ?? 0,
                           bytesFromIPv4: other.bytesFromIPv4 ?? 0, refused: other.refused ?? 0))
        }
        return out
    }

    private var names: [String] { response.transportNames }

    private var columnCount: Int { 7 + names.count }

    var body: some View {
        ScrollView {
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 14, verticalSpacing: 6) {
                GridRow {
                    Text("Address")
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .gridColumnAlignment(.leading)
                    ForEach(names, id: \.self) { name in
                        Text(name).gridColumnAlignment(.trailing)
                    }
                    Text("Total").gridColumnAlignment(.trailing)
                    Text("Live").gridColumnAlignment(.trailing)
                    Text("To IPv4").gridColumnAlignment(.trailing)
                    Text("From IPv4").gridColumnAlignment(.trailing)
                    Text("Refused").gridColumnAlignment(.trailing)
                    Text("Last seen").gridColumnAlignment(.leading)
                }
                .font(theme.callout).fontWeight(.medium).foregroundStyle(.secondary)
                ForEach(rows) { row in
                    Divider().gridCellColumns(columnCount)
                    GridRow {
                        address(row)
                        ForEach(names, id: \.self) { name in
                            countText(row.count(for: name))
                        }
                        countText(row.total)
                        countText(row.live)
                        bytesText(row.bytesToIPv4)
                        bytesText(row.bytesFromIPv4)
                        countText(row.refused)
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

    private func countText(_ value: Int) -> some View {
        Text(verbatim: String(value))
            .monospacedDigit()
            .gridColumnAlignment(.trailing)
    }

    private func bytesText(_ value: Int) -> some View {
        Text(verbatim: Nat64Bytes.text(Double(value)))
            .monospacedDigit()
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
