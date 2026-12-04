import Circle6Kit
import SwiftUI

/// The nat64 glance: health, the current rate, the hour chart, the failed count, live flows.
struct Nat64NowSection: View {
    let client: APIClient
    let pollSeconds: Double?
    let hasFlows: Bool
    let hasHistory: Bool
    let hasErrors: Bool
    @State private var layout: Nat64StatusLayout?
    @State private var flows: Nat64FlowsReport?
    @State private var history: Nat64HistoryReport?
    @State private var errors: Nat64ErrorsReport?
    @State private var historyOff = false
    @State private var refresh = Nat64RefreshModel()
    @Environment(\.theme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Nat64SectionToolbar(refresh: refresh) { Task { await load(manual: true) } }
            if refresh.hasData {
                ScrollView {
                    glance
                    if hasFlows {
                        flowsBody
                    }
                }
            } else if !refresh.failed {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Spacer()
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .task(id: pollSeconds) {
            var first = true
            await pollLoop(every: pollSeconds) {
                await load(manual: first)
                first = false
            }
        }
    }

    private var glance: some View {
        VStack(alignment: .leading, spacing: 18) {
            if let health = layout?.health(at: Date()) {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(alignment: .top, spacing: 32) {
                        ForEach(health.lines) { line in
                            healthItem(line)
                        }
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
            }
            if let line = history?.nowLine {
                Text(verbatim: line)
                    .font(theme.title)
                    .monospacedDigit()
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)
            }
            if let history {
                Nat64HistoryChart(history: history)
            } else if historyOff {
                MetricsOffView()
                    .frame(maxWidth: .infinity)
                    .frame(height: theme.base * 10)
            }
            if let errors {
                HStack(alignment: .firstTextBaseline, spacing: 16) {
                    Text(verbatim: String(errors.destinations?.total ?? 0))
                        .font(theme.title)
                        .monospacedDigit()
                    Text(verbatim: "failed, last \(errors.minutes) min")
                        .font(theme.callout)
                        .foregroundStyle(.secondary)
                    Text(verbatim: "\(errors.failedTotal.map { String($0) } ?? "—") since metrics on")
                        .font(theme.callout)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder private var flowsBody: some View {
        if let flows {
            Text(verbatim: flows.summary)
                .font(theme.callout)
                .foregroundStyle(.secondary)
            if flows.truncated {
                Text("showing the first 4096 flows")
                    .font(theme.callout)
                    .foregroundStyle(.secondary)
            }
            if flows.flows.isEmpty {
                Text("No live flows")
                    .font(theme.body)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            } else {
                Nat64NowFlowsTable(rows: flows.flows.sorted { $0.startedAtSort > $1.startedAtSort }, now: Date())
            }
        }
    }

    private func healthItem(_ line: Nat64HealthLine) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 6) {
                Circle()
                    .fill(Self.color(line.level))
                    .frame(width: theme.base * 0.5, height: theme.base * 0.5)
                Text(line.title)
                    .font(theme.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Text(verbatim: line.text)
                .font(theme.body)
                .lineLimit(1)
                .help(line.help ?? line.text)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(line.title), \(line.level.rawValue), \(line.text)")
    }

    private static func color(_ level: Nat64HealthLevel) -> Color {
        switch level {
        case .grey: return .secondary
        case .green: return .green
        case .yellow: return .yellow
        case .red: return .red
        }
    }

    private func load(manual: Bool) async {
        await refresh.perform(manual: manual, honorMetricsGate: false) {
            layout = try Nat64StatusLayout(try await client.status())
            if hasFlows {
                flows = try await client.nat64Flows()
            }
            if hasHistory {
                do {
                    history = try await client.nat64History(Nat64HistoryQuery(minutes: 60))
                    historyOff = false
                } catch {
                    if Nat64RefreshGate.metricsOff(error, honorGate: true) {
                        history = nil
                        historyOff = true
                    } else {
                        throw error
                    }
                }
            }
            if hasErrors {
                do {
                    errors = try await client.nat64Errors()
                } catch {
                    if Nat64RefreshGate.metricsOff(error, honorGate: true) {
                        errors = nil
                    } else {
                        throw error
                    }
                }
            }
        }
    }
}

/// Live flows on Now, newest first. The Flows section keeps the sortable table.
private struct Nat64NowFlowsTable: View {
    let rows: [Nat64Flow]
    let now: Date
    @Environment(\.theme) private var theme

    var body: some View {
        Table(rows) {
            TableColumn("Proto") { row in
                Text(verbatim: row.proto).lineLimit(1)
            }
            TableColumn("Client") { row in
                Text(verbatim: row.client)
                    .font(theme.body.monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            TableColumn("Destination") { row in
                Text(verbatim: row.destination)
                    .font(theme.body.monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            TableColumn("Age") { row in
                Text(verbatim: row.ageText(at: now)).monospacedDigit().lineLimit(1)
            }
            TableColumn("To IPv4") { row in
                Text(verbatim: row.toText).monospacedDigit().lineLimit(1)
            }
            TableColumn("From IPv4") { row in
                Text(verbatim: row.fromText).monospacedDigit().lineLimit(1)
            }
        }
        .font(theme.body)
        .frame(minHeight: theme.base * 16)
    }
}
