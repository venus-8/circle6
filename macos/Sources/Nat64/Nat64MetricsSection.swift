import Circle6Kit
import SwiftUI

struct Nat64MetricsSection: View {
    let client: APIClient
    let pollSeconds: Double?
    /// `info.endpoints` lists `history`: the chart. A nat64 without it (older build) keeps the cards.
    var hasHistory = false
    @State private var samples: [Nat64MetricSample] = []
    @State private var history: Nat64HistoryReport?
    @State private var refresh = Nat64RefreshModel()
    @Environment(\.theme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Nat64SectionToolbar(refresh: refresh) { Task { await load(manual: true) } }
            if refresh.metricsOff {
                MetricsOffView()
            } else if refresh.hasData {
                Nat64MetricsCards(layout: Nat64MetricCards(samples), history: history)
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
            if hasHistory {
                async let metrics = client.nat64Metrics()
                async let history = client.nat64History(Nat64HistoryQuery(minutes: 60))
                samples = try await metrics
                self.history = try await history
            } else {
                samples = try await client.nat64Metrics()
                history = nil
            }
        }
    }
}

/// Flows, Totals, Traffic and Ping as cards (the Status card look); metrics the app does not
/// know follow in a plain list.
private struct Nat64MetricsCards: View {
    let layout: Nat64MetricCards
    var history: Nat64HistoryReport?
    @Environment(\.theme) private var theme

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if let history {
                    Nat64HistoryChart(history: history)
                }
                ForEach(layout.cards) { card in
                    Nat64StatusCardChrome {
                        VStack(alignment: .leading, spacing: 10) {
                            Text(card.title).font(theme.headline)
                            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 16, verticalSpacing: 8) {
                                ForEach(Array(card.rows.enumerated()), id: \.offset) { _, row in
                                    GridRow {
                                        Text(row.label).foregroundStyle(.secondary)
                                        Text(verbatim: row.value).monospacedDigit().textSelection(.enabled)
                                    }
                                }
                                if card.title == "Traffic", let nowLine = history?.nowLine {
                                    GridRow {
                                        Text(verbatim: nowLine)
                                            .monospacedDigit()
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                            .textSelection(.enabled)
                                            .gridCellColumns(2)
                                    }
                                }
                            }
                        }
                    }
                }
                if !layout.others.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Other").font(theme.headline)
                        ForEach(layout.others) { sample in
                            HStack(spacing: 12) {
                                Text(sample.name).textSelection(.enabled)
                                Spacer()
                                Text(sample.displayValue).monospacedDigit().textSelection(.enabled)
                            }
                        }
                    }
                }
                if layout.cards.isEmpty, layout.others.isEmpty {
                    Text("empty").font(theme.callout).foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .topLeading)
        }
    }
}
