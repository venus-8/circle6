import Charts
import Circle6Kit
import SwiftUI

/// Bytes and flows for each complete minute of nat64 `GET /v1/history`. The last bucket is the open
/// minute and is not plotted: a short bar would read as a quiet minute.
struct Nat64HistoryChart: View {
    let history: Nat64HistoryReport
    @Environment(\.theme) private var theme

    private struct PlotMinute: Identifiable {
        let id: String
        let minute: Date
        let bytesTo: Int
        let bytesFrom: Int
        let flows: Int
    }

    private var plotted: [PlotMinute] {
        history.completeBuckets.compactMap { bucket in
            guard let minute = bucket.minute else { return nil }
            return PlotMinute(id: bucket.minuteText, minute: minute, bytesTo: bucket.bytesToIPv4,
                              bytesFrom: bucket.bytesFromIPv4, flows: bucket.flows)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(verbatim: "Last \(history.minutes) min").font(theme.headline)
            if plotted.isEmpty {
                Text(history.buckets.isEmpty ? "No history yet" : "No complete minute yet")
                    .font(theme.callout)
                    .foregroundStyle(.secondary)
            } else {
                Text("Bytes").font(theme.callout).foregroundStyle(.secondary)
                bytesChart
                Text("Flows").font(theme.callout).foregroundStyle(.secondary)
                flowsChart
            }
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Last \(history.minutes) min")
    }

    private var bytesChart: some View {
        Chart(plotted) { bucket in
            BarMark(
                x: .value("Minute", bucket.minute, unit: .minute),
                y: .value("Bytes", bucket.bytesTo)
            )
            .foregroundStyle(by: .value("Direction", "to IPv4"))
            .position(by: .value("Direction", "to IPv4"))
            BarMark(
                x: .value("Minute", bucket.minute, unit: .minute),
                y: .value("Bytes", bucket.bytesFrom)
            )
            .foregroundStyle(by: .value("Direction", "from IPv4"))
            .position(by: .value("Direction", "from IPv4"))
        }
        .chartForegroundStyleScale([
            "to IPv4": Color.blue,
            "from IPv4": Color.teal,
        ])
        .chartLegend(position: .top)
        .modifier(Nat64ChartAxisFont(font: theme.caption))
        .frame(maxWidth: .infinity, minHeight: theme.base * 8)
    }

    private var flowsChart: some View {
        Chart(plotted) { bucket in
            BarMark(
                x: .value("Minute", bucket.minute, unit: .minute),
                y: .value("Flows", bucket.flows)
            )
            .foregroundStyle(Color.orange)
        }
        .chartLegend(.hidden)
        .modifier(Nat64ChartAxisFont(font: theme.caption))
        .frame(maxWidth: .infinity, minHeight: theme.base * 8)
    }
}

/// Axis labels follow `Theme`. Charts does not inherit the environment font for them.
private struct Nat64ChartAxisFont: ViewModifier {
    let font: Font

    func body(content: Content) -> some View {
        content
            .chartXAxis {
                AxisMarks(values: .automatic(desiredCount: 4)) { value in
                    AxisGridLine()
                    AxisTick()
                    AxisValueLabel {
                        if let date = value.as(Date.self) {
                            Text(verbatim: String(clockText(date).prefix(5))).font(font)
                        }
                    }
                }
            }
            .chartYAxis {
                AxisMarks(position: .leading) { value in
                    AxisGridLine()
                    AxisValueLabel {
                        if let number = value.as(Int.self) {
                            Text(verbatim: String(number)).font(font)
                        } else if let number = value.as(Double.self) {
                            Text(verbatim: String(Int(number))).font(font)
                        }
                    }
                }
            }
    }
}
