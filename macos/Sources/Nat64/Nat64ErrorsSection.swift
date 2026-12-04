import Circle6Kit
import SwiftUI

struct Nat64ErrorsSection: View {
    let client: APIClient
    let pollSeconds: Double?
    @State private var report: Nat64ErrorsReport?
    @State private var refresh = Nat64RefreshModel()
    @Environment(\.theme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Nat64SectionToolbar(refresh: refresh) { Task { await load(manual: true) } }
            if refresh.metricsOff {
                MetricsOffView()
            } else if let report {
                ScrollView {
                    cards(report)
                }
            } else if !refresh.failed {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Spacer()
            }
        }
        .task(id: pollSeconds) {
            var first = true
            await pollLoop(every: pollSeconds) {
                await load(manual: first)
                first = false
            }
        }
    }

    private func load(manual: Bool = false) async {
        await refresh.perform(manual: manual) { report = try await client.nat64Errors() }
    }

    private func cards(_ report: Nat64ErrorsReport) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline, spacing: 16) {
                Text(verbatim: String(report.destinations?.total ?? 0))
                    .font(theme.title)
                    .monospacedDigit()
                Text(verbatim: "failed, last \(report.minutes) min")
                    .font(theme.callout)
                    .foregroundStyle(.secondary)
                Text(verbatim: "\(report.failedTotal.map { String($0) } ?? "—") since metrics on")
                    .font(theme.callout)
                    .foregroundStyle(.secondary)
            }
            LazyVGrid(
                columns: [GridItem(.adaptive(minimum: 420, maximum: 640), spacing: 28, alignment: .top)],
                alignment: .leading,
                spacing: 20
            ) {
                errorColumn(
                    "Types",
                    rows: report.types.map { Nat64ErrorRow(id: $0.type, name: $0.displayName, count: $0.count) })
                errorColumn(
                    "Destinations",
                    rows: (report.destinations?.items ?? []).map { Nat64ErrorRow(id: $0.key, name: $0.key, count: $0.count) },
                    other: report.destinations?.otherDisplayed ?? 0,
                    total: report.destinations?.total ?? 0)
                errorColumn(
                    "Clients",
                    rows: (report.clients?.items ?? []).map { Nat64ErrorRow(id: $0.key, name: $0.key, count: $0.count) },
                    other: report.clients?.otherDisplayed ?? 0,
                    total: report.clients?.total ?? 0)
            }
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
    }

    private func errorColumn(_ title: String, rows: [Nat64ErrorRow], other: Int? = nil, total: Int? = nil) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(theme.headline)
            if rows.isEmpty {
                Text("none").font(theme.callout).foregroundStyle(.secondary)
            } else {
                let peak = rows.map(\.count).max() ?? 0
                ForEach(rows) { row in
                    Nat64ErrorShareRow(row: row, fraction: peak > 0 ? CGFloat(row.count) / CGFloat(peak) : 0)
                }
            }
            if let other, let total {
                Text(verbatim: "other \(other) · total \(total)")
                    .font(theme.callout)
                    .foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: 640, alignment: .leading)
    }
}

private struct Nat64ErrorRow: Identifiable {
    let id: String
    let name: String
    let count: Int
}

/// Full name and the count, then a bar for its share of the column's largest count.
/// The name is not shortened: a bar beside it was squeezing addresses down to a middle ellipsis.
private struct Nat64ErrorShareRow: View {
    let row: Nat64ErrorRow
    let fraction: CGFloat
    @Environment(\.theme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(verbatim: row.name)
                    .font(theme.body.monospaced())
                    .textSelection(.enabled)
                    .fixedSize(horizontal: true, vertical: true)
                Text(verbatim: String(row.count))
                    .font(theme.body)
                    .monospacedDigit()
                    .layoutPriority(1)
            }
            Capsule()
                .fill(Color.secondary.opacity(0.25))
                .overlay(alignment: .leading) {
                    GeometryReader { geo in
                        Capsule()
                            .fill(Color.red.opacity(0.85))
                            .frame(width: max(0, geo.size.width * fraction))
                    }
                }
                .frame(height: 6)
        }
    }
}
