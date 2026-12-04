import Circle6Kit
import SwiftUI

struct ErrorsSection: View {
    let client: APIClient
    let pollSeconds: Double?
    @State private var report: ErrorsReport?
    @State private var refresh = RefreshModel()

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionToolbar(refresh: refresh) { Task { await load(manual: true) } }
            if refresh.metricsOff {
                MetricsOffView()
            } else if let report {
                ScrollView {
                    dns64Cards(report)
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
        await refresh.perform(manual: manual) { report = try await client.errors() }
    }

    private func dns64Cards(_ report: ErrorsReport) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            FailedAttemptsCard(report: report)
            ErrorCard(
                title: "Upstreams",
                count: report.upstreams.reduce(0) { $0 + $1.errors },
                subtitle: "failed attempts, last \(report.minutes) min",
                nameHeader: "Upstream",
                rows: report.upstreams.map { ErrorRow(id: $0.upstream, name: $0.upstream, count: $0.errors) })
            ErrorCard(
                title: "Types",
                count: report.types.reduce(0) { $0 + $1.count },
                subtitle: "failed attempts, last \(report.minutes) min",
                nameHeader: "Type",
                rows: report.types.map { ErrorRow(id: $0.type, name: $0.type, count: $0.count) })
            ErrorCard(
                title: "Domains",
                count: report.domains.total,
                subtitle: "queries that ended in an error, last \(report.minutes) min",
                nameHeader: "Domain",
                rows: report.domains.items.map { ErrorRow(id: $0.key, name: $0.key, count: $0.count) },
                footer: [
                    ErrorRow(id: "other", name: "other", count: report.domains.otherDisplayed, secondary: true),
                    ErrorRow(id: "total", name: "total", count: report.domains.total, emphasis: true),
                ])
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
    }
}

private struct ErrorRow: Identifiable {
    let id: String
    let name: String
    let count: Int
    var secondary = false
    var emphasis = false
}

private struct FailedAttemptsCard: View {
    let report: ErrorsReport
    @Environment(\.theme) private var theme

    var body: some View {
        ErrorCardChrome {
            VStack(alignment: .leading, spacing: 8) {
                Text("Failed attempts").font(theme.headline)
                Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 16, verticalSpacing: 6) {
                    if let total = report.attemptsTotal {
                        GridRow {
                            Text("since start").foregroundStyle(.secondary)
                            Text(verbatim: String(total)).monospacedDigit()
                        }
                    }
                    GridRow {
                        Text(verbatim: "last \(report.minutes) min").foregroundStyle(.secondary)
                        Text(verbatim: String(report.windowAttempts)).monospacedDigit()
                    }
                }
            }
        }
    }
}

private struct ErrorCardChrome<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        content
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            .frame(maxWidth: .infinity, alignment: .topLeading)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color(nsColor: .separatorColor), lineWidth: 1))
    }
}

private struct ErrorCard: View {
    let title: String
    let count: Int
    let subtitle: String
    let nameHeader: String
    let rows: [ErrorRow]
    var footer: [ErrorRow] = []
    @Environment(\.theme) private var theme

    var body: some View {
        ErrorCardChrome {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(title).font(theme.headline)
                    Text(verbatim: String(count))
                        .font(theme.callout)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
                Text(subtitle).font(theme.callout).foregroundStyle(.secondary)
                Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 14, verticalSpacing: 6) {
                    GridRow {
                        Text(nameHeader)
                        Text("Errors")
                    }
                    .font(theme.callout)
                    .fontWeight(.medium)
                    .foregroundStyle(.secondary)
                    if rows.isEmpty {
                        Text("none").font(theme.callout).foregroundStyle(.secondary)
                    } else {
                        ForEach(rows) { row in
                            Divider().gridCellColumns(2)
                            ErrorGridRow(row: row)
                        }
                    }
                    ForEach(footer) { row in
                        Divider().gridCellColumns(2)
                        ErrorGridRow(row: row)
                    }
                }
            }
        }
    }
}

private struct ErrorGridRow: View {
    let row: ErrorRow
    @Environment(\.theme) private var theme

    var body: some View {
        GridRow {
            Text(row.name)
                .font(theme.body)
                .fontWeight(row.emphasis ? .medium : .regular)
                .foregroundStyle(row.secondary ? .secondary : .primary)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            Text(verbatim: String(row.count))
                .font(theme.body)
                .fontWeight(row.emphasis ? .medium : .regular)
                .monospacedDigit()
                .foregroundStyle(row.secondary ? .secondary : .primary)
        }
    }
}
