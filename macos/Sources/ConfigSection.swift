import Circle6Kit
import SwiftUI

/// Config as "one glass": the whole effective config as cards and tables, no disclosure.
struct ConfigSection: View {
    let client: APIClient
    let pollSeconds: Double?
    @State private var layout: ConfigLayout?
    @State private var refresh = RefreshModel()
    @Environment(\.theme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionToolbar(refresh: refresh) { Task { await load(manual: true) } }
            if let layout {
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        FlowLayout(spacing: 16) {
                            ForEach(Array(layout.cards.enumerated()), id: \.offset) { _, card in
                                ConfigCardView(card: card)
                            }
                        }
                        FlowLayout(spacing: 16) {
                            ForEach(Array(layout.tables.enumerated()), id: \.offset) { _, table in
                                ConfigTableCard(table: table)
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .topLeading)
                }
            } else if !refresh.failed {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Spacer()
            }
        }
        .task(id: pollSeconds) { await pollLoop(every: pollSeconds) { await load() } }
    }

    private func load(manual: Bool = false) async {
        await refresh.perform(manual: manual) { layout = ConfigLayout(try await client.config()) }
    }
}

// MARK: - Cards

private struct CardChrome<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        content
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color(nsColor: .separatorColor), lineWidth: 1))
    }
}

private struct ConfigCardView: View {
    let card: ConfigCard
    @Environment(\.theme) private var theme

    var body: some View {
        CardChrome {
            VStack(alignment: .leading, spacing: 10) {
                Text(card.title).font(theme.headline)
                if card.rows.isEmpty && card.tables.isEmpty {
                    Text("empty").font(theme.callout).foregroundStyle(.secondary)
                } else {
                    Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 16, verticalSpacing: 8) {
                        ForEach(Array(card.rows.enumerated()), id: \.offset) { _, row in
                            GridRow {
                                Text(row.key).foregroundStyle(.secondary)
                                    .gridColumnAlignment(.leading)
                                ConfigCellView(cell: row.cell)
                            }
                        }
                    }
                    ForEach(Array(card.tables.enumerated()), id: \.offset) { _, table in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                Text(table.title).font(theme.callout).fontWeight(.semibold).foregroundStyle(.secondary)
                                Text(verbatim: String(table.count)).font(theme.callout).foregroundStyle(.secondary)
                            }
                            ConfigTableGrid(table: table)
                        }
                    }
                }
            }
        }
    }
}

private struct ConfigTableCard: View {
    let table: ConfigTable
    @Environment(\.theme) private var theme

    var body: some View {
        CardChrome {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(table.title).font(theme.headline)
                    Text(verbatim: String(table.count)).font(theme.callout).foregroundStyle(.secondary)
                }
                ConfigTableGrid(table: table)
                if table.hasMissing {
                    Text("— not set in this entry").font(theme.callout).foregroundStyle(.secondary)
                }
            }
        }
    }
}

private struct ConfigTableGrid: View {
    let table: ConfigTable
    @Environment(\.theme) private var theme

    private var grouped: Bool { table.groups.contains { $0.title != nil } }

    var body: some View {
        if table.columns.isEmpty {
            Text(table.rows.isEmpty ? "empty" : "no fields").font(theme.callout).foregroundStyle(.secondary)
        } else {
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 14, verticalSpacing: 6) {
                if grouped {
                    GridRow {
                        Color.clear.frame(width: 0, height: 0)
                        ForEach(Array(table.groups.enumerated()), id: \.offset) { _, group in
                            if let title = group.title {
                                Text(title)
                                    .font(theme.callout).fontWeight(.semibold).foregroundStyle(.secondary)
                                    .padding(.bottom, 2)
                                    .overlay(alignment: .bottom) { Divider() }
                                    .gridCellColumns(group.span)
                            } else {
                                Color.clear.frame(width: 0, height: 0).gridCellColumns(group.span)
                            }
                        }
                    }
                }
                GridRow {
                    Text("#")
                    ForEach(Array(table.columns.enumerated()), id: \.offset) { _, name in Text(name) }
                }
                .font(theme.callout).fontWeight(.medium).foregroundStyle(.secondary)
                ForEach(Array(table.rows.enumerated()), id: \.offset) { index, row in
                    Divider().gridCellColumns(table.columns.count + 1)
                    GridRow {
                        Text(verbatim: String(index + 1)).foregroundStyle(.secondary)
                        ForEach(Array(row.enumerated()), id: \.offset) { _, cell in
                            ConfigCellView(cell: cell)
                        }
                    }
                }
            }
        }
    }
}

private struct ConfigCellView: View {
    let cell: ConfigCell
    @Environment(\.theme) private var theme

    var body: some View {
        switch cell {
        case .text(let text):
            Text(text)
                .font(theme.body.monospaced())
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
        case .bool(let on):
            Pill(on: on)
        case .null:
            Text("null").foregroundStyle(.secondary)
        case .missing:
            Text("—").foregroundStyle(.secondary)
        }
    }
}

private struct Pill: View {
    let on: Bool
    @Environment(\.theme) private var theme

    var body: some View {
        HStack(spacing: 6) {
            Circle().fill(on ? Color.green : Color.gray).frame(width: 6, height: 6)
            Text(on ? "on" : "off").font(theme.callout).fontWeight(.semibold)
        }
        .padding(.leading, 7)
        .padding(.trailing, 9)
        .padding(.vertical, 1)
        .background((on ? Color.green : Color.gray).opacity(0.15), in: Capsule())
        .foregroundStyle(on ? Color.green : Color.secondary)
    }
}

// MARK: - Flow

/// Left-to-right wrapping rows. Each subview's ideal width decides what fits in a row;
/// the cards of a row then grow to fill the width. A card wider than the container is clamped to it.
private struct FlowLayout: Layout {
    var spacing: CGFloat

    private struct Placement {
        var index: Int
        var width: CGFloat
    }

    private func rows(width: CGFloat, subviews: Subviews) -> [[Placement]] {
        var rows: [[Placement]] = [[]]
        var used: CGFloat = 0
        for (index, view) in subviews.enumerated() {
            let ideal = min(view.sizeThatFits(.unspecified).width, width)
            let needed = rows[rows.count - 1].isEmpty ? ideal : used + spacing + ideal
            if needed > width, !rows[rows.count - 1].isEmpty {
                rows.append([Placement(index: index, width: ideal)])
                used = ideal
            } else {
                rows[rows.count - 1].append(Placement(index: index, width: ideal))
                used = needed
            }
        }
        if rows[0].isEmpty { return [] }
        return rows.map { row in
            let total = row.reduce(0) { $0 + $1.width } + spacing * CGFloat(row.count - 1)
            let extra = max(0, width - total) / CGFloat(row.count)
            return row.map { Placement(index: $0.index, width: $0.width + extra) }
        }
    }

    private func height(of row: [Placement], subviews: Subviews) -> CGFloat {
        row.map { subviews[$0.index].sizeThatFits(ProposedViewSize(width: $0.width, height: nil)).height }.max() ?? 0
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        guard !subviews.isEmpty else { return .zero }
        let ideal = subviews.reduce(CGFloat(0)) { $0 + $1.sizeThatFits(.unspecified).width } + spacing * CGFloat(subviews.count - 1)
        let width = proposal.width ?? ideal
        let laid = rows(width: width, subviews: subviews)
        let heights = laid.map { height(of: $0, subviews: subviews) }
        let total = heights.reduce(0, +) + spacing * CGFloat(max(0, laid.count - 1))
        return CGSize(width: width, height: total)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var y = bounds.minY
        for row in rows(width: bounds.width, subviews: subviews) {
            let h = height(of: row, subviews: subviews)
            var x = bounds.minX
            for p in row {
                subviews[p.index].place(at: CGPoint(x: x, y: y), anchor: .topLeading,
                                        proposal: ProposedViewSize(width: p.width, height: h))
                x += p.width + spacing
            }
            y += h + spacing
        }
    }
}
