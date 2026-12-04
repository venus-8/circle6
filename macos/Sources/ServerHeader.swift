import Circle6Kit
import SwiftUI

struct InfoHeader: View {
    let name: String
    let address: String
    let info: ServerInfo
    let client: APIClient?
    let runtime: RuntimeModel
    @Environment(\.theme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(name).font(theme.title)
            // Ideal width is the unwrapped rows. ViewThatFits keeps the pairs only when
            // that width fits; otherwise it uses the one-column order. fixedSize keeps a
            // value that is wider than the pane from ellipsizing or wrapping.
            ViewThatFits(in: .horizontal) {
                pairedRows.fixedSize(horizontal: true, vertical: false)
                stackedRows.fixedSize(horizontal: true, vertical: false)
            }
            .font(theme.callout)
            .textSelection(.enabled)
        }
    }

    /// Service | Started, Address, Version | Build, Runtime. A missing half of a pair is a
    /// blank cell, so Started stays in Build's column and the other rows do not move up.
    private var pairedRows: some View {
        Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 4) {
            GridRow {
                labelCell("Service", info.service)
                plainCell(info.service)
                label("Started")
                startedValue
            }
            GridRow {
                label("Address")
                CopyValueButton(value: address, accessibilityLabel: "Copy address")
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                    .gridCellColumns(3)
            }
            if filled(info.version) || filled(info.build) {
                GridRow {
                    labelCell("Version", info.version)
                    copyCell(info.version, accessibilityLabel: "Copy version")
                    labelCell("Build", info.build)
                    copyCell(info.build, accessibilityLabel: "Copy build")
                }
            }
            if info.serves(.runtime), let client {
                GridRow {
                    label("Runtime")
                    RuntimeControls(runtime: runtime, client: client)
                        .gridCellColumns(3)
                }
            }
        }
    }

    /// One column, same order as before the pairs: Service, Address, Version, Build, Started, Runtime.
    private var stackedRows: some View {
        Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 4) {
            if filled(info.service) {
                GridRow {
                    label("Service")
                    plainCell(info.service)
                }
            }
            GridRow {
                label("Address")
                CopyValueButton(value: address, accessibilityLabel: "Copy address")
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
            }
            copyRow("Version", info.version, accessibilityLabel: "Copy version")
            copyRow("Build", info.build, accessibilityLabel: "Copy build")
            GridRow {
                label("Started")
                startedValue
            }
            if info.serves(.runtime), let client {
                GridRow {
                    label("Runtime")
                    RuntimeControls(runtime: runtime, client: client)
                }
            }
        }
    }

    private func filled(_ value: String?) -> Bool {
        guard let value else { return false }
        return !value.isEmpty
    }

    private func label(_ title: String) -> some View {
        Text(title).foregroundStyle(.secondary)
    }

    /// One cell. An empty branch inside `GridRow` would be a single view and shift the later columns.
    @ViewBuilder private func labelCell(_ title: String, _ value: String?) -> some View {
        if filled(value) {
            label(title)
        } else {
            blankCell
        }
    }

    /// A flexible `Color.clear` takes the proposed column width; the zero frame keeps the column on the other rows.
    private var blankCell: some View {
        Color.clear.frame(width: 0, height: 0).accessibilityHidden(true)
    }

    @ViewBuilder private func plainCell(_ value: String?) -> some View {
        if let value, !value.isEmpty {
            Text(value).lineLimit(1).fixedSize(horizontal: true, vertical: false)
        } else {
            blankCell
        }
    }

    @ViewBuilder private func copyCell(_ value: String?, accessibilityLabel: String) -> some View {
        if let value, !value.isEmpty {
            CopyValueButton(value: value, accessibilityLabel: accessibilityLabel)
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
        } else {
            blankCell
        }
    }

    @ViewBuilder private var startedValue: some View {
        if let started = info.startedAt {
            HStack(spacing: 6) {
                Text(started.formatted(date: .abbreviated, time: .standard))
                Text("(up \(started, style: .relative))").foregroundStyle(.secondary)
            }
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
        } else {
            Text(info.startedAtText ?? "-")
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
        }
    }

    @ViewBuilder private func copyRow(_ title: String, _ value: String?, accessibilityLabel: String) -> some View {
        if filled(value) {
            GridRow {
                label(title)
                copyCell(value, accessibilityLabel: accessibilityLabel)
            }
        }
    }
}

/// Level picker, "Query log" (only when the server reports `log_queries`) and "Metrics". Each control
/// shows the server's value; a change is a PUT, and a refusal is shown beside the controls while the
/// controls return to the server's value.
private struct RuntimeControls: View {
    let runtime: RuntimeModel
    let client: APIClient
    @Environment(\.theme) private var theme

    var body: some View {
        HStack(spacing: 14) {
            if let state = runtime.state {
                Picker("Level", selection: Binding(
                    get: { state.logLevel },
                    set: { new in
                        guard let level = LogLevel(rawValue: new) else { return }
                        Task { await runtime.apply(RuntimeChange(logLevel: level), client: client) }
                    })
                ) {
                    ForEach(LogLevel.allCases) { Text($0.rawValue).tag($0.rawValue) }
                }
                .fixedSize()
                if let queries = state.logQueries {
                    Toggle("Query log", isOn: Binding(
                        get: { queries },
                        set: { on in Task { await runtime.apply(RuntimeChange(logQueries: on), client: client) } }))
                }
                Toggle("Metrics", isOn: Binding(
                    get: { state.metrics },
                    set: { on in Task { await runtime.apply(RuntimeChange(metrics: on), client: client) } }))
            } else if runtime.error == nil {
                ProgressView().controlSize(.small)
            }
            if let error = runtime.error {
                Text(verbatim: error).foregroundStyle(.red).lineLimit(2)
            }
        }
        .controlSize(theme.controlSize)
        .disabled(runtime.busy)
    }
}
