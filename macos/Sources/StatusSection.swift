import Circle6Kit
import SwiftUI

/// Status as cards: try order and optional average RTT, not a JSON tree.
struct StatusSection: View {
    let client: APIClient
    let pollSeconds: Double?
    @State private var layout: StatusLayout?
    @State private var refresh = RefreshModel()
    @Environment(\.theme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionToolbar(refresh: refresh) { Task { await load(manual: true) } }
            if let layout {
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        if layout.uptimeS != nil || !layout.fields.isEmpty {
                            GeneralCard(layout: layout)
                        }
                        if let listeners = layout.listeners {
                            ListenersCard(listeners: listeners)
                        }
                        if let upstreams = layout.upstreams {
                            UpstreamsCard(upstreams: upstreams)
                        }
                        if let cache = layout.cache {
                            CacheCard(cache: cache)
                        }
                        if layout.uptimeS == nil, layout.fields.isEmpty, layout.listeners == nil,
                           layout.upstreams == nil, layout.cache == nil {
                            Text("empty").font(theme.callout).foregroundStyle(.secondary)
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
        await refresh.perform(manual: manual) {
            layout = try StatusLayout(try await client.status())
        }
    }
}

struct StatusCardChrome<Content: View>: View {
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

private struct GeneralCard: View {
    let layout: StatusLayout
    @Environment(\.theme) private var theme

    var body: some View {
        StatusCardChrome {
            VStack(alignment: .leading, spacing: 10) {
                Text("General").font(theme.headline)
                Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 16, verticalSpacing: 8) {
                    if let uptime = layout.uptimeS {
                        GridRow {
                            Text("uptime").foregroundStyle(.secondary)
                            Text(verbatim: "\(uptime) s")
                                .font(theme.body.monospaced())
                                .textSelection(.enabled)
                        }
                    }
                    ForEach(Array(layout.fields.enumerated()), id: \.offset) { _, field in
                        GridRow {
                            Text(field.key).foregroundStyle(.secondary)
                            Text(verbatim: field.value)
                                .font(theme.body.monospaced())
                                .textSelection(.enabled)
                        }
                    }
                }
            }
        }
    }
}

private struct ListenersCard: View {
    let listeners: [StatusListener]
    @Environment(\.theme) private var theme

    var body: some View {
        StatusCardChrome {
            VStack(alignment: .leading, spacing: 8) {
                Text("Listeners").font(theme.headline)
                if listeners.isEmpty {
                    Text("empty").font(theme.callout).foregroundStyle(.secondary)
                } else {
                    Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 14, verticalSpacing: 6) {
                        GridRow {
                            Text("Address")
                            Text("DNS64")
                        }
                        .font(theme.callout).fontWeight(.medium).foregroundStyle(.secondary)
                        ForEach(Array(listeners.enumerated()), id: \.offset) { _, row in
                            Divider().gridCellColumns(2)
                            GridRow {
                                Text(verbatim: row.address)
                                    .font(theme.body.monospaced())
                                    .textSelection(.enabled)
                                Text(verbatim: row.dns64)
                                    .font(theme.body.monospaced())
                                    .textSelection(.enabled)
                            }
                        }
                    }
                }
            }
        }
    }
}

private struct UpstreamsCard: View {
    let upstreams: [StatusUpstream]
    @Environment(\.theme) private var theme

    private var showAvg: Bool { upstreams.contains { $0.rttMS != nil } }
    private var columns: Int { showAvg ? 4 : 3 }

    var body: some View {
        StatusCardChrome {
            VStack(alignment: .leading, spacing: 8) {
                Text("Upstreams").font(theme.headline)
                Text("try order").font(theme.callout).foregroundStyle(.secondary)
                if upstreams.isEmpty {
                    Text("empty").font(theme.callout).foregroundStyle(.secondary)
                } else {
                    Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 14, verticalSpacing: 6) {
                        GridRow {
                            Text("#")
                            Text("upstream")
                            Text("state")
                            if showAvg { Text("rtt (ewma)") }
                        }
                        .font(theme.callout).fontWeight(.medium).foregroundStyle(.secondary)
                        ForEach(Array(upstreams.enumerated()), id: \.offset) { index, row in
                            Divider().gridCellColumns(columns)
                            GridRow {
                                Text(verbatim: String(index + 1)).foregroundStyle(.secondary)
                                Text(verbatim: row.upstream)
                                    .font(theme.body.monospaced())
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                StatusStatePill(up: row.up)
                                if showAvg {
                                    avg(row.rttMS)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder private func avg(_ rttMS: Int?) -> some View {
        if let rttMS {
            Text(verbatim: "\(rttMS) ms").monospacedDigit()
        } else {
            Text("—").foregroundStyle(.secondary)
        }
    }
}

private struct StatusStatePill: View {
    let up: Bool
    @Environment(\.theme) private var theme

    var body: some View {
        HStack(spacing: 6) {
            Circle().fill(up ? Color.green : Color.secondary).frame(width: 6, height: 6)
            Text(up ? "up" : "down").font(theme.callout).fontWeight(.semibold)
        }
        .padding(.leading, 7)
        .padding(.trailing, 9)
        .padding(.vertical, 1)
        .background((up ? Color.green : Color.secondary).opacity(0.15), in: Capsule())
        .foregroundStyle(up ? Color.green : Color.secondary)
    }
}

private struct CacheCard: View {
    let cache: StatusCache
    @Environment(\.theme) private var theme

    var body: some View {
        StatusCardChrome {
            VStack(alignment: .leading, spacing: 10) {
                Text("Cache").font(theme.headline)
                Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 16, verticalSpacing: 8) {
                    GridRow {
                        Text("entries").foregroundStyle(.secondary)
                        Text(verbatim: String(cache.entries)).monospacedDigit().textSelection(.enabled)
                    }
                    GridRow {
                        Text("bytes").foregroundStyle(.secondary)
                        Text(verbatim: String(cache.bytes)).monospacedDigit().textSelection(.enabled)
                    }
                    GridRow {
                        Text("max bytes").foregroundStyle(.secondary)
                        Text(verbatim: String(cache.maxBytes)).monospacedDigit().textSelection(.enabled)
                    }
                }
            }
        }
    }
}
