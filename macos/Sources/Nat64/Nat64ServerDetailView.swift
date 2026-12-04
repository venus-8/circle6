import AppKit
import Circle6Kit
import SwiftUI

private enum Nat64DetailSection: String, CaseIterable, Identifiable {
    case now, config, status, flows, metrics, errors, top, clients, logs

    var id: String { rawValue }

    /// Nil for Now: it is the glance and stays in the bar whatever `info.endpoints` lists.
    var endpoint: Endpoint? {
        switch self {
        case .now: return nil
        case .config: return .config
        case .status: return .status
        case .flows: return .flows
        case .metrics: return .metrics
        case .errors: return .errors
        case .top: return .top
        case .clients: return .clients
        case .logs: return .logs
        }
    }

    var title: String { rawValue.capitalized }
}

struct Nat64ServerDetailView: View {
    let entry: ServerEntry
    let model: AppModel
    @State private var client: APIClient?
    @State private var runtime = Nat64RuntimeModel()
    @State private var chosen: Nat64DetailSection = .now
    @AppStorage(AutoRefresh.enabledKey) private var autoRefreshEnabled = false
    @AppStorage(AutoRefresh.secondsKey) private var autoRefreshSeconds = AutoRefresh.defaultSeconds
    @Environment(\.theme) private var theme

    private var pollSeconds: Double? {
        guard autoRefreshEnabled else { return nil }
        return Double(AutoRefresh.clamp(autoRefreshSeconds))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            switch model.state(for: entry.id) {
            case .ok(let info):
                let available = Nat64DetailSection.allCases.filter { section in
                    guard let endpoint = section.endpoint else { return true }
                    return info.serves(endpoint)
                }
                let current = available.contains(chosen) ? chosen : available.first
                if let current, let client {
                    Nat64DetailBar(
                        name: entry.name,
                        address: entry.address,
                        info: info,
                        client: client,
                        runtime: runtime,
                        sections: available,
                        selection: Binding(get: { current }, set: { chosen = $0 }),
                        autoRefreshEnabled: $autoRefreshEnabled,
                        autoRefreshSeconds: $autoRefreshSeconds)
                    Divider()
                    // The column's ideal height is the whole flow list. A top alignment on an
                    // unbounded stack still centers that overflow and clips the bar above the window.
                    // The reader takes only the space under the bar and the section lays out in it.
                    GeometryReader { geo in
                        sectionView(current, client: client, info: info)
                            .id(entry.id + current.rawValue + String(runtime.metricsRevision))
                            .environment(\.turnMetricsOn, {
                                await runtime.apply(Nat64RuntimeChange(metrics: true), client: client)
                            })
                            .padding()
                            .frame(width: geo.size.width, height: geo.size.height, alignment: .topLeading)
                    }
                } else {
                    ContentUnavailableView("Nothing to show", systemImage: "tray",
                                           description: Text("This server lists no endpoints beyond info."))
                }
            case .failed(let error):
                VStack(alignment: .leading, spacing: 12) {
                    Text(entry.name).font(theme.title)
                    ErrorView(error: error)
                    Button("Retry") { Task { await reload() } }
                }
                .padding()
                Spacer()
            case .loading, .unknown:
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .onChange(of: autoRefreshSeconds) { _, seconds in
            let clamped = AutoRefresh.clamp(seconds)
            if clamped != seconds { autoRefreshSeconds = clamped }
        }
        .task(id: Nat64DetailTaskID(entry: entry, poll: pollSeconds)) {
            await reload()
            await pollLoop(every: pollSeconds, after: true) {
                await model.refresh(entry)
                await loadRuntime()
            }
        }
    }

    private func reload() async {
        client = try? model.client(for: entry)
        await model.refresh(entry)
        await loadRuntime()
    }

    /// The bar's runtime controls: only when `info.endpoints` lists `runtime`.
    private func loadRuntime() async {
        guard let client, model.state(for: entry.id).info?.serves(.runtime) == true else { return }
        await runtime.load(client)
    }

    @ViewBuilder private func sectionView(_ section: Nat64DetailSection, client: APIClient, info: ServerInfo) -> some View {
        switch section {
        case .now:
            Nat64NowSection(
                client: client,
                pollSeconds: pollSeconds,
                hasFlows: info.serves(.flows),
                hasHistory: info.serves(.history),
                hasErrors: info.serves(.errors))
        case .config: ConfigSection(client: client, pollSeconds: pollSeconds)
        case .status: Nat64StatusSection(client: client, pollSeconds: pollSeconds)
        case .flows: Nat64FlowsSection(client: client, pollSeconds: pollSeconds)
        case .metrics: Nat64MetricsSection(client: client, pollSeconds: pollSeconds, hasHistory: info.serves(.history))
        case .errors: Nat64ErrorsSection(client: client, pollSeconds: pollSeconds)
        case .top: Nat64TopSection(client: client, pollSeconds: pollSeconds)
        case .clients: Nat64ClientsSection(client: client, pollSeconds: pollSeconds)
        case .logs: LogsSection(client: client)
        }
    }
}

private struct Nat64DetailTaskID: Equatable {
    var entry: ServerEntry
    var poll: Double?
}

/// App is the short version and git revision. Server is the binary version plus its commit
/// when the version string does not already carry that hash (`Nat64ServerVersion`).
private enum Nat64Versions {
    static var app: String {
        let stamp = BuildInfo.current()
        return "\(stamp.shortVersion) · \(stamp.gitRevision)"
    }

    static func server(_ info: ServerInfo) -> String {
        Nat64ServerVersion.text(version: info.version, build: info.build, commit: info.commit)
    }
}

/// Label plus the value and a copy button. The value is title size so it is readable on the bar.
private struct Nat64VersionChip: View {
    let title: String
    let value: String
    let accessibilityLabel: String
    @Environment(\.theme) private var theme

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 4) {
            Text(title).font(theme.body).foregroundStyle(.secondary)
            CopyValueButton(value: value, accessibilityLabel: accessibilityLabel)
                .font(theme.title)
                .lineLimit(1)
        }
    }
}

/// Separate rows, so the tabs never share a line with the runtime controls.
private struct Nat64DetailBar: View {
    let name: String
    let address: String
    let info: ServerInfo
    let client: APIClient
    let runtime: Nat64RuntimeModel
    let sections: [Nat64DetailSection]
    @Binding var selection: Nat64DetailSection
    @Binding var autoRefreshEnabled: Bool
    @Binding var autoRefreshSeconds: Int
    @AppStorage(FontSetting.key) private var textSize = FontSetting.defaultSize
    @Environment(\.theme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            nameRow
            addressRow
            HStack(alignment: .firstTextBaseline, spacing: 22) {
                versionRow
                Spacer(minLength: 16)
                textSizeControl
            }
            // Ideal height of a horizontal ScrollView is unbounded, which centered the column
            // and clipped this bar above the window.
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    ForEach(sections) { section in
                        sectionButton(section)
                    }
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            controlsRow
        }
        .padding(.horizontal, 16)
        .padding(.top, 14)
        .padding(.bottom, 12)
    }

    private var nameRow: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(name).font(theme.title).lineLimit(1)
            if let started = info.startedAt {
                Text("up \(started, style: .relative)")
                    .font(theme.body)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
    }

    private var addressRow: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text("Address").font(theme.body).foregroundStyle(.secondary)
            CopyValueButton(value: address, accessibilityLabel: "Copy address")
                .font(theme.body)
                .lineLimit(1)
        }
    }

    private var controlsRow: some View {
        HStack(spacing: 16) {
            Toggle("Auto-refresh", isOn: $autoRefreshEnabled)
                .fixedSize()
                .controlSize(theme.controlSize)
            TextField("10", value: $autoRefreshSeconds, format: .number)
                .frame(width: 56)
                .multilineTextAlignment(.trailing)
                .disabled(!autoRefreshEnabled)
                .controlSize(theme.controlSize)
                .accessibilityLabel("Auto-refresh seconds")
            Text("s")
                .font(theme.body)
                .foregroundStyle(.secondary)
            if info.serves(.runtime) {
                Nat64RuntimeControls(runtime: runtime, client: client)
            }
        }
    }

    private var versionRow: some View {
        HStack(alignment: .firstTextBaseline, spacing: 14) {
            Nat64VersionChip(title: "App", value: Nat64Versions.app, accessibilityLabel: "Copy app version")
            Nat64VersionChip(title: "Server", value: Nat64Versions.server(info), accessibilityLabel: "Copy server version")
        }
    }

    private var textSizeControl: some View {
        Stepper(value: $textSize, in: FontSetting.range, step: 1) {
            Text(verbatim: "\(Int(textSize.rounded())) pt")
                .font(theme.callout)
                .monospacedDigit()
                .frame(width: 48, alignment: .trailing)
        }
        .fixedSize()
        .controlSize(theme.controlSize)
        .accessibilityLabel("Text size")
    }

    private func sectionButton(_ section: Nat64DetailSection) -> some View {
        let on = selection == section
        return Button(section.title) { selection = section }
            .buttonStyle(.plain)
            .font(theme.body)
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .foregroundStyle(on ? Color.primary : Color.secondary)
            .background(on ? Color.accentColor.opacity(0.22) : Color.clear, in: RoundedRectangle(cornerRadius: 6))
            .accessibilityAddTraits(on ? .isSelected : [])
    }
}

/// Level picker, "Query log" when the server reports `log_queries`, "Flow log" when it reports
/// `log_flows`, and "Metrics". A refusal is shown beside the controls.
private struct Nat64RuntimeControls: View {
    let runtime: Nat64RuntimeModel
    let client: APIClient
    @Environment(\.theme) private var theme

    var body: some View {
        HStack(spacing: 14) {
            if let state = runtime.state {
                Picker("Level", selection: Binding(
                    get: { state.logLevel },
                    set: { new in
                        guard let level = Nat64LogLevel(rawValue: new) else { return }
                        Task { await runtime.apply(Nat64RuntimeChange(logLevel: level), client: client) }
                    })
                ) {
                    ForEach(Nat64LogLevel.allCases) { Text($0.rawValue).tag($0.rawValue) }
                }
                .fixedSize()
                if let queries = state.logQueries {
                    Toggle("Query log", isOn: Binding(
                        get: { queries },
                        set: { on in Task { await runtime.apply(Nat64RuntimeChange(logQueries: on), client: client) } }))
                }
                if let flows = state.logFlows {
                    Toggle("Flow log", isOn: Binding(
                        get: { flows },
                        set: { on in Task { await runtime.apply(Nat64RuntimeChange(logFlows: on), client: client) } }))
                }
                Toggle("Metrics", isOn: Binding(
                    get: { state.metrics },
                    set: { on in Task { await runtime.apply(Nat64RuntimeChange(metrics: on), client: client) } }))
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
