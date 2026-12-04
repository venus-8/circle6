import Circle6Kit
import SwiftUI

enum DetailSection: String, CaseIterable, Identifiable {
    case config, status, metrics, errors, top, clients, lists, logs, capture

    var id: String { rawValue }

    var endpoint: Endpoint {
        switch self {
        case .config: return .config
        case .status: return .status
        case .metrics: return .metrics
        case .errors: return .errors
        case .top: return .top
        case .clients: return .clients
        case .lists: return .lists
        case .logs: return .logs
        case .capture: return .capture
        }
    }

    var title: String { rawValue.capitalized }
}

struct ServerDetailView: View {
    let entry: ServerEntry
    let model: AppModel
    @State private var client: APIClient?
    @State private var runtime = RuntimeModel()
    @State private var chosen: DetailSection = .config
    @AppStorage(AutoRefresh.enabledKey) private var autoRefreshEnabled = false
    @AppStorage(AutoRefresh.secondsKey) private var autoRefreshSeconds = AutoRefresh.defaultSeconds
    /// Last non-nil `/v1/info` service per entry. A failed or loading poll has no
    /// service, and the detail must not fall back to the other product's poll loop.
    @State private var rememberedService: [String: String] = [:]
    @Environment(\.theme) private var theme

    private var pollSeconds: Double? {
        guard autoRefreshEnabled else { return nil }
        return Double(AutoRefresh.clamp(autoRefreshSeconds))
    }

    var body: some View {
        // Routes on the exact service string; `circle6-nat64` is the nat64 detail.
        // A later `.ok` whose service is something else replaces the remembered one.
        Group {
            if Nat64Route.isNat64(current: model.state(for: entry.id).info?.service, remembered: rememberedService[entry.id]) {
                Nat64ServerDetailView(entry: entry, model: model)
            } else {
                dns64Body
            }
        }
        .onChange(of: model.state(for: entry.id).info?.service, initial: true) { _, service in
            if let service {
                rememberedService[entry.id] = service
            }
        }
    }

    private var dns64Body: some View {
        VStack(alignment: .leading, spacing: 0) {
            switch model.state(for: entry.id) {
            case .ok(let info):
                InfoHeader(name: entry.name, address: entry.address, info: info, client: client, runtime: runtime)
                    .padding()
                Divider()
                content(info: info)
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
        .onChange(of: autoRefreshSeconds) { _, seconds in
            let clamped = AutoRefresh.clamp(seconds)
            if clamped != seconds { autoRefreshSeconds = clamped }
        }
        .task(id: DetailTaskID(entry: entry, poll: pollSeconds)) {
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

    /// The header's Runtime row: only when `info.endpoints` lists `runtime`.
    private func loadRuntime() async {
        guard let client, model.state(for: entry.id).info?.serves(.runtime) == true else { return }
        await runtime.load(client)
    }

    @ViewBuilder private func content(info: ServerInfo) -> some View {
        let available = DetailSection.allCases.filter { info.serves($0.endpoint) }
        let current = available.contains(chosen) ? chosen : available.first
        if let current, let client {
            HStack(spacing: 12) {
                Picker("Section", selection: Binding(get: { current }, set: { chosen = $0 })) {
                    ForEach(available) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .font(theme.body)
                .controlSize(theme.controlSize)
                if current != .lists && current != .capture {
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
                        .font(theme.callout)
                        .foregroundStyle(.secondary)
                }
            }
            .padding([.horizontal, .top])
            sectionView(current, client: client)
                .id(entry.id + current.rawValue + String(runtime.metricsRevision))
                .environment(\.turnMetricsOn, {
                    await runtime.apply(RuntimeChange(metrics: true), client: client)
                })
                .padding()
        } else {
            ContentUnavailableView("Nothing to show", systemImage: "tray",
                                   description: Text("This server lists no endpoints beyond info."))
        }
    }

    @ViewBuilder private func sectionView(_ section: DetailSection, client: APIClient) -> some View {
        switch section {
        case .config: ConfigSection(client: client, pollSeconds: pollSeconds)
        case .status: StatusSection(client: client, pollSeconds: pollSeconds)
        case .metrics: MetricsSection(client: client, pollSeconds: pollSeconds)
        case .errors: ErrorsSection(client: client, pollSeconds: pollSeconds)
        case .top: TopSection(client: client, pollSeconds: pollSeconds)
        case .clients: ClientsSection(client: client, pollSeconds: pollSeconds)
        case .lists: ListsSection(serverID: entry.id, client: client, pollSeconds: pollSeconds)
        case .logs: LogsSection(client: client)
        case .capture: CaptureSection(client: client)
        }
    }
}

private struct DetailTaskID: Equatable {
    var entry: ServerEntry
    var poll: Double?
}

