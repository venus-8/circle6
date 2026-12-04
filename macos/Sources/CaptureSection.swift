import Circle6Kit
import Observation
import SwiftUI

/// dns64 capture (#314). The table lives here: leaving the section drops it, and the server
/// keeps nothing after this stream closes.
@MainActor
@Observable
final class CaptureModel {
    enum Connection: Equatable {
        case idle
        case connecting
        case connected
        case reconnecting(seconds: Int, reason: String)
    }

    private(set) var table = CaptureTable()
    private(set) var connection: Connection = .idle
    private(set) var dropped = 0

    var groups: [CaptureGroup] { table.groups(now: Date()) }

    private var backoff = ReconnectBackoff()
    private var attempt: Task<Void, Never>?
    /// Bumped by `clear` so a cancelled address cannot ingest into the next one.
    private var generation = 0

    func run(client: APIClient, address: String) async {
        generation += 1
        let token = generation
        table = CaptureTable()
        dropped = 0
        backoff = ReconnectBackoff()
        while !Task.isCancelled && generation == token {
            let current = Task { await self.cycle(client: client, address: address, token: token) }
            attempt = current
            await withTaskCancellationHandler {
                await current.value
            } onCancel: {
                current.cancel()
            }
        }
        if generation == token { attempt = nil }
    }

    /// Drops the table. The view calls this when the address is cleared.
    func clear() {
        generation += 1
        attempt?.cancel()
        attempt = nil
        table = CaptureTable()
        dropped = 0
        connection = .idle
        backoff = ReconnectBackoff()
    }

    func reconnect() {
        backoff.reset()
        attempt?.cancel()
    }

    private func cycle(client: APIClient, address: String, token: Int) async {
        guard generation == token else { return }
        connection = .connecting
        var reason = "connection closed"
        do {
            for try await event in client.captureEvents(client: address) {
                guard generation == token else { return }
                switch event {
                case .connected:
                    connection = .connected
                    backoff.reset()
                case .row(let row):
                    table.ingest(row, client: address, now: Date())
                case .dropped(let n):
                    dropped = n
                }
            }
        } catch is CancellationError {
            return
        } catch {
            reason = AppModel.apiError(error).localizedDescription
        }
        guard generation == token, !Task.isCancelled else { return }
        let delay = backoff.next()
        connection = .reconnecting(seconds: Int(delay), reason: reason)
        try? await Task.sleep(for: .seconds(delay))
    }
}

struct CaptureSection: View {
    let client: APIClient
    @State private var model = CaptureModel()
    @State private var draft = ""
    /// Submitted address. Empty does not open the stream.
    @State private var address = ""
    @Environment(\.theme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionToolbar(busy: model.connection == .connecting, refreshHelp: "Reconnect (⌘R)",
                           action: { model.reconnect() }) {
                CaptureConnectionLabel(connection: model.connection)
            } trailing: {
                if model.dropped > 0 {
                    Text(verbatim: "dropped \(model.dropped)")
                        .font(theme.callout)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 1)
                        .background(.quaternary, in: Capsule())
                }
            }
            TextField("2001:db8::1", text: $draft)
                .textFieldStyle(.roundedBorder)
                .font(theme.body.monospaced())
                .controlSize(theme.controlSize)
                .onSubmit { address = CaptureAddress.wire(draft) }
                .onChange(of: draft) { _, new in
                    if CaptureAddress.wire(new).isEmpty { address = "" }
                }
                .accessibilityLabel("Address")
            if address.isEmpty {
                Text("Enter an address to capture its queries.")
                    .font(theme.callout)
                    .foregroundStyle(.secondary)
                Spacer(minLength: 0)
            } else {
                Table(model.groups) {
                    TableColumn("Name") { Text($0.qname).textSelection(.enabled) }
                    TableColumn("Count") { Text(verbatim: String($0.count)).monospacedDigit() }
                    TableColumn("Type") { Text($0.lastQtype).textSelection(.enabled) }
                    TableColumn("Rcode") { Text($0.lastRcode).textSelection(.enabled) }
                    TableColumn("Last") { Text(verbatim: sinceText($0.lastTime)).monospacedDigit() }
                }
                .font(theme.body)
            }
        }
        .task(id: address) {
            guard !address.isEmpty else {
                model.clear()
                return
            }
            await model.run(client: client, address: address)
        }
    }

}

private struct CaptureConnectionLabel: View {
    let connection: CaptureModel.Connection

    var body: some View {
        HStack(spacing: 6) {
            switch connection {
            case .idle:
                Text("Enter an address").foregroundStyle(.secondary)
            case .connecting:
                Circle().fill(.orange).frame(width: 8, height: 8)
                Text("Connecting…").foregroundStyle(.secondary)
            case .connected:
                Circle().fill(.green).frame(width: 8, height: 8)
                Text("Connected")
            case .reconnecting(let seconds, let reason):
                Circle().fill(.red).frame(width: 8, height: 8)
                Text(verbatim: reason.prefix(1).uppercased() + reason.dropFirst()).foregroundStyle(.red)
                    + Text(verbatim: " · retrying in \(seconds) s").foregroundStyle(.secondary)
            }
        }
    }
}
