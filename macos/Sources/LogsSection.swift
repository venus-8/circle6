import Circle6Kit
import Observation
import SwiftUI

@MainActor
@Observable
final class LogModel {
    enum Connection: Equatable {
        case connecting
        case connected
        case reconnecting(seconds: Int, reason: String)
    }

    private(set) var buffer = LogBuffer()
    private(set) var connection: Connection = .connecting
    private(set) var paused = false
    private var snapshot: [LogLine] = []

    var displayed: [LogLine] { paused ? snapshot : buffer.lines }
    var dropped: Int { buffer.droppedOnConnection }

    func togglePause() {
        paused.toggle()
        if paused { snapshot = buffer.lines }
    }

    private var backoff = ReconnectBackoff()
    /// One connect-read-backoff cycle; `reconnect()` cancels it to start the next one at once.
    private var attempt: Task<Void, Never>?

    /// Streams until cancelled; reconnects with the 1, 2, 5, 10 s backoff while the view is open.
    func run(client: APIClient) async {
        backoff = ReconnectBackoff()
        while !Task.isCancelled {
            let current = Task { await self.cycle(client: client) }
            attempt = current
            await withTaskCancellationHandler {
                await current.value
            } onCancel: {
                current.cancel()
            }
        }
        attempt = nil
    }

    /// Drops the current connection (or the backoff wait), resets the backoff and connects now;
    /// the line buffer is kept.
    func reconnect() {
        backoff.reset()
        attempt?.cancel()
    }

    private func cycle(client: APIClient) async {
        connection = .connecting
        var reason = "connection closed"
        do {
            for try await event in client.logEvents() {
                if case .connected = event {
                    connection = .connected
                    backoff.reset()
                }
                buffer.apply(event)
            }
        } catch is CancellationError {
            return
        } catch {
            reason = AppModel.apiError(error).localizedDescription
        }
        if Task.isCancelled { return }
        let delay = backoff.next()
        connection = .reconnecting(seconds: Int(delay), reason: reason)
        try? await Task.sleep(for: .seconds(delay))
    }
}

struct LogsSection: View {
    /// Stable anchor at the end of the one text. A per-line id would rebuild the text on each line.
    private static let scrollEnd = "log-end"

    let client: APIClient
    @State private var model = LogModel()
    @State private var autoScroll = true
    @Environment(\.theme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionToolbar(busy: model.connection == .connecting, refreshHelp: "Reconnect (⌘R)",
                           action: { model.reconnect() }) {
                LogConnectionLabel(connection: model.connection, paused: model.paused)
            } trailing: {
                Toggle("Auto-scroll", isOn: $autoScroll)
                Button(model.paused ? "Resume" : "Pause") { model.togglePause() }
                if model.dropped > 0 {
                    Text(verbatim: "dropped \(model.dropped)")
                        .font(theme.callout)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 1)
                        .background(.quaternary, in: Capsule())
                }
            }
            ScrollViewReader { proxy in
                ScrollView {
                    // One text: Select All and Copy take every shown line. A `Text` per line
                    // only selects inside the line under the pointer.
                    Text(verbatim: LogLine.joinedText(model.displayed))
                        .font(theme.body.monospaced())
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .id(Self.scrollEnd)
                }
                .background(.background.secondary)
                .onChange(of: model.displayed.last?.id) { _, last in
                    if autoScroll, last != nil { proxy.scrollTo(Self.scrollEnd, anchor: .bottom) }
                }
            }
        }
        .task { await model.run(client: client) }
    }
}

/// Connection state with a colored dot; the retry delay is the backoff the model chose.
private struct LogConnectionLabel: View {
    let connection: LogModel.Connection
    let paused: Bool

    var body: some View {
        HStack(spacing: 6) {
            switch connection {
            case .connecting:
                dot(.orange)
                Text("Connecting…").foregroundStyle(.secondary)
            case .connected:
                dot(.green)
                Text(paused ? "Connected (paused)" : "Connected")
            case .reconnecting(let seconds, let reason):
                dot(.red)
                Text(verbatim: reason.prefix(1).uppercased() + reason.dropFirst()).foregroundStyle(.red)
                    + Text(verbatim: " · retrying in \(seconds) s").foregroundStyle(.secondary)
            }
        }
    }

    private func dot(_ color: Color) -> some View {
        Circle().fill(color).frame(width: 8, height: 8)
    }
}
