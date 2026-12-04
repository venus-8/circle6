import Circle6Kit
import SwiftUI

struct ServerListView: View {
    @Bindable var model: AppModel
    @Binding var sheet: SheetMode?
    @State private var pendingDelete: ServerEntry?
    @State private var duplicateError: String?

    var body: some View {
        List(selection: $model.selection) {
            ForEach(model.servers) { entry in
                ServerRow(entry: entry, state: model.state(for: entry.id))
                    .tag(entry.id)
                    .contextMenu {
                        Button("Edit…") { sheet = .edit(entry) }
                        Button("Duplicate") {
                            do { try model.duplicate(entry) } catch {
                                duplicateError = error.localizedDescription
                            }
                        }
                        Button("Delete…", role: .destructive) { pendingDelete = entry }
                    }
            }
        }
        .toolbar {
            ToolbarItemGroup {
                Button { Task { await model.refreshAll() } } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
                Button { sheet = .add } label: {
                    Label("Add Server", systemImage: "plus")
                }
            }
        }
        .overlay {
            if model.servers.isEmpty {
                ContentUnavailableView("No servers", systemImage: "server.rack",
                                       description: Text("Add a server with the + button."))
            }
        }
        .confirmationDialog(
            "Delete this server?",
            isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } }),
            presenting: pendingDelete
        ) { entry in
            Button("Delete \(entry.name)", role: .destructive) { model.remove(entry.id) }
        } message: { _ in
            Text("The saved token is removed from the Keychain.")
        }
        .alert(
            "Could not duplicate this server",
            isPresented: Binding(get: { duplicateError != nil }, set: { if !$0 { duplicateError = nil } })
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(duplicateError ?? "")
        }
    }
}

private struct ServerRow: View {
    let entry: ServerEntry
    let state: ServerState
    @Environment(\.theme) private var theme

    var body: some View {
        HStack(spacing: 8) {
            mark
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.name).font(theme.headline)
                if !subtitle.isEmpty {
                    Text(subtitle).font(theme.caption).foregroundStyle(.secondary).lineLimit(1)
                }
                Text(verbatim: entry.address).font(theme.caption).foregroundStyle(.secondary).lineLimit(1)
                    .truncationMode(.middle)
            }
        }
    }

    @ViewBuilder private var mark: some View {
        switch state {
        case .ok:
            Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
        case .failed:
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.red)
        case .loading:
            ProgressView().controlSize(.small)
        case .unknown:
            Image(systemName: "circle.dashed").foregroundStyle(.secondary)
        }
    }

    private var subtitle: String {
        switch state {
        case .ok(let info):
            return [info.kind, info.version].compactMap { $0 }.joined(separator: " ")
        case .failed(let error):
            return error.localizedDescription
        case .loading, .unknown:
            return ""
        }
    }
}
