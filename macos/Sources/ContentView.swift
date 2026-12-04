import Circle6Kit
import SwiftUI

enum SheetMode: Identifiable {
    case add
    case edit(ServerEntry)

    var id: String {
        switch self {
        case .add: return "add"
        case .edit(let entry): return "edit-" + entry.id
        }
    }
}

struct ContentView: View {
    @Bindable var model: AppModel
    @State private var sheet: SheetMode?

    var body: some View {
        NavigationSplitView {
            ServerListView(model: model, sheet: $sheet)
                .navigationSplitViewColumnWidth(min: 200, ideal: 240)
        } detail: {
            if let id = model.selection, let entry = model.servers.first(where: { $0.id == id }) {
                ServerDetailView(entry: entry, model: model)
                    .id(entry.id)
            } else {
                ContentUnavailableView("No server selected", systemImage: "server.rack",
                                       description: Text("Add a server with the + button."))
            }
        }
        .sheet(item: $sheet) { mode in
            ServerSheet(model: model, mode: mode).themed()
        }
        .overlay(alignment: .bottomTrailing) {
            BuildLabel().padding(8)
        }
        .task { await model.refreshAll() }
    }
}
