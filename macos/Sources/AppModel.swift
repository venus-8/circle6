import Circle6Kit
import Foundation
import Observation

enum ServerState {
    case unknown
    case loading
    case ok(ServerInfo)
    case failed(APIError)

    var info: ServerInfo? {
        if case .ok(let info) = self { return info }
        return nil
    }
}

@MainActor
@Observable
final class AppModel {
    private let repository: ServerRepository
    var servers: [ServerEntry]
    var selection: String?
    var states: [String: ServerState] = [:]

    init(repository: ServerRepository = .standard()) {
        self.repository = repository
        let entries = repository.entries()
        servers = entries
        selection = entries.first?.id
    }

    static func apiError(_ error: Error) -> APIError {
        (error as? APIError) ?? .unreachable(error.localizedDescription)
    }

    func state(for id: String) -> ServerState { states[id] ?? .unknown }

    func client(for entry: ServerEntry) throws -> APIClient {
        guard let token = repository.token(for: entry.id) else { throw APIError.noToken }
        return try APIClient(baseURL: entry.baseURL, token: token, pinSHA256: entry.pinSHA256)
    }

    func refresh(_ entry: ServerEntry) async {
        if case .ok = state(for: entry.id) {} else { states[entry.id] = .loading }
        do {
            let info = try await client(for: entry).info()
            states[entry.id] = .ok(info)
        } catch is CancellationError {
            return
        } catch {
            states[entry.id] = .failed(Self.apiError(error))
        }
    }

    func refreshAll() async {
        let entries = servers
        await withTaskGroup(of: Void.self) { group in
            for entry in entries {
                group.addTask { await self.refresh(entry) }
            }
        }
    }

    func add(_ draft: ServerDraft, token: String) throws {
        let entry = try repository.add(draft, token: token)
        servers = repository.entries()
        selection = entry.id
        Task { await refresh(entry) }
    }

    func duplicate(_ entry: ServerEntry) throws {
        let copy = try repository.duplicate(entry)
        servers = repository.entries()
        selection = copy.id
        Task { await refresh(copy) }
    }

    func update(_ id: String, draft: ServerDraft, newToken: String?) throws {
        guard let entry = try repository.update(id: id, draft: draft, newToken: newToken) else { return }
        servers = repository.entries()
        states[id] = nil
        Task { await refresh(entry) }
    }

    func remove(_ id: String) {
        repository.remove(id: id)
        servers = repository.entries()
        states[id] = nil
        if selection == id { selection = servers.first?.id }
    }
}
