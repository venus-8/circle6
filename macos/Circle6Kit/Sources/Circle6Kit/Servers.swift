import Foundation
import Security

/// One saved server. The token is never part of this value.
public struct ServerEntry: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public var name: String
    /// `https://host[:port]`, no path.
    public var baseURL: String
    /// Lowercase hex SHA-256, 64 digits.
    public var pinSHA256: String

    public init(id: String, name: String, baseURL: String, pinSHA256: String) {
        self.id = id
        self.name = name
        self.baseURL = baseURL
        self.pinSHA256 = pinSHA256
    }

    /// The API address as `[host]:port`; the brackets only around an IPv6 literal, port 443 when the URL has none.
    /// Falls back to the stored URL when it cannot be parsed.
    public var address: String {
        guard let comps = URLComponents(string: baseURL), let host = comps.host, !host.isEmpty else { return baseURL }
        let bare = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        let shown = bare.contains(":") ? "[\(bare)]" : bare
        return "\(shown):\(comps.port ?? 443)"
    }

    /// Name of a duplicate row: `<name> copy`, then `<name> copy 2`, `<name> copy 3`, …
    public static func duplicateName(_ name: String, taken: some Sequence<String>) -> String {
        let used = Set(taken)
        let first = name + " copy"
        if !used.contains(first) { return first }
        var n = 2
        while used.contains("\(first) \(n)") { n += 1 }
        return "\(first) \(n)"
    }
}

public enum ServerFormError: Error, Equatable, LocalizedError {
    case emptyName
    case badURL
    case badPin
    case emptyToken

    public var errorDescription: String? {
        switch self {
        case .emptyName: return "Name is empty."
        case .badURL: return "URL must look like https://[2001:db8::1]:8443 (an IPv6 literal in brackets; a hostname is accepted too)."
        case .badPin: return "Certificate SHA-256 must be 64 hex digits (colons and any case are fine)."
        case .emptyToken: return "Token is empty."
        }
    }
}

/// Raw form input; `validated()` normalises it into the stored shape.
public struct ServerDraft: Sendable, Equatable {
    public var name: String
    public var urlString: String
    public var pin: String

    public init(name: String, urlString: String, pin: String) {
        self.name = name
        self.urlString = urlString
        self.pin = pin
    }

    public func validated() throws -> (name: String, baseURL: String, pin: String) {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else { throw ServerFormError.emptyName }
        guard let base = Self.normalizeURL(urlString) else { throw ServerFormError.badURL }
        guard let pin = CertificatePin.normalize(pin) else { throw ServerFormError.badPin }
        return (trimmedName, base, pin)
    }

    static func normalizeURL(_ input: String) -> String? {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard var comps = URLComponents(string: trimmed), comps.scheme?.lowercased() == "https",
              let host = comps.host, !host.isEmpty,
              comps.user == nil, comps.password == nil,
              comps.query == nil, comps.fragment == nil,
              comps.path.isEmpty || comps.path == "/"
        else { return nil }
        comps.scheme = "https"
        comps.path = ""
        return comps.string
    }
}

public protocol ServerListStorage: Sendable {
    func read() -> Data?
    func write(_ data: Data)
}

public struct UserDefaultsServerListStorage: ServerListStorage {
    // UserDefaults is documented thread-safe; the type is not annotated Sendable.
    nonisolated(unsafe) private let defaults: UserDefaults
    private let key: String

    public init(defaults: UserDefaults = .standard, key: String = "circle6.servers") {
        self.defaults = defaults
        self.key = key
    }

    public func read() -> Data? { defaults.data(forKey: key) }
    public func write(_ data: Data) { defaults.set(data, forKey: key) }
}

public struct ServerListStore: Sendable {
    private let storage: any ServerListStorage

    public init(storage: any ServerListStorage) {
        self.storage = storage
    }

    public func load() -> [ServerEntry] {
        guard let data = storage.read() else { return [] }
        return (try? JSONDecoder().decode([ServerEntry].self, from: data)) ?? []
    }

    public func save(_ entries: [ServerEntry]) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        if let data = try? encoder.encode(entries) { storage.write(data) }
    }
}

public protocol TokenStore: Sendable {
    func token(for serverID: String) -> String?
    func setToken(_ token: String, for serverID: String) throws
    func deleteToken(for serverID: String)
}

public enum KeychainError: Error, Equatable, LocalizedError {
    case status(OSStatus)

    public var errorDescription: String? {
        switch self {
        case .status(let s):
            let text = SecCopyErrorMessageString(s, nil) as String? ?? "OSStatus \(s)"
            return "Keychain: \(text)"
        }
    }
}

/// Generic password items, service `circle6`, account = server id, in the login keychain.
/// Not unit-tested against the real keychain; callers are tested with a fake `TokenStore`.
public struct KeychainTokenStore: TokenStore {
    public static let service = "circle6"

    public init() {}

    private func query(_ serverID: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: serverID,
        ]
    }

    public func token(for serverID: String) -> String? {
        var q = query(serverID)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let data = out as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public func setToken(_ token: String, for serverID: String) throws {
        let data = Data(token.utf8)
        let update = SecItemUpdate(query(serverID) as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if update == errSecSuccess { return }
        guard update == errSecItemNotFound else { throw KeychainError.status(update) }
        var add = query(serverID)
        add[kSecValueData as String] = data
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError.status(status) }
    }

    public func deleteToken(for serverID: String) {
        SecItemDelete(query(serverID) as CFDictionary)
    }
}

/// The server list plus its tokens. The list goes to `ServerListStorage` without tokens;
/// tokens go to `TokenStore` only.
public struct ServerRepository: Sendable {
    private let list: ServerListStore
    private let tokens: any TokenStore

    public init(list: ServerListStore, tokens: any TokenStore) {
        self.list = list
        self.tokens = tokens
    }

    public static func standard() -> ServerRepository {
        ServerRepository(list: ServerListStore(storage: UserDefaultsServerListStorage()), tokens: KeychainTokenStore())
    }

    public func entries() -> [ServerEntry] { list.load() }

    public func token(for id: String) -> String? { tokens.token(for: id) }

    @discardableResult
    public func add(_ draft: ServerDraft, token: String, id: String = UUID().uuidString) throws -> ServerEntry {
        let v = try draft.validated()
        let trimmedToken = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedToken.isEmpty else { throw ServerFormError.emptyToken }
        try tokens.setToken(trimmedToken, for: id)
        let entry = ServerEntry(id: id, name: v.name, baseURL: v.baseURL, pinSHA256: v.pin)
        list.save(list.load() + [entry])
        return entry
    }

    /// A nil or blank `newToken` leaves the stored token unchanged.
    @discardableResult
    public func update(id: String, draft: ServerDraft, newToken: String?) throws -> ServerEntry? {
        let v = try draft.validated()
        var all = list.load()
        guard let index = all.firstIndex(where: { $0.id == id }) else { return nil }
        if let t = newToken?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty {
            try tokens.setToken(t, for: id)
        }
        all[index].name = v.name
        all[index].baseURL = v.baseURL
        all[index].pinSHA256 = v.pin
        list.save(all)
        return all[index]
    }

    /// A new row with the same URL, pin and token. The name is `ServerEntry.duplicateName`.
    /// No stored token throws `ServerFormError.emptyToken` and writes nothing.
    @discardableResult
    public func duplicate(_ entry: ServerEntry, id: String = UUID().uuidString) throws -> ServerEntry {
        guard let token = tokens.token(for: entry.id) else { throw ServerFormError.emptyToken }
        let name = ServerEntry.duplicateName(entry.name, taken: list.load().map(\.name))
        return try add(ServerDraft(name: name, urlString: entry.baseURL, pin: entry.pinSHA256), token: token, id: id)
    }

    public func remove(id: String) {
        list.save(list.load().filter { $0.id != id })
        tokens.deleteToken(for: id)
    }
}
