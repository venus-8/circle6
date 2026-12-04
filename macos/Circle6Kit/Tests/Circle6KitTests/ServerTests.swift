import Foundation
import Testing
@testable import Circle6Kit

private let pinA = String(repeating: "ab", count: 32)
private let pinB = String(repeating: "cd", count: 32)

final class MemoryStorage: ServerListStorage, @unchecked Sendable {
    private let lock = NSLock()
    private var data: Data?
    func read() -> Data? { lock.lock(); defer { lock.unlock() }; return data }
    func write(_ data: Data) { lock.lock(); self.data = data; lock.unlock() }
}

final class FakeTokens: TokenStore, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: String] = [:]
    func token(for serverID: String) -> String? { lock.lock(); defer { lock.unlock() }; return items[serverID] }
    func setToken(_ token: String, for serverID: String) throws { lock.lock(); items[serverID] = token; lock.unlock() }
    func deleteToken(for serverID: String) { lock.lock(); items[serverID] = nil; lock.unlock() }
}

@Suite("Pin")
struct PinTests {
    @Test func normalizeAcceptsColonsAndCase() {
        let colons = (0..<32).map { _ in "AB" }.joined(separator: ":")
        #expect(CertificatePin.normalize(colons) == pinA)
        #expect(CertificatePin.normalize(pinA.uppercased()) == pinA)
        #expect(CertificatePin.normalize("  \(pinA)\n") == pinA)
    }

    @Test func normalizeRejectsBadInput() {
        #expect(CertificatePin.normalize("") == nil)
        #expect(CertificatePin.normalize("abcd") == nil)
        #expect(CertificatePin.normalize(String(repeating: "g", count: 64)) == nil)
        #expect(CertificatePin.normalize(pinA + "00") == nil)
    }

    @Test func matchesComparesNormalised() {
        #expect(CertificatePin.matches(seen: pinA, pinned: pinA.uppercased()))
        #expect(!CertificatePin.matches(seen: pinA, pinned: pinB))
        #expect(!CertificatePin.matches(seen: pinA, pinned: "nonsense"))
        #expect(!CertificatePin.matches(seen: "nonsense", pinned: "nonsense"))
    }

    @Test func fingerprintIsSHA256OfDER() {
        // SHA-256 of the three bytes "abc".
        #expect(CertificatePin.fingerprint(ofDER: Data("abc".utf8))
            == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    }
}

@Suite("Servers")
struct ServerTests {
    private func repo() -> (ServerRepository, MemoryStorage, FakeTokens) {
        let storage = MemoryStorage()
        let tokens = FakeTokens()
        return (ServerRepository(list: ServerListStore(storage: storage), tokens: tokens), storage, tokens)
    }

    private func draft(name: String = "router dns64", url: String = "https://[2001:db8::1]:8443", pin: String = pinA) -> ServerDraft {
        ServerDraft(name: name, urlString: url, pin: pin)
    }

    @Test func listRoundTripNeverContainsToken() throws {
        let (repo, storage, tokens) = repo()
        let entry = try repo.add(draft(pin: pinA.uppercased()), token: "secret.jwt.value", id: "id-1")
        #expect(entry.pinSHA256 == pinA)
        #expect(repo.entries() == [entry])
        let stored = String(decoding: try #require(storage.read()), as: UTF8.self)
        #expect(!stored.contains("secret.jwt.value"))
        #expect(!stored.lowercased().contains("token"))
        #expect(tokens.token(for: "id-1") == "secret.jwt.value")
        let again = ServerRepository(list: ServerListStore(storage: storage), tokens: tokens)
        #expect(again.entries() == [entry])
    }

    @Test func editWithoutTokenKeepsToken() throws {
        let (repo, _, tokens) = repo()
        try repo.add(draft(), token: "t1", id: "id-1")
        let updated = try repo.update(id: "id-1", draft: draft(name: "renamed", pin: pinB), newToken: nil)
        #expect(updated?.name == "renamed")
        #expect(updated?.pinSHA256 == pinB)
        #expect(tokens.token(for: "id-1") == "t1")
        try repo.update(id: "id-1", draft: draft(), newToken: "  ")
        #expect(tokens.token(for: "id-1") == "t1")
        try repo.update(id: "id-1", draft: draft(), newToken: "t2")
        #expect(tokens.token(for: "id-1") == "t2")
    }

    @Test func updateUnknownIDChangesNothing() throws {
        let (repo, _, tokens) = repo()
        #expect(try repo.update(id: "nope", draft: draft(), newToken: "x") == nil)
        #expect(tokens.token(for: "nope") == nil)
    }

    @Test func removeDeletesEntryAndToken() throws {
        let (repo, _, tokens) = repo()
        try repo.add(draft(), token: "t1", id: "a")
        try repo.add(draft(name: "second"), token: "t2", id: "b")
        repo.remove(id: "a")
        #expect(repo.entries().map(\.id) == ["b"])
        #expect(tokens.token(for: "a") == nil)
        #expect(tokens.token(for: "b") == "t2")
    }

    @Test func addRequiresValidInput() {
        let (repo, storage, tokens) = repo()
        #expect(throws: ServerFormError.emptyName) { try repo.add(draft(name: " "), token: "t", id: "x") }
        #expect(throws: ServerFormError.badURL) { try repo.add(draft(url: "http://[::1]:1"), token: "t", id: "x") }
        #expect(throws: ServerFormError.badPin) { try repo.add(draft(pin: "abc"), token: "t", id: "x") }
        #expect(throws: ServerFormError.emptyToken) { try repo.add(draft(), token: " ", id: "x") }
        #expect(storage.read() == nil)
        #expect(tokens.token(for: "x") == nil)
    }

    @Test func urlValidation() throws {
        #expect(try draft(url: "https://[2001:db8::1]:8443/").validated().baseURL == "https://[2001:db8::1]:8443")
        #expect(try draft(url: " https://router.example:9443 ").validated().baseURL == "https://router.example:9443")
        #expect(try draft(url: "https://[::1]").validated().baseURL == "https://[::1]")
        for bad in ["", "[::1]:8443", "http://[::1]:8443", "https://", "https://[::1]:8443/v1", "https://[::1]:8443?x=1"] {
            #expect(throws: ServerFormError.badURL, "\(bad)") { try draft(url: bad).validated() }
        }
    }

    @Test func corruptStoredListLoadsEmpty() {
        let storage = MemoryStorage()
        storage.write(Data("not json".utf8))
        #expect(ServerListStore(storage: storage).load().isEmpty)
    }

    @Test func duplicateNameUsesCopyThenANumber() {
        #expect(ServerEntry.duplicateName("router dns64", taken: []) == "router dns64 copy")
        #expect(ServerEntry.duplicateName("router dns64", taken: ["router dns64 copy"]) == "router dns64 copy 2")
        #expect(ServerEntry.duplicateName("router dns64", taken: ["router dns64 copy", "router dns64 copy 2"])
            == "router dns64 copy 3")
        #expect(ServerEntry.duplicateName("router dns64", taken: ["router dns64 copy 2"]) == "router dns64 copy")
    }

    @Test func duplicateCopiesTokenAndLeavesTheSource() throws {
        let (repo, storage, tokens) = repo()
        let source = try repo.add(draft(), token: "secret.jwt.value", id: "id-1")
        let copy = try repo.duplicate(source, id: "id-2")
        #expect(copy.name == "router dns64 copy")
        #expect(copy.baseURL == source.baseURL)
        #expect(copy.pinSHA256 == source.pinSHA256)
        #expect(copy.id == "id-2")
        #expect(tokens.token(for: "id-1") == "secret.jwt.value")
        #expect(tokens.token(for: "id-2") == "secret.jwt.value")
        let again = try repo.duplicate(source, id: "id-3")
        #expect(again.name == "router dns64 copy 2")
        let stored = String(decoding: try #require(storage.read()), as: UTF8.self)
        #expect(!stored.contains("secret.jwt.value"))
    }

    @Test func duplicateWithoutTokenWritesNothing() throws {
        let (repo, storage, _) = repo()
        let source = ServerEntry(id: "id-1", name: "router dns64", baseURL: "https://[2001:db8::1]:8443", pinSHA256: pinA)
        #expect(throws: ServerFormError.emptyToken) { try repo.duplicate(source, id: "id-2") }
        #expect(storage.read() == nil)
        #expect(repo.entries().isEmpty)
    }
}
