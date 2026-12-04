import Foundation
import Testing
@testable import Circle6Kit

private func listsClient(host: String, handler: @escaping @Sendable (URLRequest) -> StubProtocol.Reply) -> APIClient {
    StubProtocol.register(host: host, handler: handler)
    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [StubProtocol.self]
    return APIClient(baseURL: URL(string: "https://\(host):8443")!, token: "tok", session: URLSession(configuration: config))
}

private func listsReply(_ status: Int, _ text: String) -> StubProtocol.Reply { .init(status: status, body: Data(text.utf8)) }

private func requestBody(_ request: URLRequest) -> Data {
    if let data = request.httpBody { return data }
    guard let stream = request.httpBodyStream else { return Data() }
    stream.open()
    defer { stream.close() }
    var data = Data()
    var buffer = [UInt8](repeating: 0, count: 1024)
    while stream.hasBytesAvailable {
        let n = stream.read(&buffer, maxLength: buffer.count)
        if n <= 0 { break }
        data.append(buffer, count: n)
    }
    return data
}

private let getFixture = """
{"lists":[
 {"name":"ru-blocked","domains":73607,"exact":12,"loaded_at":"2026-11-25T10:00:00Z",
  "rules":[{"listener":"[::1]:5300","prefix":"64:ff9b:1::/96"},{"listener":"[2001:db8::1]:53","prefix":"64:ff9b::/96"}],"extra":1},
 {"name":"fresh","domains":0,"exact":0,"loaded_at":null,"rules":[]}
]}
"""

@Suite("Lists")
struct ListsTests {
    @Test func getDecodesLoadedAndUnloadedLists() async throws {
        let c = listsClient(host: "ls-get.test") { _ in listsReply(200, getFixture) }
        let lists = try await c.lists().lists
        #expect(lists.count == 2)
        let loaded = lists[0]
        #expect(loaded.name == "ru-blocked")
        #expect(loaded.domains == 73607)
        #expect(loaded.exact == 12)
        #expect(loaded.isLoaded)
        #expect(loaded.countsText == "\(73607.formatted(.number.grouping(.automatic))) domains, 12 exact")
        #expect(DomainList(name: "a", domains: 5, exact: 0, loadedAt: nil, rules: []).countsText == "5 domains")
        #expect(loaded.loadedAt == ISO8601DateFormatter().date(from: "2026-11-25T10:00:00Z"))
        #expect(loaded.rules == [ListRule(listener: "[::1]:5300", prefix: "64:ff9b:1::/96"),
                                 ListRule(listener: "[2001:db8::1]:53", prefix: "64:ff9b::/96")])
        let fresh = lists[1]
        #expect(fresh.loadedAt == nil)
        #expect(!fresh.isLoaded)
        #expect(fresh.rules.isEmpty)
        let req = try #require(StubProtocol.requests(host: "ls-get.test").first)
        #expect(req.httpMethod == "GET")
        #expect(req.url?.path == "/v1/lists")
    }

    @Test func missingCountsDefaultToZeroAndNamelessItemsAreDropped() throws {
        let r = try ListsResponse(json: JSONValue.parse(Data(#"{"lists":[{"name":"a"},{"domains":3}]}"#.utf8)))
        #expect(r.lists == [DomainList(name: "a", domains: 0, exact: 0, loadedAt: nil, rules: [])])
        #expect(throws: ModelError.self) { _ = try ListsResponse(json: JSONValue.parse(Data("[]".utf8))) }
    }

    @Test func putSendsTheFileBytesAsPlainText() async throws {
        let c = listsClient(host: "ls-put.test") { _ in
            listsReply(200, #"{"name":"ru-blocked","domains":2,"exact":1,"skipped":{"ip":3,"cidr":0,"wildcard":1},"loaded_at":"2026-11-25T10:00:00Z"}"#)
        }
        let body = Data("example.ru\nfull:exact.ru\n# c\n".utf8)
        let result = try await c.loadList(name: "ru-blocked", body: body)
        #expect(result.name == "ru-blocked")
        #expect(result.domains == 2)
        #expect(result.exact == 1)
        #expect(result.skipped == [ListSkip(reason: "ip", count: 3), ListSkip(reason: "wildcard", count: 1)])
        #expect(result.summary == "2 domains, 1 exact · skipped: ip 3, wildcard 1")
        let req = try #require(StubProtocol.requests(host: "ls-put.test").first)
        #expect(req.httpMethod == "PUT")
        #expect(req.url?.path == "/v1/lists/ru-blocked")
        #expect(req.value(forHTTPHeaderField: "Content-Type") == "text/plain")
        #expect(req.value(forHTTPHeaderField: "Authorization") == "Bearer tok")
        #expect(requestBody(req) == body)
    }

    @Test func summaryOmitsExactAndSkippedWhenZero() throws {
        let r = try ListLoadResult(json: JSONValue.parse(Data(#"{"name":"a","domains":1234567,"exact":0,"skipped":{},"loaded_at":null}"#.utf8)))
        #expect(r.loadedAt == nil)
        #expect(r.summary == "\(1234567.formatted(.number.grouping(.automatic))) domains")
    }

    @Test func putRefusalsCarryTheServerErrorAndSkipped() async throws {
        let notFound = listsClient(host: "ls-404.test") { _ in listsReply(404, #"{"error":"unknown list"}"#) }
        await #expect(throws: ListRefusal(status: 404, message: "unknown list", skipped: [])) {
            _ = try await notFound.loadList(name: "nope", body: Data())
        }
        let big = listsClient(host: "ls-413.test") { _ in listsReply(413, #"{"error":"body too large"}"#) }
        await #expect(throws: ListRefusal(status: 413, message: "body too large", skipped: [])) {
            _ = try await big.loadList(name: "a", body: Data())
        }
        let bad = listsClient(host: "ls-422.test") { _ in
            listsReply(422, #"{"error":"too many skipped lines","skipped":{"ip":40,"cidr":0,"regexp":7}}"#)
        }
        do {
            _ = try await bad.loadList(name: "a", body: Data("x".utf8))
            Issue.record("expected a refusal")
        } catch let refusal as ListRefusal {
            #expect(refusal.status == 422)
            #expect(refusal.skipped == [ListSkip(reason: "ip", count: 40), ListSkip(reason: "regexp", count: 7)])
            #expect(refusal.localizedDescription == "too many skipped lines (skipped: ip 40, regexp 7)")
        }
        let plain = ListRefusal(status: 500, message: nil, skipped: [])
        #expect(plain.localizedDescription == "HTTP 500")
    }

    @Test func putTokenRejectedStaysAnAPIError() async throws {
        let c = listsClient(host: "ls-401.test") { _ in listsReply(401, #"{"error":"bad token"}"#) }
        await #expect(throws: APIError.tokenRejected) { _ = try await c.loadList(name: "a", body: Data()) }
    }

    @Test func deleteReturnsTheEmptiedList() async throws {
        let c = listsClient(host: "ls-del.test") { _ in
            listsReply(200, #"{"name":"ru-blocked","domains":0,"exact":0,"loaded_at":null,"rules":[{"listener":"[::1]:5300","prefix":"64:ff9b:1::/96"}]}"#)
        }
        let list = try await c.clearList(name: "ru-blocked")
        #expect(list.name == "ru-blocked")
        #expect(list.domains == 0)
        #expect(list.loadedAt == nil)
        #expect(list.rules.count == 1)
        let req = try #require(StubProtocol.requests(host: "ls-del.test").first)
        #expect(req.httpMethod == "DELETE")
        #expect(req.url?.path == "/v1/lists/ru-blocked")
        #expect(req.value(forHTTPHeaderField: "Content-Type") == nil)
    }

    @Test func deleteFailureIsTheServerMessage() async throws {
        let c = listsClient(host: "ls-del404.test") { _ in listsReply(404, #"{"error":"unknown list"}"#) }
        await #expect(throws: APIError.http(status: 404, message: "unknown list")) { _ = try await c.clearList(name: "x") }
    }

    @Test func listNameIsOneEncodedPathSegment() async throws {
        let c = listsClient(host: "ls-enc.test") { _ in listsReply(404, #"{"error":"unknown list"}"#) }
        _ = try? await c.loadList(name: "a/b c", body: Data())
        let req = try #require(StubProtocol.requests(host: "ls-enc.test").first)
        #expect(req.url?.absoluteString.hasSuffix("/v1/lists/a%2Fb%20c") == true)
    }

    @Test func listsIsAnEndpointName() throws {
        let with = try ServerInfo(json: JSONValue.parse(Data(#"{"endpoints":["info","runtime","lists"]}"#.utf8)))
        #expect(with.serves(.lists))
        let without = try ServerInfo(json: JSONValue.parse(Data(#"{"endpoints":["info","runtime"]}"#.utf8)))
        #expect(!without.serves(.lists))
    }

    @Test func getEntriesDecodesAndEncodesNothingExtra() async throws {
        let c = listsClient(host: "ls-ent.test") { _ in
            listsReply(200, #"{"name":"ru","domains":2,"exact":1,"loaded_at":"2026-11-25T10:00:00Z","entries":["a.ru","full:b.ru","c.ru"],"x":1}"#)
        }
        let e = try await c.listEntries(name: "ru")
        #expect(e == ListEntries(name: "ru", entries: ["a.ru", "full:b.ru", "c.ru"]))
        let req = try #require(StubProtocol.requests(host: "ls-ent.test").first)
        #expect(req.httpMethod == "GET")
        #expect(req.url?.path == "/v1/lists/ru")
    }

    @Test func getEntriesRefusals() async throws {
        let old = listsClient(host: "ls-ent405.test") { _ in listsReply(405, "") }
        await #expect(throws: ListRefusal(status: 405, message: nil, skipped: [])) { _ = try await old.listEntries(name: "a") }
        let none = listsClient(host: "ls-ent404.test") { _ in listsReply(404, #"{"error":"unknown list"}"#) }
        await #expect(throws: ListRefusal(status: 404, message: "unknown list", skipped: [])) { _ = try await none.listEntries(name: "a") }
    }

    @Test func postSendsLinesAsPlainText() async throws {
        let c = listsClient(host: "ls-post.test") { _ in
            listsReply(200, #"{"name":"ru","domains":3,"exact":1,"added":2,"skipped":{"ip":1,"cidr":0},"loaded_at":"2026-11-25T10:00:00Z"}"#)
        }
        let r = try await c.addListDomains(name: "ru", lines: ["a.ru", "full:пример.рф"])
        #expect(r.added == 2)
        #expect(r.skipped == [ListSkip(reason: "ip", count: 1)])
        #expect(r.summary == "added 2 · skipped: ip 1")
        let req = try #require(StubProtocol.requests(host: "ls-post.test").first)
        #expect(req.httpMethod == "POST")
        #expect(req.url?.path == "/v1/lists/ru/domains")
        #expect(req.value(forHTTPHeaderField: "Content-Type") == "text/plain")
        #expect(requestBody(req) == Data("a.ru\nfull:пример.рф".utf8))
    }

    @Test func postRefusal422CarriesSkipped() async throws {
        let c = listsClient(host: "ls-post422.test") { _ in listsReply(422, #"{"error":"no valid entry","skipped":{"ip":2}}"#) }
        await #expect(throws: ListRefusal(status: 422, message: "no valid entry", skipped: [ListSkip(reason: "ip", count: 2)])) {
            _ = try await c.addListDomains(name: "ru", lines: ["1.2.3.4"])
        }
    }

    @Test func deleteEntryIsOneEncodedSegment() async throws {
        let c = listsClient(host: "ls-rm.test") { _ in
            listsReply(200, #"{"name":"ru","domains":1,"exact":0,"loaded_at":"2026-11-25T10:00:00Z","rules":[]}"#)
        }
        let list = try await c.removeListDomain(name: "ru", entry: "full:пример.рф")
        #expect(list.domains == 1)
        _ = try await c.removeListDomain(name: "ru", entry: "a b")
        let reqs = StubProtocol.requests(host: "ls-rm.test")
        #expect(reqs.count == 2)
        #expect(reqs[0].httpMethod == "DELETE")
        #expect(reqs[0].url?.absoluteString.hasSuffix("/v1/lists/ru/domains/full:%D0%BF%D1%80%D0%B8%D0%BC%D0%B5%D1%80.%D1%80%D1%84") == true)
        #expect(reqs[1].url?.absoluteString.hasSuffix("/v1/lists/ru/domains/a%20b") == true)
        #expect(reqs[0].value(forHTTPHeaderField: "Content-Type") == nil)
        let gone = listsClient(host: "ls-rm404.test") { _ in listsReply(404, #"{"error":"not in list"}"#) }
        await #expect(throws: ListRefusal(status: 404, message: "not in list", skipped: [])) {
            _ = try await gone.removeListDomain(name: "ru", entry: "x.ru")
        }
    }

    @Test func splitEntriesOnWhitespaceCommasAndNewlines() {
        #expect(ListEditing.splitEntries("a.ru, b.ru\n\tfull:c.ru ,,\r\nd.ru ") == ["a.ru", "b.ru", "full:c.ru", "d.ru"])
        #expect(ListEditing.splitEntries(" ,\n ").isEmpty)
    }

    @Test func exportTextIsLoadableFormat() {
        #expect(ListEditing.exportText(["a.ru", "full:b.ru"]) == "a.ru\nfull:b.ru\n")
        #expect(ListEditing.exportText([]) == "")
    }

    @Test func shownStripsFullPrefixAndNamesTheScope() {
        let suffix = ListEditing.shown("example.org")
        #expect(suffix == ShownEntry(domain: "example.org", exact: false))
        #expect(suffix.scopeText == "+ subdomains")
        let exact = ListEditing.shown("full:example.org")
        #expect(exact == ShownEntry(domain: "example.org", exact: true))
        #expect(exact.scopeText == "exact only")
        #expect(ListEditing.shown("full:mail.yandex.ru").domain == "mail.yandex.ru")
    }

    @Test func entriesToAddPrefixesFullOnlyWhenSubdomainsAreOff() {
        #expect(ListEditing.entriesToAdd("a.ru, b.ru\nfull:c.ru", includeSubdomains: true) == ["a.ru", "b.ru", "full:c.ru"])
        #expect(ListEditing.entriesToAdd("a.ru, Full:b.ru", includeSubdomains: false) == ["full:a.ru", "Full:b.ru"])
        #expect(ListEditing.entriesToAdd(" ,\n", includeSubdomains: false).isEmpty)
    }

    @Test func scopeSwitchPostsTheNewFormThenDeletesTheOld() async throws {
        let body = #"{"name":"ru","domains":1,"exact":1,"added":1,"skipped":{},"loaded_at":"2026-11-25T10:00:00Z","rules":[]}"#
        let c = listsClient(host: "ls-scope.test") { _ in listsReply(200, body) }
        try await c.switchListEntryScope(name: "ru", entry: "yandex.ru")
        let reqs = StubProtocol.requests(host: "ls-scope.test")
        #expect(reqs.count == 2)
        #expect(reqs[0].httpMethod == "POST")
        #expect(reqs[0].url?.path == "/v1/lists/ru/domains")
        #expect(requestBody(reqs[0]) == Data("full:yandex.ru".utf8))
        #expect(reqs[1].httpMethod == "DELETE")
        #expect(reqs[1].url?.absoluteString.hasSuffix("/v1/lists/ru/domains/yandex.ru") == true)
        let flipped = ListEditing.scopeSwitch(of: "full:yandex.ru")
        #expect(flipped.post == "yandex.ru")
        #expect(flipped.delete == "full:yandex.ru")
    }

    @Test func scopeSwitchFromExactPostsTheBareNameThenDeletesFull() async throws {
        let body = #"{"name":"ru","domains":1,"exact":0,"added":1,"skipped":{},"rules":[]}"#
        let c = listsClient(host: "ls-scope-ex.test") { _ in listsReply(200, body) }
        try await c.switchListEntryScope(name: "ru", entry: "full:yandex.ru")
        let reqs = StubProtocol.requests(host: "ls-scope-ex.test")
        #expect(reqs.map(\.httpMethod) == ["POST", "DELETE"])
        #expect(requestBody(reqs[0]) == Data("yandex.ru".utf8))
        #expect(reqs[1].url?.absoluteString.hasSuffix("/v1/lists/ru/domains/full:yandex.ru") == true)
    }

    @Test func scopeSwitchDoesNotDeleteWhenThePostFails() async throws {
        let c = listsClient(host: "ls-scope-fail.test") { _ in listsReply(422, #"{"error":"no domains in the body","skipped":{"ip":1}}"#) }
        await #expect(throws: ListRefusal(status: 422, message: "no domains in the body", skipped: [ListSkip(reason: "ip", count: 1)])) {
            try await c.switchListEntryScope(name: "ru", entry: "yandex.ru")
        }
        let reqs = StubProtocol.requests(host: "ls-scope-fail.test")
        #expect(reqs.count == 1)
        #expect(reqs[0].httpMethod == "POST")
    }

    @Test func scopeSwitchSurfacesTheDeleteFailureAfterThePost() async throws {
        let c = listsClient(host: "ls-scope-del.test") { req in
            if req.httpMethod == "DELETE" { return listsReply(404, #"{"error":"not in list"}"#) }
            return listsReply(200, #"{"name":"ru","domains":1,"exact":1,"added":1,"skipped":{}}"#)
        }
        await #expect(throws: ListRefusal(status: 404, message: "not in list", skipped: [])) {
            try await c.switchListEntryScope(name: "ru", entry: "yandex.ru")
        }
        #expect(StubProtocol.requests(host: "ls-scope-del.test").map(\.httpMethod) == ["POST", "DELETE"])
    }

    @Test func replacePreviewCountsAboutDisappearAndAppear() {
        let current = ["a.ru", "full:b.ru", "gone.ru"]
        let file = "\u{FEFF}# comment\r\n\r\nA.ru\r\nfull:b.ru.\r\nnew.ru\r\nnew.ru\r\n  \n"
        let preview = ListEditing.replacePreview(current: current, file: file)
        #expect(preview.currentCount == 3)
        #expect(preview.fileCount == 4)
        #expect(preview.disappearing == 1)
        #expect(preview.appearing == 1)
        #expect(preview.prompt(fileName: "blocked.txt") == "Replace 3 entries with about 4 from blocked.txt?")
        #expect(preview.compareLine == "About 1 will disappear and about 1 will appear.")
        #expect(ListEditing.fileLineCount("# a\n\nb.ru\n") == 1)
        #expect(ListEditing.replacePreview(current: [], file: "").fileCount == 0)
    }

    @Test func exportStampKeyIsServerAndList() {
        #expect(ListExportStamp.key(serverID: "abc", list: "ru-direct") == "circle6.listExport.abc.ru-direct")
    }

    @Test func countLineOmitsNameOnlyWhenZero() {
        #expect(ListScreenText.countLine(suffix: 19, exact: 2) == "21 domains · 2 name only")
        #expect(ListScreenText.countLine(suffix: 21, exact: 0) == "21 domains")
        #expect(ListScreenText.countLine(suffix: 0, exact: 0) == "0 domains")
        let big = 12000
        #expect(ListScreenText.countLine(suffix: big, exact: 3)
                 == "\(ListLoadResult.number(big + 3)) domains · 3 name only")
    }

    @Test func memoryWarningUsesTheRelativeExportPhrase() {
        #expect(ListScreenText.memoryWarning(relativeExport: nil) == "In memory only · not exported")
        #expect(ListScreenText.memoryWarning(relativeExport: "") == "In memory only · not exported")
        #expect(ListScreenText.memoryWarning(relativeExport: "2 min. ago") == "In memory only · exported 2 min. ago")
    }

    @Test func addResultNamesOneAndCountsTheRest() {
        #expect(ListScreenText.addResult(submitted: ["example.org"], added: 1, skipped: []) == "Added example.org")
        #expect(ListScreenText.addResult(submitted: ["full:example.org"], added: 1, skipped: []) == "Added example.org")
        #expect(ListScreenText.addResult(submitted: ["Example.ORG."], added: 1, skipped: []) == "Added example.org")
        #expect(ListScreenText.addResult(submitted: ["a.ru", "b.ru"], added: 2, skipped: []) == "Added 2")
        #expect(ListScreenText.addResult(submitted: ["a.ru"], added: 0, skipped: []) == "1 already in the list")
        #expect(ListScreenText.addResult(submitted: ["example.org", "Example.ORG"], added: 1, skipped: []) == "Added example.org")
        #expect(ListScreenText.addResult(submitted: ["example.org", "example.org"], added: 0, skipped: []) == "1 already in the list")
        #expect(ListScreenText.addResult(submitted: ["a.ru", "b.ru", "c.ru"], added: 1, skipped: [])
                 == "Added 1 · 2 already in the list")
        #expect(ListScreenText.addResult(submitted: ["1.1.1.1"], added: 0, skipped: [ListSkip(reason: "ip", count: 1)])
                 == "1 not a domain")
        #expect(ListScreenText.addResult(
            submitted: ["a.ru", "b.ru", "1.1.1.1"],
            added: 1,
            skipped: [ListSkip(reason: "ip", count: 1)]
        ) == "Added 1 · 1 already in the list · 1 not a domain")
        #expect(ListScreenText.addResult(
            submitted: ["a.ru", "b.ru", "1.1.1.1", "not a domain"],
            added: 2,
            skipped: [ListSkip(reason: "ip", count: 1), ListSkip(reason: "invalid", count: 1)]
        ) == "Added 2 · 2 not a domain")
    }

    @Test func verdictIsInListCoveredOrAbsent() {
        let entries = ["github.com", "full:proxy.golang.org"]
        let prefix = ["2001:db8:64::/96"]
        #expect(ListScreenText.verdict(query: "api.github.com", list: "eu-route", entries: entries, prefixes: prefix)
                 == ListScreenText.Verdict.covered(text: "api.github.com goes via eu-route: covered by github.com → 2001:db8:64::/96", entry: "github.com"))
        #expect(ListScreenText.verdict(query: "github.com", list: "eu-route", entries: entries, prefixes: prefix)
                 == ListScreenText.Verdict.inList(text: "github.com is in eu-route (with subdomains) → 2001:db8:64::/96", entry: "github.com"))
        #expect(ListScreenText.verdict(query: "proxy.golang.org", list: "eu-route", entries: entries, prefixes: prefix)
                 == ListScreenText.Verdict.inList(text: "proxy.golang.org is in eu-route (this name only) → 2001:db8:64::/96", entry: "full:proxy.golang.org"))
        #expect(ListScreenText.verdict(query: "example.net", list: "eu-route", entries: entries, prefixes: prefix)
                 == ListScreenText.Verdict.absent(text: "example.net is not in eu-route", name: "example.net"))
        #expect(ListScreenText.verdict(query: "github.com", list: "eu-route", entries: ["github.com"], prefixes: ["2001:db8:64::/96", "64:ff9b::/96"])
                 == ListScreenText.Verdict.inList(text: "github.com is in eu-route (with subdomains) → 2001:db8:64::/96, 64:ff9b::/96", entry: "github.com"))
        #expect(ListScreenText.verdict(query: "github.com", list: "eu-route", entries: ["github.com"], prefixes: [])
                 == ListScreenText.Verdict.inList(text: "github.com is in eu-route (with subdomains)", entry: "github.com"))
        #expect(ListScreenText.verdict(query: "git", list: "eu-route", entries: entries, prefixes: prefix) == nil)
        #expect(ListScreenText.verdict(query: "github.", list: "eu-route", entries: entries, prefixes: prefix) == nil)
        #expect(ListScreenText.verdict(query: "яндекс.рф", list: "eu-route", entries: entries, prefixes: prefix)
                 == ListScreenText.Verdict.punycode(ListNameCheck.punycodeMessage))
    }

    @Test func undoKeepsTheStoredSpelling() {
        #expect(ListScreenText.undoEntry("example.org") == "example.org")
        #expect(ListScreenText.undoEntry("full:example.org") == "full:example.org")
        #expect(ListScreenText.removedLine("docker.io") == "Removed docker.io")
        #expect(ListScreenText.removedLine("full:docker.io") == "Removed docker.io")
    }
}

@Suite("List match")
struct ListMatchTests {
    private func snap(_ name: String, _ entries: [String], _ prefixes: [String] = ["64:ff9b::/96"]) -> ListSnapshot {
        ListSnapshot(name: name, entries: entries, prefixes: prefixes)
    }

    @Test func exactMatchesOnlyTheSameNameAndSuffixMatchesSubdomains() {
        let lists = [snap("ru", ["yandex.ru", "full:mail.ru"])]
        #expect(ListMatch.check(name: "mail.yandex.ru", lists: lists).line == "matched yandex.ru (+ subdomains) in ru → 64:ff9b::/96")
        #expect(ListMatch.check(name: "yandex.ru", lists: lists).line == "matched yandex.ru (+ subdomains) in ru → 64:ff9b::/96")
        #expect(ListMatch.check(name: "mail.ru", lists: lists).line == "matched full:mail.ru (exact only) in ru → 64:ff9b::/96")
        #expect(ListMatch.check(name: "a.mail.ru", lists: lists).line == "no list matches: ordinary DNS64")
    }

    @Test func labelBoundary() {
        let lists = [snap("ru", ["yandex.ru"])]
        #expect(ListMatch.check(name: "notyandex.ru", lists: lists).line == "no list matches: ordinary DNS64")
        #expect(ListMatch.check(name: "not.yandex.ru", lists: lists).line == "matched yandex.ru (+ subdomains) in ru → 64:ff9b::/96")
        #expect(ListMatch.check(name: "yandex.ru.evil", lists: lists).line == "no list matches: ordinary DNS64")
    }

    @Test func longestMatchWins() {
        let lists = [snap("ru", ["yandex.ru", "mail.yandex.ru"], ["2001:db8::/96"])]
        #expect(ListMatch.check(name: "a.mail.yandex.ru", lists: lists).line
                 == "matched mail.yandex.ru (+ subdomains) in ru → 2001:db8::/96")
    }

    @Test func exactWinsAtEqualLength() {
        let lists = [
            snap("suffix", ["yandex.ru"], ["64:ff9b::/96"]),
            snap("exact", ["full:yandex.ru"], ["2001:db8::/96"]),
        ]
        #expect(ListMatch.check(name: "yandex.ru", lists: lists).line == "matched full:yandex.ru (exact only) in exact → 2001:db8::/96")
        #expect(ListMatch.check(name: "mail.yandex.ru", lists: lists).line == "matched yandex.ru (+ subdomains) in suffix → 64:ff9b::/96")
    }

    @Test func caseAndTrailingDotAreNormalized() {
        let lists = [
            snap("one", ["yandex.ru"], ["64:ff9b::/96"]),
            snap("two", ["yandex.ru"], ["2001:db8::/96"]),
        ]
        #expect(ListMatch.check(name: "Yandex.RU.", lists: lists).line == "matched yandex.ru (+ subdomains) in one → 64:ff9b::/96")
        #expect(ListMatch.check(name: "  ", lists: []).line == nil)
        #expect(ListMatch.check(name: ".", lists: lists).line == nil)
    }

    @Test func nonAsciiAsksForPunycode() {
        #expect(ListMatch.check(name: "яндекс.рф", lists: []).line == ListNameCheck.punycodeMessage)
        #expect(ListMatch.check(name: "bücher.example", lists: [snap("ru", ["example"])]).line == ListNameCheck.punycodeMessage)
    }

    @Test func severalPrefixesAreListed() {
        let lists = [snap("ru", ["yandex.ru"], ["64:ff9b::/96", "2001:db8::/96"])]
        #expect(ListMatch.check(name: "yandex.ru", lists: lists).line
                 == "matched yandex.ru (+ subdomains) in ru → 64:ff9b::/96, 2001:db8::/96")
    }
}
