import Foundation

/// A rule a list feeds: `listener` is `[addr]:port` as sent, `prefix` the rule's /96.
public struct ListRule: Sendable, Equatable {
    public let listener: String
    public let prefix: String

    public init(listener: String, prefix: String) {
        self.listener = listener
        self.prefix = prefix
    }
}

/// One item of `GET /v1/lists` (also the reply to `DELETE`). `domains` counts suffix entries,
/// `exact` the `full:` entries; `loadedAt` is nil while the list is not loaded.
public struct DomainList: Sendable, Equatable, Identifiable {
    public let name: String
    public let domains: Int
    public let exact: Int
    public let loadedAt: Date?
    public let rules: [ListRule]

    public var id: String { name }

    public init(name: String, domains: Int, exact: Int, loadedAt: Date?, rules: [ListRule]) {
        self.name = name
        self.domains = domains
        self.exact = exact
        self.loadedAt = loadedAt
        self.rules = rules
    }

    /// An item without a `name` is not a list and is dropped by `ListsResponse`.
    init?(json: JSONValue) {
        guard json.isObject, let name = json["name"]?.stringValue else { return nil }
        self.name = name
        domains = json["domains"]?.intValue ?? 0
        exact = json["exact"]?.intValue ?? 0
        loadedAt = json["loaded_at"]?.stringValue.flatMap(ServerInfo.parseDate)
        rules = (json["rules"]?.arrayValue ?? []).compactMap { rule in
            guard let listener = rule["listener"]?.stringValue, let prefix = rule["prefix"]?.stringValue else { return nil }
            return ListRule(listener: listener, prefix: prefix)
        }
    }

    public var isLoaded: Bool { loadedAt != nil }

    /// "73,607 domains, 12 exact"; `exact` only when above 0.
    public var countsText: String {
        var text = "\(ListLoadResult.number(domains)) domains"
        if exact > 0 { text += ", \(ListLoadResult.number(exact)) exact" }
        return text
    }
}

/// `GET /v1/lists`: `{"lists":[...]}`. Unknown fields are ignored, missing counts default to 0.
public struct ListsResponse: Sendable, Equatable {
    public let lists: [DomainList]

    public init(lists: [DomainList]) {
        self.lists = lists
    }

    public init(json: JSONValue) throws {
        guard json.isObject else { throw ModelError.notAnObject("lists") }
        lists = (json["lists"]?.arrayValue ?? []).compactMap(DomainList.init(json:))
    }
}

/// One `skipped` reason and how many lines it covered.
public struct ListSkip: Sendable, Equatable {
    public let reason: String
    public let count: Int
}

/// Reply of an accepted `PUT /v1/lists/<name>`.
public struct ListLoadResult: Sendable, Equatable {
    public let name: String
    public let domains: Int
    public let exact: Int
    /// Non-zero counts only, by reason.
    public let skipped: [ListSkip]
    public let loadedAt: Date?

    public init(name: String, domains: Int, exact: Int, skipped: [ListSkip], loadedAt: Date?) {
        self.name = name
        self.domains = domains
        self.exact = exact
        self.skipped = skipped
        self.loadedAt = loadedAt
    }

    public init(json: JSONValue) throws {
        guard json.isObject else { throw ModelError.notAnObject("list load") }
        name = json["name"]?.stringValue ?? ""
        domains = json["domains"]?.intValue ?? 0
        exact = json["exact"]?.intValue ?? 0
        skipped = ListSkip.parse(json["skipped"])
        loadedAt = json["loaded_at"]?.stringValue.flatMap(ServerInfo.parseDate)
    }

    /// "12,345 domains, 3 exact · skipped: ip 2, cidr 1".
    public var summary: String {
        var text = DomainList(name: name, domains: domains, exact: exact, loadedAt: loadedAt, rules: []).countsText
        if !skipped.isEmpty { text += " · skipped: " + ListSkip.text(skipped) }
        return text
    }

    /// Grouped decimal, the same form as `countsText`. Public so the app can count rows that are not `domains` + `exact` alone.
    public static func number(_ value: Int) -> String {
        value.formatted(.number.grouping(.automatic))
    }
}

extension ListSkip {
    /// Non-zero entries of the `skipped` object in the order the server sent them.
    static func parse(_ value: JSONValue?) -> [ListSkip] {
        guard case .object(let members)? = value else { return [] }
        return members.compactMap { member in
            guard let count = member.value.intValue, count > 0 else { return nil }
            return ListSkip(reason: member.key, count: count)
        }
    }

    static func text(_ skipped: [ListSkip]) -> String {
        skipped.map { "\($0.reason) \($0.count)" }.joined(separator: ", ")
    }
}

/// `GET /v1/lists/<name>` (#273): the normalized entries, sorted by the server. Suffix entries are
/// `example.org`, exact ones `full:example.org`.
public struct ListEntries: Sendable, Equatable {
    public let name: String
    public let entries: [String]

    public init(name: String, entries: [String]) {
        self.name = name
        self.entries = entries
    }

    public init(json: JSONValue) throws {
        guard json.isObject else { throw ModelError.notAnObject("list") }
        name = json["name"]?.stringValue ?? ""
        entries = (json["entries"]?.arrayValue ?? []).compactMap(\.stringValue)
    }
}

/// Reply of an accepted `POST /v1/lists/<name>/domains`: `added` counts new entries only.
public struct ListAddResult: Sendable, Equatable {
    public let name: String
    public let domains: Int
    public let exact: Int
    public let added: Int
    /// Non-zero counts only, by reason.
    public let skipped: [ListSkip]

    public init(name: String, domains: Int, exact: Int, added: Int, skipped: [ListSkip]) {
        self.name = name
        self.domains = domains
        self.exact = exact
        self.added = added
        self.skipped = skipped
    }

    public init(json: JSONValue) throws {
        guard json.isObject else { throw ModelError.notAnObject("list add") }
        name = json["name"]?.stringValue ?? ""
        domains = json["domains"]?.intValue ?? 0
        exact = json["exact"]?.intValue ?? 0
        added = json["added"]?.intValue ?? 0
        skipped = ListSkip.parse(json["skipped"])
    }

    /// "added 3 · skipped: ip 1"; the skipped part only when non-zero.
    public var summary: String {
        var text = "added \(ListLoadResult.number(added))"
        if !skipped.isEmpty { text += " · skipped: " + ListSkip.text(skipped) }
        return text
    }
}

/// How one stored entry is shown: the bare domain, and whether it is exact.
public struct ShownEntry: Sendable, Equatable {
    public let domain: String
    public let exact: Bool

    public init(domain: String, exact: Bool) {
        self.domain = domain
        self.exact = exact
    }

    /// `+ subdomains` for a suffix entry, `exact only` for a `full:` entry.
    public var scopeText: String { exact ? "exact only" : "+ subdomains" }
}

/// Counts for the replace confirmation. `fileCount` is non-empty, non-comment lines (the server's
/// parse is the truth, so the counts say "about"). Disappear and appear are unique normalized lines.
public struct ReplacePreview: Sendable, Equatable {
    public let currentCount: Int
    public let fileCount: Int
    public let disappearing: Int
    public let appearing: Int

    public init(currentCount: Int, fileCount: Int, disappearing: Int, appearing: Int) {
        self.currentCount = currentCount
        self.fileCount = fileCount
        self.disappearing = disappearing
        self.appearing = appearing
    }

    public func prompt(fileName: String) -> String {
        "Replace \(currentCount) entries with about \(fileCount) from \(fileName)?"
    }

    public var compareLine: String {
        "About \(disappearing) will disappear and about \(appearing) will appear."
    }
}

/// UserDefaults key for the last successful export of one list on one server.
public enum ListExportStamp {
    public static let keyPrefix = "circle6.listExport."

    public static func key(serverID: String, list: String) -> String {
        keyPrefix + serverID + "." + list
    }
}

/// Pure helpers of the list editor.
public enum ListEditing {
    /// The text field split on whitespace, commas and newlines; empty pieces dropped.
    public static func splitEntries(_ text: String) -> [String] {
        text.split(whereSeparator: { $0.isWhitespace || $0 == "," }).map(String.init)
    }

    /// The export file: entries joined by "\n" plus a trailing newline (the format Replace from file accepts);
    /// empty for no entries.
    public static func exportText(_ entries: [String]) -> String {
        entries.isEmpty ? "" : entries.joined(separator: "\n") + "\n"
    }

    /// Strips a leading `full:` so the row shows the bare domain. Anything else is a suffix entry.
    public static func shown(_ entry: String) -> ShownEntry {
        let prefix = "full:"
        if entry.hasPrefix(prefix) {
            return ShownEntry(domain: String(entry.dropFirst(prefix.count)), exact: true)
        }
        return ShownEntry(domain: entry, exact: false)
    }

    /// Pieces of the add field. `includeSubdomains` false sends each piece as `full:<name>`
    /// (a piece that already starts with `full:` is left as typed).
    public static func entriesToAdd(_ text: String, includeSubdomains: Bool) -> [String] {
        let pieces = splitEntries(text)
        guard !includeSubdomains else { return pieces }
        return pieces.map { piece in
            piece.lowercased().hasPrefix("full:") ? piece : "full:\(piece)"
        }
    }

    /// The two calls that flip one entry's scope: POST the new form, then DELETE the old one.
    /// POST is first so the name is never unmatched if the delete fails.
    public static func scopeSwitch(of entry: String) -> (post: String, delete: String) {
        let shown = shown(entry)
        var domain = shown.domain.lowercased()
        if domain.hasSuffix(".") { domain.removeLast() }
        if shown.exact { return (domain, entry) }
        return ("full:\(domain)", entry)
    }

    /// `current` is the entries `GET` returned. The file is counted locally: a line whose trim is
    /// empty or starts with `#` is dropped, a leading BOM is ignored. Comparison is the trimmed,
    /// lower-cased line with one trailing dot removed — not the server's parser.
    public static func replacePreview(current: [String], file text: String) -> ReplacePreview {
        let lines = fileLines(text)
        let currentNames = Set(current.map(normalizedLine).filter { !$0.isEmpty })
        let fileNames = Set(lines.map(normalizedLine).filter { !$0.isEmpty })
        return ReplacePreview(
            currentCount: current.count,
            fileCount: lines.count,
            disappearing: currentNames.subtracting(fileNames).count,
            appearing: fileNames.subtracting(currentNames).count
        )
    }

    /// Non-empty, non-comment lines of a list file (a leading BOM stripped). Not unique.
    public static func fileLineCount(_ text: String) -> Int { fileLines(text).count }

    private static func fileLines(_ text: String) -> [String] {
        var text = text
        if text.hasPrefix("\u{FEFF}") { text.removeFirst() }
        return text.split(whereSeparator: \.isNewline).compactMap { raw in
            let line = String(raw)
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { return nil }
            return line
        }
    }

    private static func normalizedLine(_ line: String) -> String {
        var s = line.trimmingCharacters(in: .whitespaces).lowercased()
        if s.hasSuffix(".") { s.removeLast() }
        return s
    }
}

/// One loaded list as the name check sees it: entries as `GET` returned them, prefixes from its rules.
public struct ListSnapshot: Sendable, Equatable {
    public let name: String
    public let entries: [String]
    public let prefixes: [String]

    public init(name: String, entries: [String], prefixes: [String]) {
        self.name = name
        self.entries = entries
        self.prefixes = prefixes
    }
}

/// The typed name after the same trim the check uses, before any list is consulted.
public enum ListNameForm: Sendable, Equatable {
    case empty
    case punycode
    case name(String)
}

/// Result of checking one typed name against the loaded lists.
public enum ListNameCheck: Sendable, Equatable {
    case empty
    case punycode
    case match(entry: String, scope: String, list: String, prefixes: [String])
    case none

    public static let punycodeMessage = "This name must be entered as punycode."

    /// `matched <entry> (<scope>) in <list> → <prefix(es)>`, `no list matches: ordinary DNS64`,
    /// the punycode sentence, or nil when the field is empty.
    public var line: String? {
        switch self {
        case .empty: return nil
        case .punycode: return Self.punycodeMessage
        case .match(let entry, let scope, let list, let prefixes):
            let tail = prefixes.isEmpty ? "" : " → " + prefixes.joined(separator: ", ")
            return "matched \(entry) (\(scope)) in \(list)\(tail)"
        case .none:
            return "no list matches: ordinary DNS64"
        }
    }
}

/// Which loaded entry would win for a typed name. The server walks labels and, at one length,
/// prefers an exact `full:` entry; this is that rule over list entries only (no static domains).
/// Equal length and equal scope: the earlier snapshot wins. `GET /v1/lists` is sorted by name;
/// the server's remaining tie-break is config rule order, which the lists payload does not carry.
public enum ListMatch {
    public static func form(_ raw: String) -> ListNameForm {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return .empty }
        if !trimmed.unicodeScalars.allSatisfy(\.isASCII) { return .punycode }
        var name = trimmed.lowercased()
        if name.hasSuffix(".") { name.removeLast() }
        if name.isEmpty { return .empty }
        return .name(name)
    }

    public static func check(name raw: String, lists: [ListSnapshot]) -> ListNameCheck {
        switch form(raw) {
        case .empty: return .empty
        case .punycode: return .punycode
        case .name(let name): return match(name, lists: lists)
        }
    }

    private static func match(_ name: String, lists: [ListSnapshot]) -> ListNameCheck {
        struct Hit {
            var domain: String
            var exact: Bool
            var entry: String
            var scope: String
            var list: String
            var prefixes: [String]
        }
        var best: Hit?
        for list in lists {
            for raw in list.entries {
                let shown = ListEditing.shown(raw)
                var domain = shown.domain.lowercased()
                if domain.hasSuffix(".") { domain.removeLast() }
                guard hits(name: name, domain: domain, exact: shown.exact) else { continue }
                let entry = shown.exact ? "full:\(domain)" : domain
                let hit = Hit(domain: domain, exact: shown.exact, entry: entry, scope: shown.scopeText,
                              list: list.name, prefixes: list.prefixes)
                guard let current = best else { best = hit; continue }
                if hit.domain.count > current.domain.count || (hit.domain.count == current.domain.count && hit.exact && !current.exact) {
                    best = hit
                }
            }
        }
        guard let best else { return .none }
        return .match(entry: best.entry, scope: best.scope, list: best.list, prefixes: best.prefixes)
    }

    /// Suffix matches the name and every subdomain at a label boundary. `notyandex.ru` does not match `yandex.ru`.
    private static func hits(name: String, domain: String, exact: Bool) -> Bool {
        if domain.isEmpty { return false }
        if exact { return name == domain }
        return name == domain || name.hasSuffix("." + domain)
    }
}

/// Texts of the dns64 Lists screen (#284). Views render these and do not assemble them.
public enum ListScreenText {
    /// `N domains`, or `N domains · M name only` when the exact count is above 0.
    /// N is suffix entries plus exact (`full:`) entries; M is the exact count.
    public static func countLine(suffix: Int, exact: Int) -> String {
        let total = ListLoadResult.number(suffix + exact)
        guard exact > 0 else { return "\(total) domains" }
        return "\(total) domains · \(ListLoadResult.number(exact)) name only"
    }

    /// `In memory only · not exported`, or `In memory only · exported <relative>` when
    /// `relativeExport` is non-empty. The view turns a `ListExportStamp` into that phrase.
    public static func memoryWarning(relativeExport: String?) -> String {
        guard let relativeExport, !relativeExport.isEmpty else {
            return "In memory only · not exported"
        }
        return "In memory only · exported \(relativeExport)"
    }

    /// The line under the add field. Clauses join with ` · `; a zero clause is left out.
    ///
    /// `not a domain` is the sum of `skipped` counts: every skip reason is a line that is not a domain.
    /// `already` is the distinct submitted spellings (lower-cased, one trailing dot removed, `full:`
    /// kept so a suffix and an exact entry of one name stay two) minus that sum minus `added`, never below 0.
    /// One new spelling (`added == 1` and every submitted line is that spelling) reads `Added <name>`
    /// with `full:` stripped. Any other positive `added` reads `Added N`.
    public static func addResult(submitted: [String], added: Int, skipped: [ListSkip]) -> String {
        let distinct = Set(submitted.map(spelling))
        let notDomain = skipped.reduce(0) { $0 + $1.count }
        let already = max(0, distinct.count - notDomain - added)
        var parts: [String] = []
        if added == 1, distinct.count == 1, let only = distinct.first {
            parts.append("Added \(ListEditing.shown(only).domain)")
        } else if added > 0 {
            parts.append("Added \(ListLoadResult.number(added))")
        }
        if already > 0 {
            parts.append("\(ListLoadResult.number(already)) already in the list")
        }
        if notDomain > 0 {
            parts.append("\(ListLoadResult.number(notDomain)) not a domain")
        }
        return parts.joined(separator: " · ")
    }

    /// `Removed <name>`: the bare domain, `full:` stripped.
    public static func removedLine(_ entry: String) -> String {
        "Removed \(ListEditing.shown(entry).domain)"
    }

    /// The undo POST body. A suffix stays bare; an exact entry keeps `full:`.
    public static func undoEntry(_ entry: String) -> String { entry }

    /// Verdict for a search that is a full domain name, from `ListMatch.check` on one list.
    /// Nil when the trimmed form has no dot: the field then only filters rows.
    public enum Verdict: Sendable, Equatable {
        /// The typed name is itself an entry. `entry` is that row (`full:` kept).
        case inList(text: String, entry: String)
        /// A suffix entry covers the typed name. `entry` is that row.
        case covered(text: String, entry: String)
        /// Nothing in this list covers it. `name` is what Add posts before the scope mark.
        case absent(text: String, name: String)
        /// Non-ASCII full name: `ListNameCheck.punycodeMessage`.
        case punycode(String)

        public var text: String {
            switch self {
            case .inList(let text, _), .covered(let text, _), .absent(let text, _): return text
            case .punycode(let text): return text
            }
        }

        /// Row to keep visible and highlight. Nil when nothing in the list matched.
        public var highlight: String? {
            switch self {
            case .inList(_, let entry), .covered(_, let entry): return entry
            case .absent, .punycode: return nil
            }
        }

        /// Name for the verdict's Add button. Nil unless the name is absent.
        public var addName: String? {
            if case .absent(_, let name) = self { return name }
            return nil
        }
    }

    public static func verdict(query: String, list: String, entries: [String], prefixes: [String]) -> Verdict? {
        switch ListMatch.form(query) {
        case .empty:
            return nil
        case .punycode:
            let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
            guard trimmed.contains(".") else { return nil }
            return .punycode(ListNameCheck.punycodeMessage)
        case .name(let name):
            guard name.contains(".") else { return nil }
            let result = ListMatch.check(name: query, lists: [ListSnapshot(name: list, entries: entries, prefixes: prefixes)])
            return verdict(of: name, list: list, result: result)
        }
    }

    /// Lower-cased, one trailing dot removed. `full:` kept so exact and suffix stay different spellings.
    private static func spelling(_ line: String) -> String {
        let shown = ListEditing.shown(line)
        var domain = shown.domain.lowercased()
        if domain.hasSuffix(".") { domain.removeLast() }
        return shown.exact ? "full:\(domain)" : domain
    }

    private static func verdict(of name: String, list: String, result: ListNameCheck) -> Verdict? {
        switch result {
        case .empty, .punycode:
            return nil
        case .none:
            return .absent(text: "\(name) is not in \(list)", name: name)
        case .match(let entry, _, let listName, let prefixes):
            let shown = ListEditing.shown(entry)
            let tail = prefixes.isEmpty ? "" : " → " + prefixes.joined(separator: ", ")
            if name == shown.domain {
                let how = shown.exact ? "this name only" : "with subdomains"
                return .inList(text: "\(name) is in \(listName) (\(how))\(tail)", entry: entry)
            }
            return .covered(text: "\(name) goes via \(listName): covered by \(shown.domain)\(tail)", entry: entry)
        }
    }
}

/// A refused list request (404, 405, 413, 422, any other non-2xx): the server's `error`, and
/// for 422 the `skipped` counts. 401 and transport failures stay `APIError`.
public struct ListRefusal: Error, Equatable, LocalizedError, Sendable {
    public let status: Int
    public let message: String?
    public let skipped: [ListSkip]

    public var errorDescription: String? {
        var text = (message?.isEmpty == false) ? message! : "HTTP \(status)"
        if !skipped.isEmpty { text += " (skipped: " + ListSkip.text(skipped) + ")" }
        return text
    }
}

extension APIClient {
    public func lists() async throws -> ListsResponse {
        do { return try ListsResponse(json: try await fetchJSON(.lists)) } catch let e as ModelError {
            throw APIError.decoding(e.localizedDescription)
        }
    }

    /// `PUT /v1/lists/<name>` with the list text as the body (`Content-Type: text/plain`).
    public func loadList(name: String, body: Data) async throws -> ListLoadResult {
        let (data, status) = try await send(.lists, item: name, method: "PUT", body: body, contentType: "text/plain")
        guard (200..<300).contains(status) else { throw Self.refusal(status: status, body: data) }
        do { return try ListLoadResult(json: try JSONValue.parse(data)) } catch let e as ModelError {
            throw APIError.decoding(e.localizedDescription)
        } catch { throw APIError.decoding(error.localizedDescription) }
    }

    /// `DELETE /v1/lists/<name>`; returns the emptied list.
    public func clearList(name: String) async throws -> DomainList {
        let data = try await fetch(.lists, item: name, method: "DELETE")
        let json: JSONValue
        do { json = try JSONValue.parse(data) } catch { throw APIError.decoding(error.localizedDescription) }
        guard let list = DomainList(json: json) else { throw APIError.decoding("list: reply has no name") }
        return list
    }

    /// `GET /v1/lists/<name>` (#273). A server without it answers 405: `ListRefusal` with that status.
    public func listEntries(name: String) async throws -> ListEntries {
        let (data, status) = try await send(.lists, item: name)
        guard (200..<300).contains(status) else { throw Self.refusal(status: status, body: data) }
        do { return try ListEntries(json: try JSONValue.parse(data)) } catch let e as ModelError {
            throw APIError.decoding(e.localizedDescription)
        } catch { throw APIError.decoding(error.localizedDescription) }
    }

    /// `POST /v1/lists/<name>/domains`, one entry per line (`Content-Type: text/plain`).
    public func addListDomains(name: String, lines: [String]) async throws -> ListAddResult {
        let body = Data(lines.joined(separator: "\n").utf8)
        let (data, status) = try await send(.lists, item: name, more: ["domains"], method: "POST", body: body, contentType: "text/plain")
        guard (200..<300).contains(status) else { throw Self.refusal(status: status, body: data) }
        do { return try ListAddResult(json: try JSONValue.parse(data)) } catch let e as ModelError {
            throw APIError.decoding(e.localizedDescription)
        } catch { throw APIError.decoding(error.localizedDescription) }
    }

    /// Flips one entry's scope: `POST` the new form, then `DELETE` the old one.
    /// The add runs first so the name stays covered when the delete fails; that failure is thrown
    /// after the add has been accepted.
    public func switchListEntryScope(name: String, entry: String) async throws {
        let step = ListEditing.scopeSwitch(of: entry)
        _ = try await addListDomains(name: name, lines: [step.post])
        _ = try await removeListDomain(name: name, entry: step.delete)
    }

    /// `DELETE /v1/lists/<name>/domains/<entry>`; returns the list item.
    public func removeListDomain(name: String, entry: String) async throws -> DomainList {
        let (data, status) = try await send(.lists, item: name, more: ["domains", entry], method: "DELETE")
        guard (200..<300).contains(status) else { throw Self.refusal(status: status, body: data) }
        let json: JSONValue
        do { json = try JSONValue.parse(data) } catch { throw APIError.decoding(error.localizedDescription) }
        guard let list = DomainList(json: json) else { throw APIError.decoding("list: reply has no name") }
        return list
    }

    static func refusal(status: Int, body: Data) -> Error {
        if status == 401 { return APIError.tokenRejected }
        let json = try? JSONValue.parse(body)
        return ListRefusal(status: status, message: json?["error"]?.stringValue, skipped: ListSkip.parse(json?["skipped"]))
    }
}
