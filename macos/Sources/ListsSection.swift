import AppKit
import Circle6Kit
import SwiftUI

/// dns64 domain lists (#278, #284). The selected list's name is the section title.
/// Layout and wording follow `design/mockups/lists.html`. Strings come from `ListScreenText`.
struct ListsSection: View {
    private enum Flash: Equatable {
        case info(String)
        case removed(text: String, entry: String)
        case error(String)
    }

    let serverID: String
    let client: APIClient
    let pollSeconds: Double?
    @State private var response: ListsResponse?
    @State private var refresh = RefreshModel()
    @State private var selectedName: String?
    @State private var cache: [String: [String]] = [:]
    @State private var unsupported = false
    @State private var entriesError: String?
    @State private var busy: Set<String> = []
    @State private var flash: [String: Flash] = [:]
    @State private var filter = ""
    @State private var input = ""
    @State private var includeSubdomains = true
    @State private var exportTick = 0
    @Environment(\.theme) private var theme

    private static let subdomainsHelp = "Orange *. — the name and all its subdomains. Gray *. — this name only. Click a mark in a row to switch it."
    private static let addPlaceholder = "example.org — Enter adds; paste several lines to add them all"
    private static let searchPlaceholder = "Find in list, or check a domain"

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionToolbar(refresh: refresh, action: { Task { await load(manual: true) } })
            GeometryReader { geo in
                pane.frame(width: geo.size.width, height: geo.size.height, alignment: .topLeading)
            }
        }
        .font(theme.body)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .task(id: pollSeconds) { await pollLoop(every: pollSeconds) { await load() } }
        .onChange(of: selectedName) { _, new in
            filter = ""
            input = ""
            entriesError = nil
            guard let new else { return }
            Task { await loadEntries(new) }
        }
    }

    @ViewBuilder private var pane: some View {
        if let response {
            if response.lists.isEmpty {
                ContentUnavailableView("No lists", systemImage: "list.bullet",
                                       description: Text("No rule names a list."))
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let list = selectedList(in: response) {
                detail(list, lists: response.lists)
            }
        } else if !refresh.failed {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            Spacer()
        }
    }

    private func detail(_ list: DomainList, lists: [DomainList]) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            titleBlock(list, lists: lists)
            if unsupported {
                Text("Server does not support editing; update circle6-dns64")
                    .font(theme.callout)
                    .foregroundStyle(.secondary)
            } else if let entries = cache[list.name] {
                addPanel(list)
                if let entriesError {
                    Text(verbatim: entriesError)
                        .font(theme.callout)
                        .foregroundStyle(Color.red)
                        .textSelection(.enabled)
                }
                table(list, entries: entries)
            } else if let entriesError {
                Text(verbatim: entriesError)
                    .font(theme.callout)
                    .foregroundStyle(Color.red)
                    .textSelection(.enabled)
            } else {
                ProgressView().controlSize(.small).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }
        }
        // The mockup caps the content column (`max-width: 980px`): rows do not stretch across a wide window.
        .frame(maxWidth: 980 * theme.base / FontSetting.defaultSize, maxHeight: .infinity, alignment: .topLeading)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    private func titleBlock(_ list: DomainList, lists: [DomainList]) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 14) {
                listTitle(list, lists: lists)
                Text(verbatim: ListScreenText.countLine(suffix: list.domains, exact: list.exact))
                    .font(theme.callout)
                    .foregroundStyle(.secondary)
                Spacer(minLength: 12)
                Text(verbatim: memoryText(list.name))
                    .font(theme.callout)
                    .foregroundStyle(exported(list.name) ? Color.secondary : Color.orange)
                Button("Export…") { exportSelected() }
                    .disabled(cache[list.name]?.isEmpty != false || busy.contains(list.name))
                if busy.contains(list.name) { ProgressView().controlSize(.small) }
            }
            .controlSize(theme.controlSize)
            ForEach(Array(list.rules.enumerated()), id: \.offset) { _, rule in
                HStack(spacing: 8) {
                    Text("Answered on")
                        .foregroundStyle(.secondary)
                    Text(verbatim: rule.listener)
                        .font(theme.callout.monospaced())
                        .textSelection(.enabled)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
                    Text("AAAA synthesized into")
                        .foregroundStyle(.secondary)
                    Text(verbatim: rule.prefix)
                        .font(theme.callout.monospaced())
                        .textSelection(.enabled)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
                }
                .font(theme.callout)
            }
        }
    }

    @ViewBuilder private func listTitle(_ list: DomainList, lists: [DomainList]) -> some View {
        if lists.count > 1 {
            Menu {
                ForEach(lists) { item in
                    Button {
                        selectedName = item.name
                    } label: {
                        if item.name == list.name {
                            Label { Text(verbatim: item.name) } icon: { Image(systemName: "checkmark") }
                        } else {
                            Text(verbatim: item.name)
                        }
                    }
                }
            } label: {
                HStack(spacing: 4) {
                    Text(verbatim: list.name)
                    Image(systemName: "chevron.down")
                        .font(theme.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .font(theme.title)
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
        } else {
            Text(verbatim: list.name).font(theme.title)
        }
    }

    private func addPanel(_ list: DomainList) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(verbatim: "Add to \(list.name)")
                .font(theme.callout)
                .fontWeight(.semibold)
                .foregroundStyle(Color.accentColor)
            HStack(spacing: 10) {
                HStack(spacing: 8) {
                    Image(systemName: "plus")
                        .font(theme.headline)
                        .foregroundStyle(Color.accentColor)
                    TextField("Domain", text: $input, prompt: Text(verbatim: Self.addPlaceholder))
                        .textFieldStyle(.plain)
                        .onSubmit {
                        let name = list.name
                        let text = input
                        let subdomains = includeSubdomains
                        Task { await add(to: name, text: text, subdomains: subdomains, clearField: true) }
                    }
                    Button { includeSubdomains.toggle() } label: {
                        ScopeMark(subdomains: includeSubdomains)
                    }
                    .buttonStyle(.plain)
                    .help(includeSubdomains
                          ? "Adds the name and all its subdomains. Click: this name only."
                          : "Adds this name only. Click: the name and all its subdomains.")
                    .accessibilityLabel(includeSubdomains ? "With subdomains" : "This name only")
                }
                .padding(.leading, 10)
                .padding(.trailing, 8)
                .frame(height: 34)
                .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 7))
                .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(Color.accentColor.opacity(0.45)))
                Button("Add") {
                    let name = list.name
                    let text = input
                    let subdomains = includeSubdomains
                    Task { await add(to: name, text: text, subdomains: subdomains, clearField: true) }
                }
                    .buttonStyle(.borderedProminent)
                    .disabled(ListEditing.entriesToAdd(input, includeSubdomains: includeSubdomains).isEmpty)
            }
            .controlSize(theme.controlSize)
            flashLine(list.name)
        }
        .padding(12)
        .background(Color.accentColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.accentColor.opacity(0.35)))
        .disabled(busy.contains(list.name))
    }

    @ViewBuilder private func flashLine(_ name: String) -> some View {
        if case .info(let text) = flash[name], !text.isEmpty {
            Text(verbatim: text)
                .font(theme.callout)
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
        } else if case .removed(let text, let entry) = flash[name] {
            HStack(spacing: 10) {
                Text(verbatim: text)
                    .foregroundStyle(.secondary)
                Button("Undo") { Task { await undo(name, entry) } }
                    .buttonStyle(.borderless)
                    .foregroundStyle(Color.accentColor)
            }
            .font(theme.callout)
        } else if case .error(let text) = flash[name] {
            Text(verbatim: text)
                .font(theme.callout)
                .foregroundStyle(Color.red)
                .textSelection(.enabled)
        }
    }

    private func table(_ list: DomainList, entries: [String]) -> some View {
        let verdict = ListScreenText.verdict(query: filter, list: list.name, entries: entries, prefixes: prefixes(of: list))
        let rows = visible(entries, highlight: verdict?.highlight)
        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 12) {
                Text("Subdomains")
                    .fontWeight(.semibold)
                    .foregroundStyle(.secondary)
                    .frame(width: 84, alignment: .leading)
                    .help(Self.subdomainsHelp)
                Text("Domain")
                    .fontWeight(.semibold)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                searchField
                    .frame(width: 280)
            }
            .font(theme.callout)
            .padding(.leading, 12)
            .padding(.trailing, 6)
            .padding(.bottom, 8)
            Divider()
            if let verdict {
                verdictLine(verdict, list: list)
            }
            if entries.isEmpty, verdict == nil {
                Text("No entries")
                    .font(theme.callout)
                    .foregroundStyle(.secondary)
                    .padding(.leading, 12)
                    .padding(.top, 8)
            } else if rows.isEmpty {
                Text("No matching entries")
                    .font(theme.callout)
                    .foregroundStyle(.secondary)
                    .padding(.leading, 12)
                    .padding(.top, 8)
            } else {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(rows, id: \.self) { entry in
                            ListEntryRow(
                                entry: entry,
                                enabled: !busy.contains(list.name),
                                highlighted: verdict?.highlight.map { sameEntry(entry, $0) } ?? false,
                                onSwitch: { Task { await switchScope(list.name, entry) } },
                                onRemove: { Task { await remove(list.name, entry) } }
                            )
                            Divider()
                        }
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    private var searchField: some View {
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(.secondary)
            TextField("Search", text: $filter, prompt: Text(verbatim: Self.searchPlaceholder))
                .textFieldStyle(.plain)
            if !filter.isEmpty {
                Button { filter = "" } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Clear search")
            }
        }
        .font(theme.callout)
        .padding(.horizontal, 10)
        .frame(height: 30)
        .background(Color.gray.opacity(0.12), in: RoundedRectangle(cornerRadius: 7))
    }

    private func verdictLine(_ verdict: ListScreenText.Verdict, list: DomainList) -> some View {
        HStack(spacing: 10) {
            Text(verbatim: verdict.text)
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
            if let name = verdict.addName {
                Button("Add \(name)") {
                    let listName = list.name
                    let subdomains = includeSubdomains
                    Task { await add(to: listName, text: name, subdomains: subdomains, clearField: false) }
                }
                    .buttonStyle(.borderless)
                    .foregroundStyle(Color.accentColor)
                    .disabled(busy.contains(list.name))
            }
        }
        .font(theme.callout)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 7))
    }

    private func selectedList(in response: ListsResponse? = nil) -> DomainList? {
        let response = response ?? self.response
        guard let selectedName, let response else { return nil }
        return response.lists.first { $0.name == selectedName }
    }

    private func exported(_ name: String) -> Bool {
        _ = exportTick
        return UserDefaults.standard.double(forKey: ListExportStamp.key(serverID: serverID, list: name)) > 0
    }

    private func memoryText(_ name: String) -> String {
        _ = exportTick
        let stamp = UserDefaults.standard.double(forKey: ListExportStamp.key(serverID: serverID, list: name))
        let relative: String? = stamp > 0
            ? Date(timeIntervalSince1970: stamp).formatted(.relative(presentation: .numeric, unitsStyle: .abbreviated))
            : nil
        return ListScreenText.memoryWarning(relativeExport: relative)
    }

    private func prefixes(of list: DomainList) -> [String] {
        var prefixes: [String] = []
        for rule in list.rules where !prefixes.contains(rule.prefix) {
            prefixes.append(rule.prefix)
        }
        return prefixes
    }

    /// Substring filter of the shown domain. The verdict's row stays even when the substring misses it.
    private func visible(_ entries: [String], highlight: String?) -> [String] {
        let matched = filter.isEmpty
            ? entries
            : entries.filter { ListEditing.shown($0).domain.localizedCaseInsensitiveContains(filter) }
        guard let highlight, let row = entries.first(where: { sameEntry($0, highlight) }) else { return matched }
        if matched.contains(row) { return matched }
        var kept = Set(matched)
        kept.insert(row)
        return entries.filter { kept.contains($0) }
    }

    private func sameEntry(_ stored: String, _ match: String) -> Bool {
        if stored == match { return true }
        let a = ListEditing.shown(stored)
        let b = ListEditing.shown(match)
        return a.exact == b.exact && a.domain.compare(b.domain, options: .caseInsensitive) == .orderedSame
    }

    private func load(manual: Bool = false) async {
        let before = selectedName
        await refresh.perform(manual: manual) { response = try await client.lists() }
        guard let response else { return }
        let names = Set(response.lists.map(\.name))
        if let selectedName, names.contains(selectedName) {
            if selectedName == before {
                await loadEntries(selectedName)
            }
            return
        }
        selectedName = response.lists.first?.name
    }

    private func loadEntries(_ name: String) async {
        do {
            let entries = try await client.listEntries(name: name).entries
            cache[name] = entries
            if selectedName == name {
                unsupported = false
                entriesError = nil
            }
        } catch is CancellationError {
            return
        } catch let refusal as ListRefusal where refusal.status == 405 {
            unsupported = true
            entriesError = nil
        } catch {
            if selectedName == name { entriesError = Self.message(error) }
        }
    }

    private func add(to name: String, text: String, subdomains: Bool, clearField: Bool) async {
        guard !busy.contains(name) else { return }
        let lines = ListEditing.entriesToAdd(text, includeSubdomains: subdomains)
        guard !lines.isEmpty else { return }
        busy.insert(name)
        defer { busy.remove(name) }
        do {
            let result = try await client.addListDomains(name: name, lines: lines)
            flash[name] = .info(ListScreenText.addResult(submitted: lines, added: result.added, skipped: result.skipped))
            if clearField, selectedName == name { input = "" }
        } catch is CancellationError {
            return
        } catch {
            flash[name] = .error(Self.message(error))
        }
        await load()
    }

    private func undo(_ name: String, _ entry: String) async {
        guard !busy.contains(name) else { return }
        let line = ListScreenText.undoEntry(entry)
        busy.insert(name)
        defer { busy.remove(name) }
        do {
            let result = try await client.addListDomains(name: name, lines: [line])
            flash[name] = .info(ListScreenText.addResult(submitted: [line], added: result.added, skipped: result.skipped))
        } catch is CancellationError {
            return
        } catch {
            flash[name] = .error(Self.message(error))
        }
        await load()
    }

    private func remove(_ name: String, _ entry: String) async {
        guard !busy.contains(name) else { return }
        busy.insert(name)
        defer { busy.remove(name) }
        do {
            _ = try await client.removeListDomain(name: name, entry: entry)
            flash[name] = .removed(text: ListScreenText.removedLine(entry), entry: ListScreenText.undoEntry(entry))
        } catch is CancellationError {
            return
        } catch {
            flash[name] = .error(Self.message(error))
        }
        await load()
    }

    private func switchScope(_ name: String, _ entry: String) async {
        guard !busy.contains(name) else { return }
        busy.insert(name)
        defer { busy.remove(name) }
        do {
            try await client.switchListEntryScope(name: name, entry: entry)
            if case .error = flash[name] { flash[name] = nil }
        } catch is CancellationError {
            return
        } catch {
            flash[name] = .error(Self.message(error))
        }
        await load()
    }

    private func exportSelected() {
        guard let name = selectedName else { return }
        guard let entries = cache[name], !entries.isEmpty else {
            flash[name] = .error("Nothing to export")
            return
        }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "\(name).txt"
        panel.message = "Save “\(name)” as a plain-text list"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try ListEditing.exportText(entries).write(to: url, atomically: true, encoding: .utf8)
            UserDefaults.standard.set(Date().timeIntervalSince1970, forKey: ListExportStamp.key(serverID: serverID, list: name))
            exportTick += 1
        } catch {
            flash[name] = .error("Cannot write the file: \(error.localizedDescription)")
        }
    }

    static func message(_ error: Error) -> String {
        if let refusal = error as? ListRefusal { return refusal.localizedDescription }
        if error is CocoaError { return "Cannot read the file: \(error.localizedDescription)" }
        return AppModel.apiError(error).localizedDescription
    }
}

/// Orange `*.` is a suffix entry (the name and its subdomains). Gray `*.` is `full:` (this name only).
private struct ScopeMark: View {
    let subdomains: Bool
    @Environment(\.theme) private var theme

    var body: some View {
        Text(verbatim: "*.")
            .font(theme.callout.monospaced())
            .foregroundStyle(subdomains ? Color.white : Color.secondary)
            .frame(width: 26, height: 18)
            .background(RoundedRectangle(cornerRadius: 5).fill(subdomains ? Color.orange : Color.gray.opacity(0.28)))
    }
}

/// One entry: the scope mark, the bare domain, and a remove control that is always visible.
private struct ListEntryRow: View {
    let entry: String
    let enabled: Bool
    let highlighted: Bool
    let onSwitch: () -> Void
    let onRemove: () -> Void
    @State private var hover = false
    @Environment(\.theme) private var theme

    var body: some View {
        let shown = ListEditing.shown(entry)
        HStack(spacing: 12) {
            Button(action: onSwitch) {
                ScopeMark(subdomains: !shown.exact)
            }
            .buttonStyle(.plain)
            .disabled(!enabled)
            .help(shown.exact
                  ? "This name only. Click: the name and all its subdomains."
                  : "The name and all its subdomains. Click: this name only.")
            .accessibilityLabel(shown.exact ? "This name only" : "With subdomains")
            .frame(width: 84, alignment: .leading)

            Text(verbatim: shown.domain)
                .font(theme.body.monospaced())
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)

            Button(action: onRemove) {
                Image(systemName: "xmark")
                    .font(theme.callout)
                    .foregroundStyle(hover ? Color.red : Color.secondary)
                    .frame(width: 26, height: 26)
            }
            .buttonStyle(.plain)
            .disabled(!enabled)
            .accessibilityLabel("Remove \(shown.domain)")
            .help("Remove \(shown.domain)")
        }
        .padding(.leading, 12)
        .padding(.trailing, 6)
        .frame(minHeight: 34)
        .background(
            RoundedRectangle(cornerRadius: 6)
                .fill(highlighted ? Color.orange.opacity(0.16) : (hover ? Color.primary.opacity(0.04) : Color.clear))
        )
        .contentShape(Rectangle())
        .onHover { hover = $0 }
    }
}
