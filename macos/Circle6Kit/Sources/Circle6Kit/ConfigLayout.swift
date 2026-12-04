import Foundation

/// One value cell of the config view.
public enum ConfigCell: Sendable, Equatable {
    case text(String)
    case bool(Bool)
    case null
    /// The key is absent in this table row.
    case missing
}

public struct ConfigRow: Sendable, Equatable {
    public let key: String
    public let cell: ConfigCell
}

/// A run of adjacent columns under one header; `title` nil for plain columns.
public struct ConfigColumnGroup: Sendable, Equatable {
    public let title: String?
    public let span: Int
}

public struct ConfigTable: Sendable, Equatable {
    public let title: String
    public let count: Int
    /// Sub-column headers, one per data column (dotted when flattened).
    public let columns: [String]
    public let groups: [ConfigColumnGroup]
    /// `rows[i][j]`: item `i`, data column `j`; the `#` column is `i + 1`.
    public let rows: [[ConfigCell]]
    /// True when any cell is `.missing` (the view prints the footnote).
    public var hasMissing: Bool { rows.contains { $0.contains(.missing) } }
}

public struct ConfigCard: Sendable, Equatable {
    public let title: String
    public let rows: [ConfigRow]
    /// Arrays of objects inside the card, shown under a sub-header.
    public let tables: [ConfigTable]
}

/// The effective config as cards and tables; generic, no key is named here.
public struct ConfigLayout: Sendable, Equatable {
    /// "General" first (when there are top-level scalars), then one card per top-level object.
    public let cards: [ConfigCard]
    /// One table per top-level array, in server order.
    public let tables: [ConfigTable]

    public static let generalTitle = "General"
    public static let scalarColumn = "value"

    public init(_ root: JSONValue) {
        let members: [JSONMember]
        switch root {
        case .object(let m): members = m
        default: members = [JSONMember(key: Self.scalarColumn, value: root)]
        }
        var general: [ConfigRow] = []
        var objects: [ConfigCard] = []
        var arrays: [ConfigTable] = []
        for member in members {
            switch member.value {
            case .object(let inner):
                objects.append(Self.card(title: member.key, members: inner))
            case .array(let items):
                arrays.append(Self.table(title: member.key, items: items))
            default:
                general.append(ConfigRow(key: member.key, cell: Self.cell(member.value)))
            }
        }
        var cards = objects
        if !general.isEmpty { cards.insert(ConfigCard(title: Self.generalTitle, rows: general, tables: []), at: 0) }
        self.cards = cards
        self.tables = arrays
    }

    static func cell(_ value: JSONValue) -> ConfigCell {
        switch value {
        case .string(let s): return .text(s)
        case .number(let n): return .text(n)
        case .bool(let b): return .bool(b)
        case .null: return .null
        case .array(let items): return .text(joined(items))
        case .object(let m): return .text("{\(m.count) \(m.count == 1 ? "key" : "keys")}")
        }
    }

    private static func joined(_ items: [JSONValue]) -> String {
        if items.isEmpty { return "[]" }
        return items.map { item -> String in
            switch cell(item) {
            case .text(let s): return s
            case .bool(let b): return b ? "true" : "false"
            default: return "null"
            }
        }.joined(separator: ", ")
    }

    private static func isScalar(_ v: JSONValue) -> Bool {
        switch v {
        case .object, .array: return false
        default: return true
        }
    }

    private static func card(title: String, members: [JSONMember]) -> ConfigCard {
        var rows: [ConfigRow] = []
        var tables: [ConfigTable] = []
        flatten(prefix: "", members: members, rows: &rows, tables: &tables)
        return ConfigCard(title: title, rows: rows, tables: tables)
    }

    private static func flatten(prefix: String, members: [JSONMember], rows: inout [ConfigRow], tables: inout [ConfigTable]) {
        for member in members {
            let key = prefix + member.key
            switch member.value {
            case .object(let inner):
                flatten(prefix: key + ".", members: inner, rows: &rows, tables: &tables)
            case .array(let items) where items.contains(where: { !isScalar($0) }):
                tables.append(table(title: key, items: items))
            default:
                rows.append(ConfigRow(key: key, cell: cell(member.value)))
            }
        }
    }

    /// Leaves of an object, flattened: (top key, sub path or nil for a scalar member, value).
    private static func leaves(of members: [JSONMember]) -> [(top: String, sub: String?, value: JSONValue)] {
        var out: [(String, String?, JSONValue)] = []
        func walk(_ top: String, _ path: String?, _ value: JSONValue) {
            if case .object(let inner) = value {
                for m in inner { walk(top, path.map { $0 + "." + m.key } ?? m.key, m.value) }
            } else {
                out.append((top, path, value))
            }
        }
        for m in members { walk(m.key, nil, m.value) }
        return out
    }

    static func table(title: String, items: [JSONValue]) -> ConfigTable {
        struct Column { var top: String; var sub: String? }
        var tops: [String] = []
        var subs: [String: [String?]] = [:]
        var itemLeaves: [[(top: String, sub: String?, value: JSONValue)]] = []
        var hasScalarItem = false
        for item in items {
            guard case .object(let members) = item else {
                hasScalarItem = true
                itemLeaves.append([])
                continue
            }
            let l = leaves(of: members)
            itemLeaves.append(l)
            for leaf in l {
                if subs[leaf.top] == nil { tops.append(leaf.top); subs[leaf.top] = [] }
                if !subs[leaf.top]!.contains(leaf.sub) { subs[leaf.top]!.append(leaf.sub) }
            }
        }
        var columns: [Column] = []
        var headers: [String] = []
        var groups: [ConfigColumnGroup] = []
        for top in tops {
            let list = subs[top] ?? []
            let grouped = list.contains { $0 != nil }
            for sub in list {
                columns.append(Column(top: top, sub: sub))
                headers.append(sub ?? (grouped ? Self.scalarColumn : top))
            }
            groups.append(ConfigColumnGroup(title: grouped ? top : nil, span: list.count))
        }
        if columns.isEmpty && hasScalarItem {
            columns.append(Column(top: Self.scalarColumn, sub: nil))
            headers.append(Self.scalarColumn)
            groups.append(ConfigColumnGroup(title: nil, span: 1))
        }
        var rows: [[ConfigCell]] = []
        for (i, item) in items.enumerated() {
            var row = [ConfigCell](repeating: .missing, count: columns.count)
            if case .object = item {
                for leaf in itemLeaves[i] {
                    if let j = columns.firstIndex(where: { $0.top == leaf.top && $0.sub == leaf.sub }) {
                        row[j] = cell(leaf.value)
                    }
                }
            } else if !row.isEmpty {
                row[0] = cell(item)
            }
            rows.append(row)
        }
        return ConfigTable(title: title, count: items.count, columns: headers, groups: groups, rows: rows)
    }
}
