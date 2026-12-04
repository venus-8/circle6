import Foundation
import Testing
@testable import Circle6Kit

private func layout(_ text: String) throws -> ConfigLayout {
    ConfigLayout(try JSONValue.parse(Data(text.utf8)))
}

@Suite("ConfigLayout")
struct ConfigLayoutTests {
    @Test func scalarsGoToGeneralInServerOrder() throws {
        let l = try layout(#"{"timeout":"2s","o":{"x":1},"log_queries":false,"level":"info","gone":null}"#)
        let general = try #require(l.cards.first)
        #expect(general.title == "General")
        #expect(general.rows.map(\.key) == ["timeout", "log_queries", "level", "gone"])
        #expect(general.rows.map(\.cell) == [.text("2s"), .bool(false), .text("info"), .null])
        #expect(l.cards.map(\.title) == ["General", "o"])
    }

    @Test func noScalarsNoGeneral() throws {
        let l = try layout(#"{"o":{"x":1}}"#)
        #expect(l.cards.map(\.title) == ["o"])
    }

    @Test func objectCardFlattensNestedKeysWithDots() throws {
        let l = try layout(#"{"dns64":{"enabled":true,"net":{"prefix":"64:ff9b::/96","deep":{"n":3}},"last":"z"}}"#)
        let card = try #require(l.cards.first)
        #expect(card.title == "dns64")
        #expect(card.rows.map(\.key) == ["enabled", "net.prefix", "net.deep.n", "last"])
        #expect(card.rows[0].cell == .bool(true))
        #expect(card.rows[2].cell == .text("3"))
    }

    @Test func scalarArrayInsideCardIsJoined() throws {
        let l = try layout(#"{"o":{"names":["a","b",1],"none":[]}}"#)
        let rows = try #require(l.cards.first).rows
        #expect(rows[0].cell == .text("a, b, 1"))
        #expect(rows[1].cell == .text("[]"))
    }

    @Test func objectArrayInsideCardIsSubTable() throws {
        let l = try layout(#"{"o":{"k":1,"in":{"list":[{"a":1},{"a":2}]}}}"#)
        let card = try #require(l.cards.first)
        #expect(card.rows.map(\.key) == ["k"])
        #expect(card.tables.map(\.title) == ["in.list"])
        #expect(card.tables[0].count == 2)
    }

    @Test func arrayOfObjectsUnionsColumnsInFirstSeenOrder() throws {
        let l = try layout(#"{"up":[{"address":"a","protocol":"tls"},{"address":"b","tls_name":"n","protocol":"tcp"}]}"#)
        let t = try #require(l.tables.first)
        #expect(t.title == "up")
        #expect(t.count == 2)
        #expect(t.columns == ["address", "protocol", "tls_name"])
        #expect(t.groups == [ConfigColumnGroup(title: nil, span: 1), ConfigColumnGroup(title: nil, span: 1), ConfigColumnGroup(title: nil, span: 1)])
        #expect(t.rows[0] == [.text("a"), .text("tls"), .missing])
        #expect(t.rows[1] == [.text("b"), .text("tcp"), .text("n")])
        #expect(t.hasMissing)
    }

    @Test func nestedObjectBecomesColumnGroup() throws {
        let l = try layout(#"{"listen":[{"address":"a","dns64":{"enabled":true,"prefix":"p"}},{"address":"b","dns64":{"enabled":false,"x":{"y":1}}}]}"#)
        let t = try #require(l.tables.first)
        #expect(t.columns == ["address", "enabled", "prefix", "x.y"])
        #expect(t.groups == [ConfigColumnGroup(title: nil, span: 1), ConfigColumnGroup(title: "dns64", span: 3)])
        #expect(t.rows[0] == [.text("a"), .bool(true), .text("p"), .missing])
        #expect(t.rows[1] == [.text("b"), .bool(false), .missing, .text("1")])
    }

    @Test func stringItemFillsFirstColumnWithMissingRest() throws {
        let l = try layout(#"{"l":[{"address":"a","port":53},"[::1]:5300"]}"#)
        let t = try #require(l.tables.first)
        #expect(t.columns == ["address", "port"])
        #expect(t.rows[1] == [.text("[::1]:5300"), .missing])
    }

    @Test func missingKeyIsMissingCellAndFootnote() throws {
        let l = try layout(#"{"l":[{"a":1,"b":2},{"a":3}]}"#)
        let t = try #require(l.tables.first)
        #expect(t.rows[1] == [.text("3"), .missing])
        #expect(t.hasMissing)
        let full = try layout(#"{"l":[{"a":1},{"a":3}]}"#)
        #expect(try #require(full.tables.first).hasMissing == false)
    }

    @Test func nullValueIsNullNotMissing() throws {
        let t = try #require(try layout(#"{"l":[{"a":null}]}"#).tables.first)
        #expect(t.rows[0] == [.null])
    }

    @Test func scalarArrayIsListing() throws {
        let t = try #require(try layout(#"{"names":["x","y"]}"#).tables.first)
        #expect(t.columns == ["value"])
        #expect(t.rows == [[.text("x")], [.text("y")]])
    }

    @Test func tablesComeInServerOrderAfterCards() throws {
        let l = try layout(#"{"b":[{"k":1}],"o":{"x":1},"a":[{"k":1}]}"#)
        #expect(l.cards.map(\.title) == ["o"])
        #expect(l.tables.map(\.title) == ["b", "a"])
    }

    @Test func emptyObjectAndEmptyArray() throws {
        let l = try layout(#"{"o":{},"a":[]}"#)
        #expect(l.cards == [ConfigCard(title: "o", rows: [], tables: [])])
        let t = try #require(l.tables.first)
        #expect(t.count == 0)
        #expect(t.columns.isEmpty)
        #expect(t.rows.isEmpty)
        #expect(t.hasMissing == false)
        let empty = try layout("{}")
        #expect(empty.cards.isEmpty)
        #expect(empty.tables.isEmpty)
    }
}
