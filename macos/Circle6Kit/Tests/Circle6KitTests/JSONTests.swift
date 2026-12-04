import Foundation
import Testing
@testable import Circle6Kit

private func parse(_ text: String) throws -> JSONValue {
    try JSONValue.parse(Data(text.utf8))
}

@Suite("JSON")
struct JSONTests {
    @Test func everyKind() throws {
        let value = try parse(#"{"o":{"x":1},"a":[1,"two",null],"s":"hi","n":-1.5e3,"t":true,"f":false,"z":null}"#)
        let roots = JSONNode.roots(of: value)
        #expect(roots.map(\.label) == ["o", "a", "s", "n", "t", "f", "z"])
        #expect(roots.map(\.kind) == [.object, .array, .string, .number, .bool, .bool, .null])
        #expect(roots[2].text == "hi")
        #expect(roots[3].text == "-1.5e3")
        #expect(roots[4].text == "true")
        #expect(roots[5].text == "false")
        #expect(roots[6].text == "null")
        #expect(roots[0].children?.first?.label == "x")
        #expect(roots[0].summary == "{1 key}")
        #expect(roots[1].summary == "[3 items]")
        #expect(roots[2].children == nil)
    }

    @Test func keysKeepServerOrder() throws {
        let value = try parse(#"{"zeta":1,"alpha":2,"mid":3}"#)
        #expect(JSONNode.roots(of: value).map(\.label) == ["zeta", "alpha", "mid"])
    }

    @Test func nestedArraysAndStablePaths() throws {
        let value = try parse(#"{"l":[[1,2],[{"k":"v"}]]}"#)
        let l = try #require(JSONNode.roots(of: value).first)
        #expect(l.id == "/l")
        #expect(l.children?.map(\.label) == ["[0]", "[1]"])
        let inner = try #require(l.children?[1].children?.first)
        #expect(inner.kind == .object)
        #expect(inner.children?.first?.id == "/l/1/0/k")
        #expect(inner.children?.first?.text == "v")
        let ids = allIDs(JSONNode.roots(of: value))
        #expect(Set(ids).count == ids.count)
    }

    @Test func emptyContainersAndBareScalar() throws {
        let roots = JSONNode.roots(of: try parse(#"{"o":{},"a":[]}"#))
        #expect(roots[0].children == [])
        #expect(roots[1].children == [])
        #expect(roots[1].summary == "[0 items]")
        let bare = JSONNode.roots(of: try parse("42"))
        #expect(bare.count == 1)
        #expect(bare[0].text == "42")
        #expect(JSONNode.roots(of: try parse("{}")).isEmpty)
    }

    @Test func repeatedKeysGetDistinctIDs() throws {
        let ids = allIDs(JSONNode.roots(of: try parse(#"{"k":1,"k":2}"#)))
        #expect(Set(ids).count == 2)
    }

    @Test func stringEscapesAndUnicode() throws {
        let value = try parse(#"{"s":"a\"b\\c\/d\n\té😀 A"}"#)
        #expect(value["s"]?.stringValue == "a\"b\\c/d\n\t\u{e9}\u{1F600} A")
    }

    @Test func numbersKeepSourceText() throws {
        let value = try parse(#"{"i":10,"d":0.10,"big":12345678901234567890}"#)
        #expect(value["i"] == .number("10"))
        #expect(value["d"] == .number("0.10"))
        #expect(value["i"]?.intValue == 10)
        #expect(value["d"]?.doubleValue == 0.1)
        #expect(value["big"]?.intValue == nil)
    }

    @Test func invalidDocumentsThrow() {
        for bad in ["", "{", "[1,]", #"{"a":}"#, #"{"a" 1}"#, "tru", "01x", #""unterminated"#, "{} extra", #""\ud800""#, #"{"a":1,}"#] {
            #expect(throws: JSONParseError.self, "\(bad)") { try parse(bad) }
        }
    }

    @Test func deepNestingIsRejectedNotCrashed() {
        let deep = String(repeating: "[", count: 1000) + String(repeating: "]", count: 1000)
        #expect(throws: JSONParseError.self) { try parse(deep) }
    }

    private func allIDs(_ nodes: [JSONNode]) -> [String] {
        nodes.flatMap { [$0.id] + allIDs($0.children ?? []) }
    }
}
