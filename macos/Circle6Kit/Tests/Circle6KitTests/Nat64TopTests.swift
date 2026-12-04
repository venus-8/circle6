import Foundation
import Testing
@testable import Circle6Kit

private func json(_ text: String) throws -> JSONValue {
    try JSONValue.parse(Data(text.utf8))
}

@Suite("Nat64Top")
struct Nat64TopTests {
    @Test func nat64TopSampleDecodesBytes() throws {
        let top = try Nat64TopResponse(json: json("""
        {"minutes":10,"tops":[
          {"name":"destinations","items":[{"key":"192.0.2.1","count":4}],"other":1,"total":5},
          {"name":"ports","items":[{"key":"tcp/443","count":3},{"key":"udp/53","count":1}],"other":0,"total":4},
          {"name":"clients","items":[{"key":"2001:db8::1","count":4}],"other":0,"total":4},
          {"name":"bytes_destinations","items":[{"key":"192.0.2.1","count":1536}],"other":512,"total":2048}
        ]}
        """))
        #expect(top.tops.map(\.name) == ["destinations", "ports", "clients", "bytes_destinations"])
        #expect(top.tops[0].countsAreBytes == false)
        #expect(top.tops[0].countText(top.tops[0].total) == "5")
        #expect(top.tops[0].otherDisplayed == 1)
        #expect(top.tops[1].items.map(\.key) == ["tcp/443", "udp/53"])
        let bytes = top.tops[3]
        #expect(bytes.countsAreBytes)
        #expect(bytes.countText(1536) == "1.5 KiB")
        #expect(bytes.countText(bytes.otherDisplayed) == "512 B")
        #expect(bytes.countText(bytes.total) == "2.0 KiB")
    }

    @Test func otherIsTotalMinusShownAndNeverNegative() throws {
        let top = try Nat64TopResponse(json: json(
            #"{"tops":[{"name":"clients","items":[{"key":"a","count":4},{"key":"b","count":3}],"other":99,"total":10}]}"#))
        #expect(top.tops[0].other == 99)
        #expect(top.tops[0].otherDisplayed == 3)
        #expect(Nat64OtherRow.remainder(total: 5, shown: [4, 3]) == 0)
    }

    @Test func topQueryClamps() {
        #expect(Nat64TopQuery().minutes == 10)
        #expect(Nat64TopQuery().n == 10)
        #expect(Nat64TopQuery(minutes: 0, n: 0) == Nat64TopQuery(minutes: 1, n: 1))
        #expect(Nat64TopQuery(minutes: 61, n: 101) == Nat64TopQuery(minutes: 60, n: 100))
        #expect(Nat64TopQuery(minutes: 60, n: 100).queryItems.map(\.value) == ["60", "100"])
    }
}
