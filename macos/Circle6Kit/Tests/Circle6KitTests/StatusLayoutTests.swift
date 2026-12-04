import Foundation
import Testing
@testable import Circle6Kit

private func status(_ text: String) throws -> StatusLayout {
    try StatusLayout(try JSONValue.parse(Data(text.utf8)))
}

@Suite("StatusLayout")
struct StatusLayoutTests {
    @Test func dns64CardsKeepArrayOrderAndOptionalRTT() throws {
        let layout = try status("""
        {"uptime_s":42,"listeners":[
          {"address":"[::1]:5300","dns64":"64:ff9b::/96"},
          {"dns64":"off"},
          {"address":"[::1]:853"}
        ],"upstreams":[
          {"upstream":"tls://[2001:db8::2]:853#b","up":true,"rtt_ms":5},
          {"upstream":"udp://[2001:db8::1]:53","up":true,"rtt_ms":23},
          {"upstream":"udp://[2001:db8::3]:53","up":false}
        ],"cache":{"entries":12,"bytes":4096,"max_bytes":8388608}}
        """)
        #expect(layout.uptimeS == 42)
        #expect(layout.listeners == [
            StatusListener(address: "[::1]:5300", dns64: "64:ff9b::/96"),
            StatusListener(address: "", dns64: "off"),
            StatusListener(address: "[::1]:853", dns64: ""),
        ])
        #expect(layout.upstreams == [
            StatusUpstream(upstream: "tls://[2001:db8::2]:853#b", up: true, rttMS: 5),
            StatusUpstream(upstream: "udp://[2001:db8::1]:53", up: true, rttMS: 23),
            StatusUpstream(upstream: "udp://[2001:db8::3]:53", up: false, rttMS: nil),
        ])
        #expect(layout.cache == StatusCache(entries: 12, bytes: 4096, maxBytes: 8_388_608))
        #expect(layout.fields.isEmpty)
    }

    @Test func absentKeysAreNilAndCacheNullIsNil() throws {
        let layout = try status(#"{"uptime_s":1,"cache":null}"#)
        #expect(layout.uptimeS == 1)
        #expect(layout.listeners == nil)
        #expect(layout.upstreams == nil)
        #expect(layout.cache == nil)
        #expect(layout.fields.isEmpty)
    }

    @Test func emptyArraysArePresentAndNonBoolUpIsFalse() throws {
        let layout = try status(#"""
        {"listeners":[],"upstreams":[
          {"upstream":"u","up":"yes"},
          {"upstream":"v","up":true,"rtt_ms":0},
          {"upstream":"w"}
        ],"cache":{}}
        """#)
        #expect(layout.listeners?.isEmpty == true)
        #expect(layout.upstreams == [
            StatusUpstream(upstream: "u", up: false, rttMS: nil),
            StatusUpstream(upstream: "v", up: true, rttMS: 0),
            StatusUpstream(upstream: "w", up: false, rttMS: nil),
        ])
        #expect(layout.cache == StatusCache(entries: 0, bytes: 0, maxBytes: 0))
    }

    @Test func nat64FieldsKeepServerOrderAndSourceText() throws {
        let layout = try status(#"""
        {"uptime_s":42,"tun":"utun7","prefix":"64:ff9b::/96","mark":"0x1","route_table":100,
         "enabled":false,"extra":{"a":1},"list":[1],"gone":null}
        """#)
        #expect(layout.uptimeS == 42)
        #expect(layout.listeners == nil)
        #expect(layout.upstreams == nil)
        #expect(layout.cache == nil)
        #expect(layout.fields == [
            StatusField(key: "tun", value: "utun7"),
            StatusField(key: "prefix", value: "64:ff9b::/96"),
            StatusField(key: "mark", value: "0x1"),
            StatusField(key: "route_table", value: "100"),
            StatusField(key: "enabled", value: "false"),
            StatusField(key: "extra", value: "object"),
            StatusField(key: "list", value: "array"),
        ])
    }

    @Test func consumedKeysAreNotFields() throws {
        let layout = try status(#"""
        {"uptime_s":"nope","listeners":[],"upstreams":[],"cache":null,"tun":"utun4"}
        """#)
        #expect(layout.uptimeS == nil)
        #expect(layout.listeners?.isEmpty == true)
        #expect(layout.upstreams?.isEmpty == true)
        #expect(layout.cache == nil)
        #expect(layout.fields == [StatusField(key: "tun", value: "utun4")])
    }

    @Test func notAnObjectThrows() {
        #expect(throws: ModelError.self) { try status("[]") }
        #expect(throws: ModelError.self) { try status("1") }
    }
}
