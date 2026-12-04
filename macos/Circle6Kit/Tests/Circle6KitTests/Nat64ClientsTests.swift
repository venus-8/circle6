import Foundation
import Testing
@testable import Circle6Kit

private func json(_ text: String) throws -> JSONValue {
    try JSONValue.parse(Data(text.utf8))
}

@Suite("Nat64Clients")
struct Nat64ClientsTests {
    @Test func nat64ClientsSampleDecodes() throws {
        let response = try Nat64ClientsResponse(json: json("""
        {"since":"2026-11-15T10:00:00Z","clients":[
          {"address":"2001:db8::1","transports":{"tcp":2,"udp":1,"icmp":1},"total":4,"last_seen":"2026-11-15T10:01:00Z","live":1,"bytes_to_ipv4":1536,"bytes_from_ipv4":2048,"refused":1}
        ],"other":{"clients":2,"transports":{"udp":3},"total":3,"live":0,"bytes_to_ipv4":0,"bytes_from_ipv4":1024,"refused":0}}
        """))
        #expect(response.since != nil)
        #expect(response.clients[0].live == 1)
        #expect(response.clients[0].bytesToIPv4 == 1536)
        #expect(response.clients[0].bytesFromIPv4 == 2048)
        #expect(response.clients[0].refused == 1)
        #expect(Nat64Bytes.text(Double(response.clients[0].bytesToIPv4 ?? 0)) == "1.5 KiB")
        #expect(Nat64Bytes.text(Double(response.clients[0].bytesFromIPv4 ?? 0)) == "2.0 KiB")
        #expect(response.other.live == 0)
        #expect(response.other.bytesFromIPv4 == 1024)
        #expect(response.transportNames == ["tcp", "udp", "icmp"])
        let udpOnly = try Nat64ClientsResponse(json: json(
            #"{"clients":[{"address":"2001:db8::2","transports":{"udp":1},"total":1}]}"#))
        #expect(udpOnly.transportNames == ["udp"])
        #expect(udpOnly.clients[0].live == nil)
    }

    @Test func missingObjectThrows() {
        #expect(throws: ModelError.self) { try Nat64ClientsResponse(json: try json("[]")) }
    }
}
