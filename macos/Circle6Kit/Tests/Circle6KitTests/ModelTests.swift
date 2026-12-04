import Foundation
import Testing
@testable import Circle6Kit

private func json(_ text: String) throws -> JSONValue {
    try JSONValue.parse(Data(text.utf8))
}

@Suite("Models")
struct ModelTests {
    @Test func infoDecodesAndIgnoresUnknownFields() throws {
        let info = try ServerInfo(json: json("""
        {"service":"circle6-dns64","version":"0.3.0","build":"local-abc1234","commit":"abc1234","ref":"main",
         "built_at":"2026-11-14T10:00:00Z","go":"go1.27","started_at":"2026-11-14T10:05:00.123456789Z",
         "endpoints":["info","config","status","logs","metrics","top","future-thing"],"new_field":{"a":1}}
        """))
        #expect(info.service == "circle6-dns64")
        #expect(info.kind == "dns64")
        #expect(info.version == "0.3.0")
        #expect(info.startedAt != nil)
        #expect(info.serves(.metrics))
        #expect(info.endpoints.contains("future-thing"))
    }

    @Test func infoWithoutMetricsAndTopHidesThem() throws {
        let info = try ServerInfo(json: json(#"{"service":"circle6-nat64","endpoints":["info","config","status","logs"]}"#))
        #expect(info.kind == "nat64")
        #expect(info.serves(.config))
        #expect(info.serves(.logs))
        #expect(!info.serves(.metrics))
        #expect(!info.serves(.top))
    }

    @Test func infoWithMissingEndpointListServesNothing() throws {
        let info = try ServerInfo(json: json(#"{"service":"circle6-dns64"}"#))
        #expect(info.endpoints.isEmpty)
        for endpoint in Endpoint.allCases { #expect(!info.serves(endpoint)) }
        #expect(info.startedAt == nil)
    }

    @Test func infoNotAnObjectFails() throws {
        #expect(throws: ModelError.self) { try ServerInfo(json: json("[]")) }
    }

    @Test func metricsDecodeWithUnknownTypesAndFields() throws {
        let samples = try MetricSample.parseList(json("""
        {"metrics":[
          {"name":"queries","value":1200,"type":"counter"},
          {"name":"cache_hit_share","value":0.8131,"type":"ratio"},
          {"name":"cache_bytes","value":4096,"type":"gauge"},
          {"name":"mystery","value":2.5,"type":"histogram","extra":true},
          {"value":1,"type":"counter"},
          {"name":"text","value":"n/a","type":"gauge"}
        ],"other":1}
        """))
        #expect(samples.map(\.name) == ["queries", "cache_hit_share", "cache_bytes", "mystery", "text"])
        #expect(samples[0].displayValue == "1200")
        #expect(samples[1].kind == .ratio)
        #expect(samples[1].displayValue == "81.3%")
        #expect(samples[2].kind == .gauge)
        #expect(samples[3].kind == .other)
        #expect(samples[3].displayValue == "2.500")
        #expect(samples[4].displayValue == "n/a")
    }

    @Test func metricsEmptyOrMissingList() throws {
        #expect(try MetricSample.parseList(json("{}")).isEmpty)
        #expect(throws: ModelError.self) { try MetricSample.parseList(json("1")) }
    }

    @Test func topDecodesEveryList() throws {
        let top = try TopResponse(json: json("""
        {"minutes":10,"tops":[
          {"name":"domains","items":[{"key":"example.com.","count":12},{"key":"a.test.","count":3}],"other":4,"total":19},
          {"name":"synthesized","items":[],"other":0,"total":0},
          {"name":"clients","items":[{"key":"2001:db8::1","count":7,"x":1}],"other":0,"total":7},
          {"name":"newtop","items":[{"key":"k","count":1}],"other":0,"total":1}
        ],"future":true}
        """))
        #expect(top.minutes == 10)
        #expect(top.tops.map(\.name) == ["domains", "synthesized", "clients", "newtop"])
        #expect(top.tops[0].items.map(\.key) == ["example.com.", "a.test."])
        #expect(top.tops[0].other == 4)
        #expect(top.tops[0].total == 19)
        #expect(top.tops[1].items.isEmpty)
    }

    @Test func topMissingFieldsDefault() throws {
        let top = try TopResponse(json: json(#"{"tops":[{"name":"domains"}]}"#))
        #expect(top.minutes == nil)
        #expect(top.tops == [TopList(name: "domains", items: [], other: 0, total: 0)])
        #expect(try TopResponse(json: json("{}")).tops.isEmpty)
    }

    @Test func clientsDecodesLeniently() throws {
        let r = try ClientsResponse(json: json("""
        {"since":"2026-11-15T10:00:00Z","future":1,"clients":[
          {"address":"2001:db8::1","transports":{"tcp":1,"udp":2,"dot":4},"ddr":1,"total":7,"last_seen":"2026-11-15T10:01:00Z","x":true},
          {"address":"2001:db8::2","transports":{"doh":3},"ddr":0,"total":3,"last_seen":"bad"},
          {"transports":{"udp":1}}
        ],"other":{"clients":5,"transports":{"udp":9,"quic":1},"ddr":2,"total":10}}
        """))
        #expect(r.since != nil)
        #expect(r.clients.map(\.address) == ["2001:db8::1", "2001:db8::2"])
        #expect(r.clients[0].transports.map(\.name) == ["tcp", "udp", "dot"])
        #expect(r.clients[0].count(for: "udp") == 2)
        #expect(r.clients[0].count(for: "doh") == 0)
        #expect(r.clients[0].ddr == 1)
        #expect(r.clients[0].total == 7)
        #expect(r.clients[0].lastSeen != nil)
        #expect(r.clients[1].lastSeen == nil)
        #expect(r.other == ClientsOther(clients: 5, transports: [TransportCount(name: "udp", count: 9), TransportCount(name: "quic", count: 1)], ddr: 2, total: 10))
        #expect(r.transportNames == ["udp", "tcp", "dot", "doh", "quic"])
    }

    @Test func clientsMissingFieldsDefault() throws {
        let r = try ClientsResponse(json: json("{}"))
        #expect(r.since == nil)
        #expect(r.clients.isEmpty)
        #expect(r.other == ClientsOther(clients: 0, transports: [], ddr: 0, total: 0))
        #expect(r.transportNames.isEmpty)
        #expect(throws: ModelError.self) { try ClientsResponse(json: json("[]")) }
    }

    /// dns64 sample from api-endpoints-dns64.md. Counts stay integers.
    @Test func dns64TopSampleDecodesAsBefore() throws {
        let top = try TopResponse(json: json("""
        {"minutes":10,"tops":[{"name":"domains","items":[{"key":"example.com.","count":7}],"other":0,"total":7},{"name":"synthesized","items":[],"other":0,"total":0},{"name":"clients","items":[{"key":"2001:db8::1","count":7}],"other":0,"total":7}]}
        """))
        #expect(top.minutes == 10)
        #expect(top.tops.map(\.name) == ["domains", "synthesized", "clients"])
        #expect(top.tops[0].countText(7) == "7")
        #expect(top.tops[0].items == [TopItem(key: "example.com.", count: 7)])
        #expect(top.tops[2].items == [TopItem(key: "2001:db8::1", count: 7)])
    }

    /// dns64 sample from api-endpoints-dns64.md. ddr and transport order stay.
    @Test func dns64ClientsSampleDecodesAsBefore() throws {
        let r = try ClientsResponse(json: json("""
        {"since":"2026-11-15T10:00:00Z","clients":[{"address":"2001:db8::1","transports":{"tcp":1,"udp":2},"ddr":1,"total":3,"last_seen":"2026-11-15T10:01:00Z"}],"other":{"clients":0,"transports":{},"ddr":0,"total":0}}
        """))
        #expect(r.since != nil)
        #expect(r.clients[0].ddr == 1)
        #expect(r.clients[0].total == 3)
        #expect(r.clients[0].transports.map(\.name) == ["tcp", "udp"])
        #expect(r.transportNames == ["udp", "tcp"])
        #expect(r.other == ClientsOther(clients: 0, transports: [], ddr: 0, total: 0))
    }

    @Test func topQueryClamps() {
        #expect(TopQuery().minutes == 10)
        #expect(TopQuery().n == 10)
        #expect(TopQuery(minutes: 0, n: 0) == TopQuery(minutes: 1, n: 1))
        #expect(TopQuery(minutes: -5, n: -5).minutes == 1)
        #expect(TopQuery(minutes: 61, n: 101) == TopQuery(minutes: 60, n: 100))
        #expect(TopQuery(minutes: 60, n: 100).queryItems.map(\.value) == ["60", "100"])
        #expect(TopQuery(minutes: 25, n: 40).queryItems.map(\.name) == ["minutes", "n"])
    }
}
