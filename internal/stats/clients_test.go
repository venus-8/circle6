package stats

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

var clientsT0 = time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)

func transportsString(ts []TransportCount) string {
	var s string
	for _, t := range ts {
		s += fmt.Sprintf("%s=%d,", t.Name, t.Count)
	}
	return s
}

func TestClientTableTransportCounts(t *testing.T) {
	now := clientsT0
	tab := NewClientTable(func() time.Time { return now })
	a, b := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	tab.Record(a, TransportUDP, "x.test.")
	tab.Record(a, TransportUDP, "x.test.")
	now = now.Add(5 * time.Second)
	tab.Record(a, TransportTCP, "x.test.")
	tab.Record(b, TransportDoT, "x.test.")
	tab.Record(netip.Addr{}, TransportUDP, "x.test.") // invalid client adds nothing
	s := tab.Snapshot()
	if !s.Since.Equal(clientsT0) {
		t.Errorf("since = %v", s.Since)
	}
	if len(s.Clients) != 2 || s.Clients[0].Address != "2001:db8::1" || s.Clients[1].Address != "2001:db8::2" {
		t.Fatalf("clients = %+v", s.Clients)
	}
	if got, want := transportsString(s.Clients[0].Transports), "tcp=1,udp=2,"; got != want || s.Clients[0].Total != 3 {
		t.Errorf("a = %q total %d, want %q total 3 (sorted by name)", got, s.Clients[0].Total, want)
	}
	if !s.Clients[0].LastSeen.Equal(clientsT0.Add(5 * time.Second)) {
		t.Errorf("a last_seen = %v", s.Clients[0].LastSeen)
	}
	if got, want := transportsString(s.Clients[1].Transports), "dot=1,"; got != want {
		t.Errorf("b = %q, want %q (open key set)", got, want)
	}
	if s.Other.Total != 0 || s.Other.Clients != 0 {
		t.Errorf("other = %+v", s.Other)
	}
}

func TestClientTableDDRMatch(t *testing.T) {
	tab := NewClientTable(time.Now)
	a := netip.MustParseAddr("2001:db8::1")
	for _, q := range []string{"_dns.resolver.arpa.", "_DNS.Resolver.ARPA.", "_dns.resolver.arpa", "x._dns.resolver.arpa.", "resolver.arpa.", "example.test."} {
		tab.Record(a, TransportUDP, q)
	}
	s := tab.Snapshot()
	if s.Clients[0].DDR != 2 || s.Clients[0].Total != 6 {
		t.Errorf("ddr = %d total = %d, want 2 (exact name, any case) and 6", s.Clients[0].DDR, s.Clients[0].Total)
	}
}

func TestClientTableCapGoesToOther(t *testing.T) {
	tab := NewClientTable(time.Now)
	addr := func(i int) netip.Addr {
		return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 12: byte(i >> 24), 13: byte(i >> 16), 14: byte(i >> 8), 15: byte(i)})
	}
	for i := 0; i < ClientCap; i++ {
		tab.Record(addr(i), TransportUDP, "x.test.")
	}
	extra := addr(ClientCap + 1)
	tab.Record(extra, TransportUDP, "x.test.")
	tab.Record(extra, TransportTCP, "_dns.resolver.arpa.")
	tab.Record(addr(ClientCap+2), TransportUDP, "x.test.")
	tab.Record(addr(0), TransportUDP, "x.test.") // existing client keeps counting in its row
	s := tab.Snapshot()
	if len(s.Clients) != ClientCap {
		t.Fatalf("rows = %d, want %d", len(s.Clients), ClientCap)
	}
	if s.Clients[0].Total != 2 || s.Clients[0].Address != addr(0).String() {
		t.Errorf("first = %+v", s.Clients[0])
	}
	if s.Other.Clients != 2 || s.Other.Total != 3 || s.Other.DDR != 1 {
		t.Errorf("other = %+v, want clients 2 total 3 ddr 1", s.Other)
	}
	if got, want := transportsString(s.Other.Transports), "tcp=1,udp=2,"; got != want {
		t.Errorf("other transports = %q, want %q", got, want)
	}
}

func TestClientTableSortAndNeverNil(t *testing.T) {
	tab := NewClientTable(time.Now)
	if s := tab.Snapshot(); s.Clients == nil || len(s.Clients) != 0 {
		t.Errorf("empty clients = %#v, want non-nil empty", s.Clients)
	}
	for _, c := range []struct {
		addr string
		n    int
	}{{"2001:db8::3", 1}, {"2001:db8::2", 3}, {"2001:db8::1", 3}, {"2001:db8::4", 2}} {
		for i := 0; i < c.n; i++ {
			tab.Record(netip.MustParseAddr(c.addr), TransportUDP, "x.test.")
		}
	}
	var got []string
	for _, e := range tab.Snapshot().Clients {
		got = append(got, e.Address)
	}
	want := []string{"2001:db8::1", "2001:db8::2", "2001:db8::4", "2001:db8::3"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("order = %v, want %v (total desc, address asc)", got, want)
	}
}

func TestCountersRecordFeedsClientsOnlyWhenEnabled(t *testing.T) {
	a := netip.MustParseAddr("2001:db8::1")
	c := New()
	c.Record(a, TransportTCP, "x.test.", "", false, AAAANone)
	if c.Clients() != nil {
		t.Fatal("clients table exists without EnableClients")
	}
	c.EnableClients()
	c.Record(a, TransportTCP, "_dns.resolver.arpa.", "", false, AAAANone)
	s := c.Clients().Snapshot()
	if len(s.Clients) != 1 || s.Clients[0].Total != 1 || s.Clients[0].DDR != 1 || transportsString(s.Clients[0].Transports) != "tcp=1," {
		t.Errorf("clients = %+v", s.Clients)
	}
	if c.Totals().Queries != 2 {
		t.Errorf("queries = %d, want 2", c.Totals().Queries)
	}
}
