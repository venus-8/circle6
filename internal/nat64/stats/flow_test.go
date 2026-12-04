package stats

import (
	"fmt"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/venus-8/circle6/internal/testnet"
)

func TestMain(m *testing.M) { testnet.Main(m) }

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newClock() *fakeClock { return &fakeClock{t: time.Unix(1_800_000_000, 0)} }

func keys(items []TopItem) []string {
	out := []string{}
	for _, it := range items {
		out = append(out, fmt.Sprintf("%s=%d", it.Key, it.Count))
	}
	return out
}

func TestFlowTopFourNames(t *testing.T) {
	clk := newClock()
	top := NewFlowTop(clk.now)
	top.Add(TopDestinations, "192.0.2.1", 2)
	top.Add(TopPorts, "tcp/443", 2)
	top.Add(TopClients, "2001:db8::1", 2)
	top.Add(TopBytesDestinations, "192.0.2.1", 30)
	top.Add(TopBytesDestinations, "192.0.2.10", 0) // n <= 0 adds nothing
	top.Add("domains", "example.com.", 5)          // not a name of this ring
	res := top.Query(10, 10)
	if len(res) != 4 || res[0].Name != TopDestinations || res[1].Name != TopPorts || res[2].Name != TopClients || res[3].Name != TopBytesDestinations {
		t.Fatalf("names = %+v", res)
	}
	if !reflect.DeepEqual(keys(res[0].Items), []string{"192.0.2.1=2"}) || res[0].Total != 2 {
		t.Errorf("destinations = %+v", res[0])
	}
	if !reflect.DeepEqual(keys(res[3].Items), []string{"192.0.2.1=30"}) || res[3].Total != 30 || res[3].Other != 0 {
		t.Errorf("bytes = %+v", res[3])
	}
	if res[0].Total != 2 {
		t.Errorf("an unknown name or a zero add changed destinations: %+v", res[0])
	}
}

func TestFailureSnapshotOutlivesWindow(t *testing.T) {
	clk := newClock()
	e := NewErrors(clk.now)
	e.NoteFailure(KindDialTimeout, "192.0.2.1:443", "2001:db8::1")
	e.NoteFailure(KindDialTimeout, "192.0.2.1:443", "2001:db8::1")
	e.NoteFailure(KindCapDropped, "192.0.2.10", "2001:db8::2")
	e.NoteFailure("nxdomain", "192.0.2.1:443", "2001:db8::1") // unknown
	e.NoteFailure(KindDialOther, "", "2001:db8::1")           // empty destination: total only
	s := e.FailureSnapshot()
	if s.FailedTotal != 4 {
		t.Fatalf("failed_total = %d, want 4", s.FailedTotal)
	}
	wantTypes := []string{"dial_timeout=2", "cap_dropped=1", "dial_other=1"}
	got := []string{}
	for _, ty := range s.Types {
		got = append(got, fmt.Sprintf("%s=%d", ty.Type, ty.Count))
	}
	if !reflect.DeepEqual(got, wantTypes) {
		t.Errorf("types = %v, want %v", got, wantTypes)
	}
	if s.DestinationsTotal != 4 || s.DestinationsOther != 0 || !reflect.DeepEqual(keys(s.Destinations), []string{"192.0.2.1:443=2", "192.0.2.10=1"}) {
		t.Errorf("destinations = %+v total %d other %d", s.Destinations, s.DestinationsTotal, s.DestinationsOther)
	}
	if s.ClientsTotal != 4 || !reflect.DeepEqual(keys(s.Clients), []string{"2001:db8::1=3", "2001:db8::2=1"}) {
		t.Errorf("clients = %+v total %d", s.Clients, s.ClientsTotal)
	}
	clk.advance(5 * time.Minute)
	s = e.FailureSnapshot()
	if s.FailedTotal != 4 || len(s.Types) != 0 || s.DestinationsTotal != 0 || s.ClientsTotal != 0 {
		t.Fatalf("window moved but snapshot = %+v", s)
	}
}

func transportsString(ts []TransportCount) string {
	var s string
	for _, t := range ts {
		s += fmt.Sprintf("%s=%d,", t.Name, t.Count)
	}
	return s
}

func TestClientFlowRow(t *testing.T) {
	now := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	tab := NewClientTable(func() time.Time { return now })
	a := netip.MustParseAddr("2001:db8::1")
	b := netip.MustParseAddr("2001:db8::2")
	tab.RecordFlow(a, TransportTCP)
	tab.RecordFlow(a, "icmp")
	tab.RecordFlow(b, TransportUDP)
	tab.EndFlow(a, 10, 4)
	tab.EndFlow(a, -1, 3)                                 // negative counts as zero
	tab.EndFlow(netip.MustParseAddr("2001:db8::9"), 5, 5) // never recorded
	tab.NoteRefused(a)
	tab.NoteRefused(netip.Addr{})
	s := tab.Snapshot()
	if len(s.Clients) != 2 || s.Clients[0].Address != a.String() {
		t.Fatalf("clients = %+v", s.Clients)
	}
	row := s.Clients[0]
	if row.Total != 2 || row.Live != 0 || row.BytesTo != 10 || row.BytesFrom != 7 || row.Refused != 1 {
		t.Errorf("a = %+v", row)
	}
	if transportsString(row.Transports) != "icmp=1,tcp=1," {
		t.Errorf("a transports = %s", transportsString(row.Transports))
	}
	if s.Clients[1].Total != 1 || s.Clients[1].Live != 1 || s.Clients[1].Refused != 0 {
		t.Errorf("b = %+v", s.Clients[1])
	}
	// A refusal does not increment total, so a refusal-only row sorts after admitted clients.
	tab.NoteRefused(netip.MustParseAddr("2001:db8::3"))
	s = tab.Snapshot()
	last := s.Clients[len(s.Clients)-1]
	if last.Address != "2001:db8::3" || last.Total != 0 || last.Refused != 1 || len(last.Transports) != 0 {
		t.Errorf("refusal-only row = %+v", last)
	}
}
