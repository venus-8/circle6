package stats

import (
	"fmt"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"
)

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

var cli = netip.MustParseAddr("2001:db8::1")

func keys(items []TopItem) []string {
	out := []string{}
	for _, it := range items {
		out = append(out, fmt.Sprintf("%s=%d", it.Key, it.Count))
	}
	return out
}

func TestTopCountsLandInRightMinute(t *testing.T) {
	clk := newClock()
	top := NewTop(clk.now)
	top.Record("A.test.", cli, false)
	clk.advance(time.Minute)
	top.Record("b.test.", cli, false)
	top.Record("B.TEST.", cli, true)
	one := top.Query(1, 10)
	if got, want := keys(one[0].Items), []string{"b.test.=2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("window 1 domains = %v, want %v (lowercased, current minute only)", got, want)
	}
	if one[0].Total != 2 || one[1].Total != 1 || one[2].Total != 2 {
		t.Errorf("window 1 totals = %d/%d/%d, want 2/1/2", one[0].Total, one[1].Total, one[2].Total)
	}
	if got, want := keys(one[1].Items), []string{"b.test.=1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("synthesized = %v, want %v", got, want)
	}
	if got, want := keys(one[2].Items), []string{"2001:db8::1=2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("clients = %v, want %v", got, want)
	}
	two := top.Query(2, 10)
	if got, want := keys(two[0].Items), []string{"b.test.=2", "a.test.=1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("window 2 domains = %v, want %v", got, want)
	}
	if two[0].Name != TopDomains || two[1].Name != TopSynthesized || two[2].Name != TopClients {
		t.Errorf("names = %s/%s/%s", two[0].Name, two[1].Name, two[2].Name)
	}
}

func TestTopMinuteSixtyOneAgoIsGone(t *testing.T) {
	clk := newClock()
	top := NewTop(clk.now)
	top.Record("old.test.", cli, false)
	clk.advance(59 * time.Minute)
	if got := top.Query(60, 10)[0].Total; got != 1 {
		t.Fatalf("59 minutes ago total = %d, want 1 (inside the 60-minute window)", got)
	}
	clk.advance(time.Minute)
	if got := top.Query(60, 10)[0]; got.Total != 0 || len(got.Items) != 0 {
		t.Fatalf("60 minutes ago = %+v, want gone", got)
	}
	clk.advance(time.Minute)
	top.Record("new.test.", cli, false) // reuses the slot of the 61-minute-old bucket
	got := top.Query(60, 10)[0]
	if g, want := keys(got.Items), []string{"new.test.=1"}; !reflect.DeepEqual(g, want) || got.Total != 1 {
		t.Fatalf("after reuse = %v total %d, want %v total 1", g, got.Total, want)
	}
}

func TestTopCapSendsNewKeysToOther(t *testing.T) {
	clk := newClock()
	top := NewTop(clk.now)
	for i := range TopCap {
		top.Record(fmt.Sprintf("d%d.test.", i), netip.Addr{}, false)
	}
	top.Record("overflow.test.", netip.Addr{}, false) // 513th distinct key
	top.Record("overflow.test.", netip.Addr{}, false)
	top.Record("d0.test.", netip.Addr{}, false) // existing key still counts
	res := top.Query(1, 100)
	got := res[0]
	if got.Other != 2 || got.Total != TopCap+3 {
		t.Errorf("other/total = %d/%d, want 2/%d", got.Other, got.Total, TopCap+3)
	}
	if len(got.Items) != 100 || got.Items[0].Key != "d0.test." || got.Items[0].Count != 2 {
		t.Errorf("items head = %+v (len %d), want d0.test.=2 first", got.Items[0], len(got.Items))
	}
	for _, it := range got.Items {
		if it.Key == "overflow.test." {
			t.Errorf("overflow key listed: %+v", it)
		}
	}
	if c := res[2]; c.Total != 0 || len(c.Items) != 0 {
		t.Errorf("invalid client recorded: %+v", c)
	}
}

func TestTopSortCountDescThenKeyAsc(t *testing.T) {
	clk := newClock()
	top := NewTop(clk.now)
	for _, d := range []string{"c.test.", "a.test.", "b.test.", "b.test.", "z.test.", "z.test.", "z.test."} {
		top.Record(d, cli, false)
	}
	got := top.Query(1, 3)[0]
	if want := []string{"z.test.=3", "b.test.=2", "a.test.=1"}; !reflect.DeepEqual(keys(got.Items), want) {
		t.Errorf("items = %v, want %v (n=3 cuts c.test.)", keys(got.Items), want)
	}
	if got.Total != 7 {
		t.Errorf("total = %d, want 7 (not cut by n)", got.Total)
	}
	tie := NewTop(clk.now)
	for _, d := range []string{"b.test.", "a.test.", "c.test."} {
		tie.Record(d, cli, false)
	}
	if want := []string{"a.test.=1", "b.test.=1", "c.test.=1"}; !reflect.DeepEqual(keys(tie.Query(1, 10)[0].Items), want) {
		t.Errorf("tie order = %v, want %v", keys(tie.Query(1, 10)[0].Items), want)
	}
}

func TestTopEmptyQnameSkipsDomains(t *testing.T) {
	clk := newClock()
	top := NewTop(clk.now)
	top.Record("", cli, true)
	r := top.Query(1, 10)
	if r[0].Total != 0 || r[1].Total != 0 || r[2].Total != 1 || r[0].Items == nil {
		t.Errorf("tops = %+v", r)
	}
}
