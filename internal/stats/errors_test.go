package stats

import (
	"fmt"
	"reflect"
	"testing"
	"time"
)

func ups(s ErrorSnapshot) []string {
	out := []string{}
	for _, u := range s.Upstreams {
		out = append(out, fmt.Sprintf("%s=%d", u.Upstream, u.Errors))
	}
	return out
}

func typeLines(s ErrorSnapshot) []string {
	out := []string{}
	for _, ty := range s.Types {
		out = append(out, fmt.Sprintf("%s=%d", ty.Type, ty.Count))
	}
	return out
}

func doms(s ErrorSnapshot) []string {
	out := []string{}
	for _, it := range s.Domains {
		out = append(out, fmt.Sprintf("%s=%d", it.Key, it.Count))
	}
	return out
}

func TestErrorWindow(t *testing.T) {
	clk := newClock()
	e := NewErrors(clk.now)
	e.NoteAttempt("udp://[2001:db8::1]:53", KindTimeout)
	e.NoteQueryError("old.test.")
	clk.advance(4 * time.Minute)
	e.NoteAttempt("udp://[2001:db8::2]:53", KindTransport)
	e.NoteQueryError("new.test.")
	s := e.Snapshot()
	if s.DomainsTotal != 2 || len(s.Upstreams) != 2 {
		t.Fatalf("4 min later = total %d upstreams %v, want both minutes", s.DomainsTotal, ups(s))
	}
	clk.advance(time.Minute) // the first minute is now five back: outside the window
	s = e.Snapshot()
	if s.DomainsTotal != 1 || !reflect.DeepEqual(doms(s), []string{"new.test.=1"}) {
		t.Fatalf("5 min later = %+v, want only the newer minute", s)
	}
	if !reflect.DeepEqual(typeLines(s), []string{"transport=1"}) {
		t.Fatalf("types = %v, want transport only", typeLines(s))
	}
}

func TestErrorSlotReuse(t *testing.T) {
	clk := newClock()
	e := NewErrors(clk.now)
	e.NoteAttempt("udp://[2001:db8::1]:53", KindTimeout)
	e.NoteQueryError("old.test.")
	clk.advance(5 * time.Minute) // same slot as the minute just written
	e.NoteAttempt("udp://[2001:db8::2]:53", KindRefused)
	e.NoteQueryError("new.test.")
	s := e.Snapshot()
	if !reflect.DeepEqual(ups(s), []string{"udp://[2001:db8::2]:53=1"}) || !reflect.DeepEqual(doms(s), []string{"new.test.=1"}) {
		t.Fatalf("reused slot kept the old minute: upstreams %v domains %v", ups(s), doms(s))
	}
	if !reflect.DeepEqual(typeLines(s), []string{"refused=1"}) || s.DomainsTotal != 1 {
		t.Fatalf("reused slot = types %v total %d", typeLines(s), s.DomainsTotal)
	}
}

func TestErrorSort(t *testing.T) {
	clk := newClock()
	e := NewErrors(clk.now)
	e.NoteAttempt("udp://[2001:db8::b]:53", KindTimeout)
	e.NoteAttempt("udp://[2001:db8::b]:53", KindServfail)
	e.NoteAttempt("udp://[2001:db8::a]:53", KindTransport)
	e.NoteAttempt("udp://[2001:db8::a]:53", KindTransport)
	e.NoteAttempt("udp://[2001:db8::c]:53", KindRefused)
	for _, n := range []string{"c.test.", "a.test.", "b.test.", "b.test."} {
		e.NoteQueryError(n)
	}
	s := e.Snapshot()
	if want := []string{"udp://[2001:db8::a]:53=2", "udp://[2001:db8::b]:53=2", "udp://[2001:db8::c]:53=1"}; !reflect.DeepEqual(ups(s), want) {
		t.Errorf("upstreams = %v, want %v", ups(s), want)
	}
	if want := []string{"transport=2", "refused=1", "servfail=1", "timeout=1"}; !reflect.DeepEqual(typeLines(s), want) {
		t.Errorf("types = %v, want %v", typeLines(s), want)
	}
	if want := []string{"b.test.=2", "a.test.=1", "c.test.=1"}; !reflect.DeepEqual(doms(s), want) {
		t.Errorf("domains = %v, want %v", doms(s), want)
	}

	cut := NewErrors(clk.now)
	for i := range 12 {
		cut.NoteQueryError(fmt.Sprintf("n%02d.test.", i))
	}
	got := cut.Snapshot()
	if len(got.Domains) != errorDomainN || got.DomainsTotal != 12 || got.Domains[0].Key != "n00.test." || got.Domains[9].Key != "n09.test." {
		t.Fatalf("top %d = %v total %d, want n00..n09 of 12", errorDomainN, doms(got), got.DomainsTotal)
	}
}

func TestErrorLowercasing(t *testing.T) {
	e := NewErrors(newClock().now)
	e.NoteQueryError("Ex.TEST.")
	e.NoteQueryError("ex.test.")
	s := e.Snapshot()
	if !reflect.DeepEqual(doms(s), []string{"ex.test.=2"}) || s.DomainsTotal != 2 {
		t.Fatalf("domains = %v total %d, want ex.test.=2", doms(s), s.DomainsTotal)
	}
}

func TestErrorEmptyNameIgnored(t *testing.T) {
	e := NewErrors(newClock().now)
	e.NoteAttempt("", KindTimeout)
	e.NoteAttempt("udp://[2001:db8::1]:53", "")
	e.NoteQueryError("")
	s := e.Snapshot()
	if s.Upstreams == nil || s.Types == nil || s.Domains == nil {
		t.Fatal("nil slice")
	}
	if len(s.Upstreams) != 0 || len(s.Types) != 0 || s.DomainsTotal != 0 || s.UpstreamsOther != 0 || s.DomainsOther != 0 {
		t.Fatalf("empty names counted: %+v", s)
	}
}

func TestErrorDomainCap(t *testing.T) {
	e := NewErrors(newClock().now)
	for i := range TopCap {
		e.NoteQueryError(fmt.Sprintf("d%04d.test.", i))
	}
	e.NoteQueryError("overflow.test.")
	e.NoteQueryError("overflow.test.")
	e.NoteQueryError("d0000.test.")
	s := e.Snapshot()
	if s.DomainsOther != 2 || s.DomainsTotal != int64(TopCap)+3 {
		t.Errorf("other/total = %d/%d, want 2/%d", s.DomainsOther, s.DomainsTotal, TopCap+3)
	}
	if len(s.Domains) != errorDomainN || s.Domains[0].Key != "d0000.test." || s.Domains[0].Count != 2 {
		t.Errorf("items head = %+v (len %d), want d0000.test.=2 first", s.Domains, len(s.Domains))
	}
	for _, it := range s.Domains {
		if it.Key == "overflow.test." {
			t.Errorf("overflow key listed: %+v", it)
		}
	}
}

func TestErrorUpstreamCap(t *testing.T) {
	e := NewErrors(newClock().now)
	for i := range errorUpstreamCap {
		e.NoteAttempt(fmt.Sprintf("udp://[2001:db8::%d]:53", i), KindTransport)
	}
	e.NoteAttempt("udp://[2001:db8::9999]:53", KindTimeout)
	e.NoteAttempt("udp://[2001:db8::9999]:53", KindTimeout)
	e.NoteAttempt("udp://[2001:db8::0]:53", KindTransport)
	s := e.Snapshot()
	if s.UpstreamsOther != 2 || len(s.Upstreams) != errorUpstreamCap {
		t.Fatalf("other %d len %d, want 2/%d", s.UpstreamsOther, len(s.Upstreams), errorUpstreamCap)
	}
	if s.Upstreams[0].Upstream != "udp://[2001:db8::0]:53" || s.Upstreams[0].Errors != 2 {
		t.Errorf("head = %+v, want the existing name at 2", s.Upstreams[0])
	}
	for _, u := range s.Upstreams {
		if u.Upstream == "udp://[2001:db8::9999]:53" {
			t.Errorf("overflow name listed: %+v", u)
		}
	}
	if want := []string{"transport=65", "timeout=2"}; !reflect.DeepEqual(typeLines(s), want) {
		t.Errorf("types = %v, want %v (overflow still counts the type)", typeLines(s), want)
	}
}

func TestErrorAttemptsTotalOutlivesWindow(t *testing.T) {
	clk := newClock()
	e := NewErrors(clk.now)
	e.NoteAttempt("udp://[2001:db8::1]:53", KindTimeout)
	e.NoteAttempt("udp://[2001:db8::1]:53", KindTransport)
	e.NoteAttempt("", KindTimeout)
	e.NoteAttempt("udp://[2001:db8::1]:53", "nxdomain")
	e.NoteQueryError("ignored.test.")
	clk.advance(5 * time.Minute) // that minute is now five back: outside the window
	s := e.Snapshot()
	if s.AttemptsTotal != 2 {
		t.Fatalf("attempts_total = %d, want 2 after the window moved on", s.AttemptsTotal)
	}
	if len(s.Types) != 0 || len(s.Upstreams) != 0 {
		t.Fatalf("window = types %v upstreams %v, want empty", typeLines(s), ups(s))
	}
}

func TestErrorUnknownKindIgnored(t *testing.T) {
	e := NewErrors(newClock().now)
	e.NoteAttempt("udp://[2001:db8::1]:53", "nxdomain")
	e.NoteAttempt("udp://[2001:db8::1]:53", "NOERROR")
	s := e.Snapshot()
	if len(s.Upstreams) != 0 || len(s.Types) != 0 || s.UpstreamsOther != 0 {
		t.Fatalf("unknown kind counted: %+v", s)
	}
	e.NoteAttempt("udp://[2001:db8::1]:53", KindTimeout)
	s = e.Snapshot()
	if !reflect.DeepEqual(ups(s), []string{"udp://[2001:db8::1]:53=1"}) || !reflect.DeepEqual(typeLines(s), []string{"timeout=1"}) {
		t.Fatalf("known kind after unknown = %v %v", ups(s), typeLines(s))
	}
}
