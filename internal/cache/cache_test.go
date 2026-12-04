package cache

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/testnet"
	"github.com/venus-8/circle6/internal/upstream"
)

func TestMain(m *testing.M) { testnet.Main(m) }

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (f *fakeClock) now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.t
}

func (f *fakeClock) advance(d time.Duration) {
	f.mu.Lock()
	f.t = f.t.Add(d)
	f.mu.Unlock()
}

func (f *fakeClock) set(t time.Time) {
	f.mu.Lock()
	f.t = t
	f.mu.Unlock()
}

// fakeNext answers through fn and records the clock time of every call that reaches it.
type fakeNext struct {
	clk   *fakeClock
	mu    sync.Mutex
	times []time.Time
	fn    func(n int, q *dns.Msg) (*dns.Msg, error) // n is the 1-based call number
}

func (f *fakeNext) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	f.mu.Lock()
	f.times = append(f.times, f.clk.now())
	n := len(f.times)
	f.mu.Unlock()
	return f.fn(n, q)
}

func (f *fakeNext) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.times)
}

func (f *fakeNext) callTimes() []time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]time.Time(nil), f.times...)
}

type lockedBuf struct {
	mu sync.Mutex
	sb strings.Builder
}

func (b *lockedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sb.Write(p)
}

func (b *lockedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sb.String()
}

func hdr(name string, t uint16, ttl uint32) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: t, Class: dns.ClassINET, Ttl: ttl}
}

func a(name string, ttl uint32) dns.RR {
	return &dns.A{Hdr: hdr(name, dns.TypeA, ttl), A: net.ParseIP("192.0.2.1")}
}

func soa(ttl uint32) dns.RR {
	return &dns.SOA{Hdr: hdr("test.", dns.TypeSOA, ttl), Ns: "ns.test.", Mbox: "h.test.", Minttl: ttl}
}

func reply(q *dns.Msg, rcode int, answer, ns []dns.RR) *dns.Msg {
	r := new(dns.Msg)
	r.SetRcode(q, rcode)
	r.Answer, r.Ns = answer, ns
	return r
}

func newQ(name string, qtype uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	q.Id = dns.Id()
	return q
}

// okA answers every query with one A record of the given TTL.
func okA(ttl uint32) func(int, *dns.Msg) (*dns.Msg, error) {
	return func(_ int, q *dns.Msg) (*dns.Msg, error) {
		return reply(q, dns.RcodeSuccess, []dns.RR{a(q.Question[0].Name, ttl)}, nil), nil
	}
}

type harness struct {
	c    *Cache
	next *fakeNext
	clk  *fakeClock
	logs *lockedBuf
}

func setup(maxBytes int, fn func(int, *dns.Msg) (*dns.Msg, error)) *harness {
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	next := &fakeNext{clk: clk, fn: fn}
	logs := &lockedBuf{}
	c := New(next, maxBytes, slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	c.now = clk.now
	return &harness{c: c, next: next, clk: clk, logs: logs}
}

func (h *harness) ask(t *testing.T, q *dns.Msg) *dns.Msg {
	t.Helper()
	r, err := h.c.Exchange(context.Background(), q)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	return r
}

// tick runs the scheduler once at the current fake time and waits for the refreshes it started.
func (h *harness) tick() {
	h.c.runDue(context.Background())
	h.c.wg.Wait()
}

func ttlOfAnswer(t *testing.T, r *dns.Msg) uint32 {
	t.Helper()
	if len(r.Answer) == 0 {
		t.Fatalf("no answer: %v", r)
	}
	return r.Answer[0].Header().Ttl
}

func entries(h *harness) int { n, _ := h.c.Len(); return n }

func TestTTLDecrement(t *testing.T) {
	h := setup(1<<20, func(_ int, q *dns.Msg) (*dns.Msg, error) {
		r := reply(q, dns.RcodeSuccess, []dns.RR{a("a.test.", 300), a("a.test.", 120)}, []dns.RR{soa(900)})
		r.Extra = []dns.RR{a("ns.test.", 60)}
		return r, nil
	})
	q := newQ("a.test.", dns.TypeA)
	h.ask(t, q)
	h.clk.advance(10*time.Second + 900*time.Millisecond) // whole seconds only
	q2 := newQ("A.test.", dns.TypeA)
	r := h.ask(t, q2)
	if h.next.count() != 1 {
		t.Fatalf("upstream calls = %d, want 1", h.next.count())
	}
	if r.Id != q2.Id || r.Question[0].Name != "A.test." {
		t.Errorf("hit must carry the asker's ID and question: id %d/%d q %q", r.Id, q2.Id, r.Question[0].Name)
	}
	if got := []uint32{r.Answer[0].Header().Ttl, r.Answer[1].Header().Ttl, r.Ns[0].Header().Ttl, r.Extra[0].Header().Ttl}; fmt.Sprint(got) != "[290 110 890 50]" {
		t.Errorf("TTLs = %v, want [290 110 890 50]", got)
	}
	h.clk.advance(100 * time.Second) // elapsed 110s > the Extra TTL 60: floor at 0
	if r = h.ask(t, newQ("a.test.", dns.TypeA)); r.Extra[0].Header().Ttl != 0 || ttlOfAnswer(t, r) != 190 {
		t.Errorf("TTLs after 110s: answer %d extra %d, want 190 and 0", ttlOfAnswer(t, r), r.Extra[0].Header().Ttl)
	}
}

func TestHitIsACopy(t *testing.T) {
	h := setup(1<<20, okA(300))
	h.ask(t, newQ("a.test.", dns.TypeA))
	r := h.ask(t, newQ("a.test.", dns.TypeA))
	r.Answer[0].Header().Ttl = 1
	r.Answer = nil
	if r2 := h.ask(t, newQ("a.test.", dns.TypeA)); len(r2.Answer) != 1 || ttlOfAnswer(t, r2) != 300 {
		t.Errorf("a served message leaked into the cache: %v", r2)
	}
}

func TestExpiryDeletesNoStale(t *testing.T) {
	h := setup(1<<20, func(n int, q *dns.Msg) (*dns.Msg, error) {
		if n > 1 {
			return nil, errors.New("upstream down")
		}
		return okA(30)(n, q)
	})
	h.ask(t, newQ("a.test.", dns.TypeA))
	h.clk.advance(29 * time.Second)
	h.ask(t, newQ("a.test.", dns.TypeA)) // still a hit
	h.clk.advance(time.Second)
	if _, err := h.c.Exchange(context.Background(), newQ("a.test.", dns.TypeA)); err == nil {
		t.Fatal("an expired entry was served instead of asking upstream")
	}
	if n, b := h.c.Len(); n != 0 || b != 0 {
		t.Errorf("entries=%d bytes=%d after expiry, want 0 0", n, b)
	}
}

func TestSchedulerDeletesAtExpiry(t *testing.T) {
	h := setup(1<<20, okA(30))
	h.ask(t, newQ("a.test.", dns.TypeA))
	h.clk.advance(29 * time.Second)
	h.tick()
	if entries(h) != 1 {
		t.Fatal("entry deleted before expiry")
	}
	h.clk.advance(time.Second)
	h.tick()
	if n, b := h.c.Len(); n != 0 || b != 0 {
		t.Errorf("entries=%d bytes=%d, want 0 0 (deleted by the scheduler)", n, b)
	}
	if len(h.c.due) != 0 {
		t.Errorf("%d heap items left", len(h.c.due))
	}
}

func TestRefreshAtHalfWhenUsed(t *testing.T) {
	h := setup(1<<20, func(n int, q *dns.Msg) (*dns.Msg, error) {
		if n == 1 {
			return okA(100)(n, q)
		}
		return okA(200)(n, q)
	})
	h.ask(t, newQ("a.test.", dns.TypeA))
	h.clk.advance(10 * time.Second)
	h.ask(t, newQ("a.test.", dns.TypeA)) // used
	h.clk.advance(39 * time.Second)      // t=49s
	h.tick()
	if h.next.count() != 1 {
		t.Fatalf("refreshed before half of the TTL: %d calls", h.next.count())
	}
	h.clk.advance(time.Second) // t=50s
	h.tick()
	if h.next.count() != 2 {
		t.Fatalf("calls = %d at half of the TTL, want 2", h.next.count())
	}
	if !strings.Contains(h.logs.String(), `msg="cache refresh" qname=a.test. qtype=A result=ok`) {
		t.Errorf("log: %s", h.logs.String())
	}
	h.clk.advance(5 * time.Second)
	if got := ttlOfAnswer(t, h.ask(t, newQ("a.test.", dns.TypeA))); got != 195 {
		t.Errorf("TTL after refresh = %d, want 195 (new TTL 200, 5s elapsed)", got)
	}
	// The refresh reset the used flag and scheduled half of the new TTL (t=150s) from t=50s; the
	// hit just now counts, so the next refresh happens.
	h.clk.advance(95 * time.Second) // t=150s
	h.tick()
	if h.next.count() != 3 {
		t.Errorf("calls = %d, want 3: the entry was used after its refresh", h.next.count())
	}
}

func TestRefreshUsesStoredQueryWithFreshID(t *testing.T) {
	var ids []uint16
	var do []bool
	h := setup(1<<20, func(n int, q *dns.Msg) (*dns.Msg, error) {
		ids = append(ids, q.Id)
		opt := q.IsEdns0()
		do = append(do, opt != nil && opt.Do())
		return okA(100)(n, q)
	})
	q := newQ("a.test.", dns.TypeA)
	q.SetEdns0(1232, true)
	q.CheckingDisabled = true
	h.ask(t, q)
	h.ask(t, q)
	h.clk.advance(50 * time.Second)
	h.tick()
	if len(ids) != 2 || ids[0] == ids[1] || !do[1] {
		t.Errorf("refresh query: ids %v do %v, want a fresh ID and the DO bit kept", ids, do)
	}
}

func TestFailedRefreshLogCarriesTheReason(t *testing.T) {
	h := setup(1<<20, func(n int, q *dns.Msg) (*dns.Msg, error) {
		switch n {
		case 1:
			return okA(100)(n, q)
		case 2:
			return nil, errors.New("all upstreams failed: udp://x: i/o timeout")
		}
		return reply(q, dns.RcodeServerFailure, nil, nil), nil
	})
	h.ask(t, newQ("a.test.", dns.TypeA))
	h.ask(t, newQ("a.test.", dns.TypeA))
	h.clk.advance(50 * time.Second)
	h.tick()
	if !strings.Contains(h.logs.String(), `result=failed`) || !strings.Contains(h.logs.String(), `error="all upstreams failed: udp://x: i/o timeout"`) {
		t.Errorf("a refresh error is missing from the log: %s", h.logs.String())
	}
	h.clk.advance(25 * time.Second)
	h.tick()
	if !strings.Contains(h.logs.String(), "rcode=SERVFAIL") {
		t.Errorf("a refresh SERVFAIL is missing from the log: %s", h.logs.String())
	}
}

func TestNoRefreshWhenUnused(t *testing.T) {
	h := setup(1<<20, okA(100))
	h.ask(t, newQ("a.test.", dns.TypeA)) // stored by a miss: not a use
	h.clk.advance(50 * time.Second)
	h.tick()
	if h.next.count() != 1 {
		t.Errorf("calls = %d, want 1: unused entries are not refreshed", h.next.count())
	}
	if entries(h) != 1 {
		t.Fatal("unused entry removed before expiry")
	}
	h.clk.advance(50 * time.Second)
	h.tick()
	if entries(h) != 0 {
		t.Error("unused entry not deleted at expiry")
	}
}

func TestFailedRefreshRetriesThenDeletes(t *testing.T) {
	h := setup(1<<20, func(n int, q *dns.Msg) (*dns.Msg, error) {
		switch {
		case n == 1:
			return okA(100)(n, q)
		case n%2 == 0:
			return reply(q, dns.RcodeServerFailure, nil, nil), nil
		}
		return nil, errors.New("timeout")
	})
	start := h.clk.now()
	h.ask(t, newQ("a.test.", dns.TypeA))
	h.ask(t, newQ("a.test.", dns.TypeA))
	h.clk.advance(50 * time.Second)
	h.tick()
	if h.next.count() != 2 {
		t.Fatalf("calls = %d at 1/2, want 2", h.next.count())
	}
	if !strings.Contains(h.logs.String(), "result=failed next=") {
		t.Errorf("log lacks result=failed next=: %s", h.logs.String())
	}
	h.clk.advance(24 * time.Second) // t=74s
	h.tick()
	if h.next.count() != 2 {
		t.Fatalf("retried before 3/4: %d calls", h.next.count())
	}
	h.clk.advance(time.Second) // t=75s
	h.tick()
	if h.next.count() != 3 {
		t.Fatalf("calls = %d at 3/4, want 3", h.next.count())
	}
	if r := h.ask(t, newQ("a.test.", dns.TypeA)); ttlOfAnswer(t, r) != 25 || h.next.count() != 3 {
		t.Errorf("the old entry must keep serving during failed refreshes: ttl %d calls %d", ttlOfAnswer(t, r), h.next.count())
	}

	// Drive the remaining retries by the scheduler's own due times.
	for {
		due, ok := h.c.nextDue()
		if !ok {
			break
		}
		h.clk.set(due)
		h.tick()
	}
	if got := h.clk.now().Sub(start); got != 100*time.Second {
		t.Errorf("the last scheduler action was at +%v, want expiry at +100s", got)
	}
	if entries(h) != 0 {
		t.Error("entry not deleted at expiry")
	}
	times := h.next.callTimes()
	if len(times) < 5 {
		t.Fatalf("only %d refresh attempts: %v", len(times), times)
	}
	for i := 2; i < len(times); i++ {
		if gap := times[i].Sub(times[i-1]); gap < time.Second {
			t.Errorf("attempts %d and %d are %v apart, want >= 1s", i-1, i, gap)
		}
	}
}

func TestRefreshToNegative(t *testing.T) {
	h := setup(1<<20, func(n int, q *dns.Msg) (*dns.Msg, error) {
		if n == 1 {
			return okA(100)(n, q)
		}
		return reply(q, dns.RcodeNameError, nil, []dns.RR{soa(3600)}), nil
	})
	h.ask(t, newQ("a.test.", dns.TypeA))
	h.ask(t, newQ("a.test.", dns.TypeA))
	h.clk.advance(50 * time.Second)
	h.tick()
	if !strings.Contains(h.logs.String(), "result=negative") {
		t.Errorf("log lacks result=negative: %s", h.logs.String())
	}
	h.clk.advance(4 * time.Second)
	if r := h.ask(t, newQ("a.test.", dns.TypeA)); r.Rcode != dns.RcodeNameError || h.next.count() != 2 {
		t.Errorf("after refresh to negative: rcode %d calls %d, want NXDOMAIN from cache", r.Rcode, h.next.count())
	}
	h.tick() // a negative entry is never refreshed
	if h.next.count() != 2 {
		t.Errorf("negative entry refreshed: %d calls", h.next.count())
	}
	h.clk.advance(time.Second) // 5s after the refresh
	h.tick()
	if entries(h) != 0 {
		t.Error("negative entry not deleted 5s after the refresh")
	}
}

func TestNegativeFiveSeconds(t *testing.T) {
	for name, fn := range map[string]func(q *dns.Msg) *dns.Msg{
		"nxdomain":  func(q *dns.Msg) *dns.Msg { return reply(q, dns.RcodeNameError, nil, []dns.RR{soa(3600)}) },
		"nodata":    func(q *dns.Msg) *dns.Msg { return reply(q, dns.RcodeSuccess, nil, []dns.RR{soa(3600)}) },
		"no soa":    func(q *dns.Msg) *dns.Msg { return reply(q, dns.RcodeNameError, nil, nil) },
		"soa ttl 0": func(q *dns.Msg) *dns.Msg { return reply(q, dns.RcodeSuccess, nil, []dns.RR{soa(0)}) },
	} {
		t.Run(name, func(t *testing.T) {
			h := setup(1<<20, func(_ int, q *dns.Msg) (*dns.Msg, error) { return fn(q), nil })
			h.ask(t, newQ("a.test.", dns.TypeAAAA))
			h.clk.advance(4*time.Second + 900*time.Millisecond)
			h.ask(t, newQ("a.test.", dns.TypeAAAA))
			if h.next.count() != 1 {
				t.Fatalf("calls = %d at 4.9s, want 1 (negative answers live 5s)", h.next.count())
			}
			h.tick()
			if h.next.count() != 1 {
				t.Errorf("a negative entry was refreshed")
			}
			h.clk.advance(100 * time.Millisecond)
			h.ask(t, newQ("a.test.", dns.TypeAAAA))
			if h.next.count() != 2 {
				t.Errorf("calls = %d at 5s, want 2", h.next.count())
			}
		})
	}
}

func TestNotStored(t *testing.T) {
	trunc := func(q *dns.Msg) *dns.Msg {
		r := reply(q, dns.RcodeSuccess, []dns.RR{a("a.test.", 300)}, nil)
		r.Truncated = true
		return r
	}
	for name, tc := range map[string]struct {
		class uint16
		fn    func(q *dns.Msg) (*dns.Msg, error)
	}{
		"servfail": {dns.ClassINET, func(q *dns.Msg) (*dns.Msg, error) { return reply(q, dns.RcodeServerFailure, nil, nil), nil }},
		"refused":  {dns.ClassINET, func(q *dns.Msg) (*dns.Msg, error) { return reply(q, dns.RcodeRefused, nil, nil), nil }},
		"notimp":   {dns.ClassINET, func(q *dns.Msg) (*dns.Msg, error) { return reply(q, dns.RcodeNotImplemented, nil, nil), nil }},
		"tc":       {dns.ClassINET, func(q *dns.Msg) (*dns.Msg, error) { return trunc(q), nil }},
		"ttl 0": {dns.ClassINET, func(q *dns.Msg) (*dns.Msg, error) {
			return reply(q, dns.RcodeSuccess, []dns.RR{a("a.test.", 0), a("a.test.", 300)}, nil), nil
		}},
		"error": {dns.ClassINET, func(*dns.Msg) (*dns.Msg, error) { return nil, errors.New("down") }},
		"class CH": {dns.ClassCHAOS, func(q *dns.Msg) (*dns.Msg, error) {
			return reply(q, dns.RcodeSuccess, []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: "a.test.", Rrtype: dns.TypeTXT, Class: dns.ClassCHAOS, Ttl: 300}, Txt: []string{"x"}}}, nil), nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h := setup(1<<20, func(_ int, q *dns.Msg) (*dns.Msg, error) { return tc.fn(q) })
			for i := 1; i <= 2; i++ {
				q := newQ("a.test.", dns.TypeA)
				if tc.class == dns.ClassCHAOS {
					q.Question[0].Qtype, q.Question[0].Qclass = dns.TypeTXT, dns.ClassCHAOS
				}
				_, _ = h.c.Exchange(context.Background(), q)
				if h.next.count() != i {
					t.Fatalf("after ask %d: %d upstream calls, want %d (nothing stored)", i, h.next.count(), i)
				}
			}
			if n, b := h.c.Len(); n != 0 || b != 0 {
				t.Errorf("entries=%d bytes=%d, want 0 0", n, b)
			}
		})
	}
}

func TestPositiveTTLIsMinOverAnswers(t *testing.T) {
	h := setup(1<<20, func(_ int, q *dns.Msg) (*dns.Msg, error) {
		r := reply(q, dns.RcodeSuccess, []dns.RR{a("a.test.", 300), a("a.test.", 20)}, []dns.RR{soa(5)})
		r.SetEdns0(1232, false)
		return r, nil
	})
	h.ask(t, newQ("a.test.", dns.TypeA))
	h.clk.advance(19 * time.Second)
	h.ask(t, newQ("a.test.", dns.TypeA))
	if h.next.count() != 1 {
		t.Fatalf("calls = %d at 19s, want 1 (min answer TTL 20, SOA and OPT ignored)", h.next.count())
	}
	h.clk.advance(time.Second)
	h.ask(t, newQ("a.test.", dns.TypeA))
	if h.next.count() != 2 {
		t.Errorf("calls = %d at 20s, want 2", h.next.count())
	}
}

func TestLRUUnderByteLimit(t *testing.T) {
	probe := setup(1<<20, okA(300))
	probe.ask(t, newQ("a0.test.", dns.TypeA))
	_, per := probe.c.Len()

	h := setup(3*per+per/2, okA(300)) // room for three entries of this size
	for i := 0; i < 3; i++ {
		h.ask(t, newQ(fmt.Sprintf("a%d.test.", i), dns.TypeA))
	}
	if n, b := h.c.Len(); n != 3 || b != 3*per {
		t.Fatalf("entries=%d bytes=%d, want 3 %d", n, b, 3*per)
	}
	h.ask(t, newQ("a0.test.", dns.TypeA)) // a0 becomes most recent; a1 is the oldest
	h.ask(t, newQ("a3.test.", dns.TypeA)) // evicts a1
	n, b := h.c.Len()
	if n != 3 || b > 3*per+per/2 || len(h.c.due) != 3 {
		t.Fatalf("entries=%d bytes=%d heap=%d after eviction", n, b, len(h.c.due))
	}
	calls := h.next.count()
	for _, name := range []string{"a0.test.", "a2.test.", "a3.test."} {
		h.ask(t, newQ(name, dns.TypeA))
	}
	if h.next.count() != calls {
		t.Errorf("a surviving entry was evicted")
	}
	h.ask(t, newQ("a1.test.", dns.TypeA))
	if h.next.count() != calls+1 {
		t.Errorf("a1 was not evicted")
	}
}

func TestEntryLargerThanLimitNotStored(t *testing.T) {
	h := setup(100, okA(300))
	h.ask(t, newQ("a.test.", dns.TypeA))
	if n, b := h.c.Len(); n != 0 || b != 0 {
		t.Errorf("entries=%d bytes=%d, want 0 0", n, b)
	}
}

func TestEvictionRemovesPendingRefresh(t *testing.T) {
	probe := setup(1<<20, okA(100))
	probe.ask(t, newQ("a0.test.", dns.TypeA))
	_, per := probe.c.Len()

	h := setup(per+per/2, okA(100)) // room for one entry
	h.ask(t, newQ("a0.test.", dns.TypeA))
	h.ask(t, newQ("a0.test.", dns.TypeA)) // used
	h.ask(t, newQ("a1.test.", dns.TypeA)) // evicts a0
	if len(h.c.due) != 1 {
		t.Fatalf("heap has %d items, want 1", len(h.c.due))
	}
	calls := h.next.count()
	h.clk.advance(50 * time.Second)
	h.tick()
	if h.next.count() != calls {
		t.Errorf("the evicted entry was refreshed")
	}
}

func TestRefreshResultForEvictedEntryIsDropped(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	h := setup(1<<20, func(n int, q *dns.Msg) (*dns.Msg, error) {
		if n == 2 {
			close(started)
			<-release
		}
		return okA(100)(n, q)
	})
	h.ask(t, newQ("a.test.", dns.TypeA))
	h.ask(t, newQ("a.test.", dns.TypeA))
	h.clk.advance(50 * time.Second)
	h.c.runDue(context.Background())
	<-started
	h.c.mu.Lock()
	h.c.removeLocked(h.c.idx[keyOf(newQ("a.test.", dns.TypeA))])
	h.c.mu.Unlock()
	close(release)
	h.c.wg.Wait()
	if n, _ := h.c.Len(); n != 0 || len(h.c.due) != 0 {
		t.Errorf("entries=%d heap=%d: a refresh resurrected an evicted entry", n, len(h.c.due))
	}
}

func TestKeyDistinguishesDOAndCD(t *testing.T) {
	h := setup(1<<20, okA(300))
	plain := newQ("a.test.", dns.TypeA)
	do := newQ("a.test.", dns.TypeA)
	do.SetEdns0(1232, true)
	cd := newQ("a.test.", dns.TypeA)
	cd.CheckingDisabled = true
	other := newQ("a.test.", dns.TypeAAAA)
	for i, q := range []*dns.Msg{plain, do, cd, other} {
		h.ask(t, q)
		if h.next.count() != i+1 {
			t.Fatalf("query %d shared an entry with an earlier one", i)
		}
	}
	for _, q := range []*dns.Msg{plain, do, cd, other, newQ("A.TEST.", dns.TypeA)} {
		h.ask(t, q)
	}
	if h.next.count() != 4 {
		t.Errorf("calls = %d, want 4: every key hits, the name is case-insensitive", h.next.count())
	}
	nodo := newQ("a.test.", dns.TypeA)
	nodo.SetEdns0(1232, false) // EDNS without DO is the same key as plain
	h.ask(t, nodo)
	if h.next.count() != 4 {
		t.Errorf("EDNS without DO missed the plain entry")
	}
}

func TestRouteSourceCacheOnHit(t *testing.T) {
	h := setup(1<<20, func(n int, q *dns.Msg) (*dns.Msg, error) { return okA(300)(n, q) })
	for i, want := range []string{"", upstream.SourceCache} {
		ctx, route := upstream.WithRoute(context.Background())
		if _, err := h.c.Exchange(ctx, newQ("a.test.", dns.TypeA)); err != nil {
			t.Fatal(err)
		}
		if got, up := route.Get(); got != want || up != "" {
			t.Errorf("query %d: source=%q upstream=%q, want source=%q", i, got, up, want)
		}
	}
}

func TestZeroLimitDisablesCache(t *testing.T) {
	h := setup(0, okA(300))
	for i := 1; i <= 3; i++ {
		h.ask(t, newQ("a.test.", dns.TypeA))
		if h.next.count() != i {
			t.Fatalf("ask %d: %d upstream calls, want %d", i, h.next.count(), i)
		}
	}
	if n, b := h.c.Len(); n != 0 || b != 0 {
		t.Errorf("entries=%d bytes=%d, want 0 0", n, b)
	}
}

func TestRefreshInFlightLimit(t *testing.T) {
	const total = MaxRefreshInFlight + 4
	var mu sync.Mutex
	inFlight, peak := 0, 0
	gate := make(chan struct{})
	h := setup(1<<20, func(n int, q *dns.Msg) (*dns.Msg, error) {
		if n > total { // refresh calls
			mu.Lock()
			inFlight++
			peak = max(peak, inFlight)
			mu.Unlock()
			<-gate
			mu.Lock()
			inFlight--
			mu.Unlock()
		}
		return okA(100)(n, q)
	})
	for i := 0; i < total; i++ {
		q := newQ(fmt.Sprintf("a%d.test.", i), dns.TypeA)
		h.ask(t, q)
		h.ask(t, q)
	}
	h.clk.advance(50 * time.Second)
	done := make(chan struct{})
	go func() { h.tick(); close(done) }()
	deadline := time.After(10 * time.Second)
	for {
		mu.Lock()
		n := inFlight
		mu.Unlock()
		if n == MaxRefreshInFlight {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("only %d refreshes in flight", n)
		case <-time.After(time.Millisecond):
		}
	}
	// The scheduler is blocked on the ninth; give it a moment to (wrongly) start more.
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	got := peak
	mu.Unlock()
	if got != MaxRefreshInFlight {
		t.Errorf("peak in flight = %d, want %d", got, MaxRefreshInFlight)
	}
	close(gate)
	<-done
	if h.next.count() != 2*total { // total misses and total refreshes
		t.Errorf("calls = %d, want %d", h.next.count(), 2*total)
	}
}

func TestRunRefreshesAndStops(t *testing.T) {
	h := setup(1<<20, okA(100))
	refreshed := make(chan struct{}, 4)
	inner := h.next.fn
	h.next.fn = func(n int, q *dns.Msg) (*dns.Msg, error) {
		if n > 1 {
			defer func() { refreshed <- struct{}{} }()
		}
		return inner(n, q)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.c.Run(ctx); close(done) }()
	h.ask(t, newQ("a.test.", dns.TypeA))
	h.ask(t, newQ("a.test.", dns.TypeA))
	h.clk.advance(50 * time.Second)
	h.c.kick()
	select {
	case <-refreshed:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not refresh a due entry")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop on context cancel")
	}
}
