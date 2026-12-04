package server

import (
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// capture is an upstream that records every query it gets and answers A queries.
type capture struct {
	mu sync.Mutex
	qs []*dns.Msg
}

func (c *capture) up(q *dns.Msg) (*dns.Msg, error) {
	c.mu.Lock()
	c.qs = append(c.qs, q.Copy())
	c.mu.Unlock()
	return v4OnlyUp(q)
}

func (c *capture) last(t *testing.T) *dns.Msg {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.qs) == 0 {
		t.Fatal("the upstream got no query")
	}
	return c.qs[len(c.qs)-1]
}

func TestOutboundQueryCarriesOnlyDOAndSize(t *testing.T) {
	var c capture
	addr := start(t, c.up, false, &lockedBuf{})
	q := question("a.test.", dns.TypeA)
	q.RecursionDesired = false
	q.SetEdns0(4096, true)
	opt := q.IsEdns0()
	opt.Option = append(opt.Option,
		&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: netip.MustParseAddr("192.0.2.0").AsSlice()},
		&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"},
		&dns.EDNS0_PADDING{Padding: make([]byte, 20)})
	ask(t, "udp6", addr, q)

	got := c.last(t)
	if !got.RecursionDesired {
		t.Error("RD not set on the outbound query")
	}
	opts := 0
	for _, rr := range got.Extra {
		if rr.Header().Rrtype == dns.TypeOPT {
			opts++
		}
	}
	o := got.IsEdns0()
	if opts != 1 || o == nil {
		t.Fatalf("%d OPT records, want 1", opts)
	}
	if !o.Do() || o.UDPSize() != advertisedUDPSize || len(o.Option) != 0 {
		t.Errorf("OPT do=%v size=%d options=%v, want DO and %d only", o.Do(), o.UDPSize(), o.Option, advertisedUDPSize)
	}
}

func TestOutboundQueryWithoutEDNSGetsRDOnly(t *testing.T) {
	var c capture
	addr := start(t, c.up, false, &lockedBuf{})
	q := question("a.test.", dns.TypeA)
	q.RecursionDesired = false
	r := ask(t, "udp6", addr, q)
	if r.RecursionDesired {
		t.Error("the reply to a client that did not ask for recursion carries RD")
	}
	got := c.last(t)
	if !got.RecursionDesired || got.IsEdns0() != nil {
		t.Errorf("rd=%v opt=%v, want RD and no OPT", got.RecursionDesired, got.IsEdns0())
	}
}

func TestUDPQueryOver512BytesIsAnswered(t *testing.T) {
	addr := start(t, v4OnlyUp, false, &lockedBuf{})
	q := question("a.test.", dns.TypeA)
	q.SetEdns0(1232, false)
	q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_PADDING{Padding: make([]byte, 700)})
	if n := q.Len(); n <= 512 {
		t.Fatalf("query is %d bytes, the test needs more than 512", n)
	}
	r := ask(t, "udp6", addr, q)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
		t.Errorf("rcode=%s answer=%v, want the normal answer", dns.RcodeToString[r.Rcode], r.Answer)
	}
}

func TestServeReturnsWhenAListenerFailsBeforeStarting(t *testing.T) {
	s, err := Listen([]Bind{{Addr: netip.MustParseAddrPort("[::1]:0"), Res: nil}}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.srvs = append(s.srvs, &dns.Server{}) // no listener: ActivateAndServe fails with "bad listeners"
	done := make(chan error, 1)
	go func() { done <- s.Serve() }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Serve returned nil although a listener failed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve is stuck waiting for a listener that never started")
	}
}

func TestResolveFailedIsAWarningRateLimited(t *testing.T) {
	logs := &lockedBuf{}
	addr := start(t, func(*dns.Msg) (*dns.Msg, error) { return nil, errors.New("all upstreams failed: boom") }, false, logs)
	for range 3 {
		r := ask(t, "udp6", addr, question("a.test.", dns.TypeA))
		if r.Rcode != dns.RcodeServerFailure {
			t.Fatalf("rcode = %s, want SERVFAIL", dns.RcodeToString[r.Rcode])
		}
	}
	out := logs.String()
	if n := strings.Count(out, `level=WARN msg="resolve failed"`); n != 1 {
		t.Errorf("%d warnings for 3 failures within %v, want 1: %s", n, resolveWarnEvery, out)
	}
	if !strings.Contains(out, "qname=a.test.") || !strings.Contains(out, "boom") {
		t.Errorf("warning lacks qname or error: %s", out)
	}
	if strings.Contains(out, "level=DEBUG msg=\"resolve failed\"") {
		t.Errorf("still logged at debug: %s", out)
	}
}

func TestWarnLimiter(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := &warnLimiter{every: 10 * time.Second, now: func() time.Time { return now }}
	if ok, n := l.allow(); !ok || n != 0 {
		t.Fatalf("first event: ok=%v suppressed=%d", ok, n)
	}
	for range 3 {
		now = now.Add(time.Second)
		if ok, _ := l.allow(); ok {
			t.Fatal("event inside the interval passed")
		}
	}
	now = now.Add(10 * time.Second)
	if ok, n := l.allow(); !ok || n != 3 {
		t.Errorf("after the interval: ok=%v suppressed=%d, want true 3", ok, n)
	}
	if ok, n := l.allow(); ok || n != 0 {
		t.Errorf("right after: ok=%v suppressed=%d", ok, n)
	}
}
