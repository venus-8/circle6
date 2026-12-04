package upstream

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/config"
)

const (
	// healthFailures is the number of consecutive transport failures that marks an upstream down.
	healthFailures = 10
	// ewmaAlpha weights the newest RTT sample.
	ewmaAlpha = 0.3
	// DefaultHealthInterval is the probe period when none is configured.
	DefaultHealthInterval = 5 * time.Minute
	attemptTimeout        = "timeout"
	attemptTransport      = "transport"
	attemptServfail       = "servfail"
	attemptRefused        = "refused"
	// Outage causes. timeout, refused and transport reuse the attemptKind words.
	// no route and tls are not attempt kinds. A DNS rcode REFUSED is not the cause class refused.
	outageNoRoute = "no route"
	outageTLS     = "tls"
	outageUp      = "up"
	outageDown    = "down"
)

// member is one upstream with its health and RTT state; guarded by Chain.mu.
type member struct {
	ex       Exchanger
	name     string
	fails    int // consecutive transport failures
	down     bool
	ewma     time.Duration
	measured bool
}

// Chain tries its upstreams fastest first (EWMA of RTT; unmeasured ones after measured ones, ties in
// config order) and moves on after a transport error, a timeout, SERVFAIL or REFUSED. An upstream
// with healthFailures consecutive transport failures is skipped until a probe (Run) or a query succeeds on it;
// when every upstream is down all of them are tried.
type Chain struct {
	timeout  time.Duration
	log      *slog.Logger
	interval time.Duration
	now      func() time.Time

	mu        sync.Mutex // guards list, onAttempt and the outage record
	list      []*member
	onAttempt func(upstream, kind string)

	downSince     *time.Time // set only while every member is down
	cause         string
	failedQueries int // Exchange errors returned during the current outage
	lastOutage    *LastOutage
}

// NewChain returns a chain; timeout bounds each single attempt.
func NewChain(timeout time.Duration, log *slog.Logger, list ...Exchanger) *Chain {
	c := &Chain{timeout: timeout, log: log, interval: DefaultHealthInterval, now: time.Now}
	for _, ex := range list {
		c.list = append(c.list, &member{ex: ex, name: fmt.Sprint(ex)})
	}
	return c
}

// FromConfig builds the chain for the validated config.
func FromConfig(rt *config.Runtime, log *slog.Logger) *Chain {
	list := make([]Exchanger, 0, len(rt.Upstreams))
	for _, u := range rt.Upstreams {
		switch {
		case u.TLS:
			list = append(list, NewTLS(u.Addr, u.TLSName, nil))
		case u.TCP:
			list = append(list, NewTCP(u.Addr))
		default:
			list = append(list, NewUDP(u.Addr))
		}
	}
	c := NewChain(rt.Timeout, log, list...)
	if rt.HealthInterval > 0 {
		c.interval = rt.HealthInterval
	}
	return c
}

// order returns the upstreams to try: the healthy ones, or all when none is healthy, fastest first.
func (c *Chain) order() []*member {
	type snap struct {
		m        *member
		ewma     time.Duration
		measured bool
	}
	c.mu.Lock()
	var s []snap
	for _, m := range c.list {
		if !m.down {
			s = append(s, snap{m, m.ewma, m.measured})
		}
	}
	if len(s) == 0 {
		for _, m := range c.list {
			s = append(s, snap{m, m.ewma, m.measured})
		}
	}
	c.mu.Unlock()
	sort.SliceStable(s, func(i, j int) bool {
		a, b := s[i], s[j]
		if a.measured != b.measured {
			return a.measured
		}
		return a.measured && a.ewma < b.ewma
	})
	out := make([]*member, len(s))
	for i, e := range s {
		out[i] = e.m
	}
	return out
}

// each calls fn for every upstream in the current try order (the ones order() would try, then the
// ones it skips as down, in config order), holding the lock.
func (c *Chain) each(fn func(m *member)) {
	tried := c.order()
	seen := make(map[*member]bool, len(tried))
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range tried {
		seen[m] = true
		fn(m)
	}
	for _, m := range c.list {
		if !seen[m] {
			fn(m)
		}
	}
}

// Order returns the current try order as one string, `<name>(<up|down>,rtt=<ewma ms or ->)` comma
// separated, in the order of each.
func (c *Chain) Order() string {
	parts := make([]string, 0, len(c.list))
	c.each(func(m *member) {
		state, rtt := "up", "-"
		if m.down {
			state = "down"
		}
		if m.measured {
			rtt = fmt.Sprintf("%dms", m.ewma.Round(time.Millisecond).Milliseconds())
		}
		parts = append(parts, fmt.Sprintf("%s(%s,rtt=%s)", m.name, state, rtt))
	})
	return strings.Join(parts, ", ")
}

// State is one upstream in the current try order. RTT is the EWMA; it is meaningful when Measured.
type State struct {
	Name     string
	Up       bool
	RTT      time.Duration // meaningful when Measured
	Measured bool
}

// Outage is whether every upstream is down. DownSince and Cause are set only while State is down.
// Last is the previous completed outage; it stays through a later one until that one recovers,
// and it is nil until the first recovery.
type Outage struct {
	State     string // "up" or "down"
	DownSince *time.Time
	Cause     string
	Last      *LastOutage
}

// LastOutage is one finished interval in which every upstream was down.
type LastOutage struct {
	StartedAt     time.Time
	EndedAt       time.Time
	Duration      time.Duration
	Cause         string
	FailedQueries int
}

// States returns every upstream in the current try order (as Order), with health and the EWMA.
func (c *Chain) States() []State {
	out := make([]State, 0, len(c.list))
	c.each(func(m *member) {
		out = append(out, State{Name: m.name, Up: !m.down, RTT: m.ewma, Measured: m.measured})
	})
	return out
}

// Outage returns a copy of the chain-wide all-down state.
func (c *Chain) Outage() Outage {
	c.mu.Lock()
	defer c.mu.Unlock()
	o := Outage{State: outageUp}
	if c.downSince != nil {
		t := *c.downSince
		o.State = outageDown
		o.DownSince = &t
		o.Cause = c.cause
	}
	if c.lastOutage != nil {
		cp := *c.lastOutage
		o.Last = &cp
	}
	return o
}

// allDown reports every member down. An empty chain is not. Caller holds c.mu.
func (c *Chain) allDown() bool {
	if len(c.list) == 0 {
		return false
	}
	for _, m := range c.list {
		if !m.down {
			return false
		}
	}
	return true
}

// succeeded records an exchange that returned a response; sample adds its RTT to the EWMA.
// The all-up line is logged before Unlock, in the same critical section as the transition.
func (c *Chain) succeeded(m *member, rtt time.Duration, sample bool) {
	c.mu.Lock()
	wasAllDown := c.allDown()
	wasDown := m.down
	m.fails, m.down = 0, false
	if sample {
		if m.measured {
			m.ewma = time.Duration(ewmaAlpha*float64(rtt) + (1-ewmaAlpha)*float64(m.ewma))
		} else {
			m.ewma, m.measured = rtt, true
		}
	}
	var (
		logAllUp bool
		dur      time.Duration
		n        int
		cause    string
	)
	if wasAllDown && !c.allDown() {
		end := c.now()
		start := end
		if c.downSince != nil {
			start = *c.downSince
		}
		dur = end.Sub(start)
		n = c.failedQueries
		cause = c.cause
		c.lastOutage = &LastOutage{
			StartedAt: start, EndedAt: end, Duration: dur, Cause: cause, FailedQueries: n,
		}
		c.downSince = nil
		c.cause = ""
		c.failedQueries = 0
		logAllUp = true
	}
	if logAllUp {
		c.log.Info("all up", "duration", dur, "failed_queries", n, "cause", cause)
	}
	c.mu.Unlock()
	if wasDown {
		c.log.Info("upstream up", "upstream", m.name)
	}
}

// failed records a transport failure. The all-down edge is this call flipping the last member
// to down, not the first error: one warning per outage. The edge line is logged before Unlock,
// so a recovery cannot emit all up first. The member line is logged after Unlock.
func (c *Chain) failed(m *member, err error) {
	c.mu.Lock()
	wasAllDown := c.allDown()
	m.fails++
	becameDown := !m.down && m.fails >= healthFailures
	if becameDown {
		m.down = true
	}
	var cause, detail string
	logAllDown := false
	if becameDown && !wasAllDown && c.allDown() {
		now := c.now()
		c.downSince = &now
		c.cause = outageCause(err)
		// Cleared here so the Exchange that opened the outage, which increments after
		// failed returns, is the first counted query. Probes do not increment.
		c.failedQueries = 0
		cause, detail = c.cause, outageDetail(c.cause)
		logAllDown = true
	}
	if logAllDown {
		c.log.Warn("all down", "cause", cause, "detail", detail)
	}
	c.mu.Unlock()
	if becameDown {
		c.log.Warn("upstream down", "upstream", m.name, "error", err)
	}
}

// SetOnAttempt registers fn, called once per failed attempt inside Exchange and not from probe.
// upstream is the member's name; kind is timeout, transport, servfail or refused. A nil fn
// disables it. fn runs without Chain's lock.
func (c *Chain) SetOnAttempt(fn func(upstream, kind string)) {
	c.mu.Lock()
	c.onAttempt = fn
	c.mu.Unlock()
}

func (c *Chain) noteAttempt(upstream, kind string) {
	c.mu.Lock()
	fn := c.onAttempt
	c.mu.Unlock()
	if fn != nil {
		fn(upstream, kind)
	}
}

// attemptKind classifies a transport error. A cancelled caller is not an attempt; the caller skips it.
func attemptKind(err error) string {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return attemptTimeout
	}
	return attemptTransport
}

// outageCause classifies the error on the call that flipped the chain to all-down.
// First match: ENETUNREACH (not EHOSTUNREACH or ENETDOWN), the attemptKind timeout
// predicate, ECONNREFUSED, a TLS handshake that is not a dial OpError, else transport.
// A DoT dial that fails with ENETUNREACH is no route, not tls.
func outageCause(err error) string {
	if errors.Is(err, syscall.ENETUNREACH) {
		return outageNoRoute
	}
	if attemptKind(err) == attemptTimeout {
		return attemptTimeout
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return attemptRefused
	}
	if tlsHandshake(err) {
		return outageTLS
	}
	return attemptTransport
}

func outageDetail(cause string) string {
	switch cause {
	case outageNoRoute:
		return "no IPv6 route to the upstream"
	case attemptTimeout:
		return "upstream timed out"
	case attemptRefused:
		return "upstream refused the connection"
	case outageTLS:
		return "tls handshake failed"
	default:
		return "upstream transport failed"
	}
}

// tlsHandshake is a handshake failure that is not a dial. A dial *net.OpError stays
// no route, timeout, refused or transport, even when a wrapped error mentions tls.
// A remote alert is classified by type: tls.AlertError where Go wraps one, or
// *net.OpError with Op "remote error" (crypto/tls on TCP; the inner alert type
// is not exported). The Error text is not consulted for that case.
func tlsHandshake(err error) bool {
	if err == nil {
		return false
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return false
	}
	var cv *tls.CertificateVerificationError
	if errors.As(err, &cv) {
		return true
	}
	var rh tls.RecordHeaderError
	if errors.As(err, &rh) {
		return true
	}
	var alert tls.AlertError
	if errors.As(err, &alert) {
		return true
	}
	if op != nil && op.Op == "remote error" {
		return true
	}
	return strings.HasPrefix(err.Error(), "tls:")
}

// noteFailedQuery counts an Exchange about to return "all upstreams failed" while every
// member is down. A cancelled caller does not count; probes do not call this.
func (c *Chain) noteFailedQuery(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	c.mu.Lock()
	if c.allDown() {
		c.failedQueries++
	}
	c.mu.Unlock()
}

// Exchange implements Exchanger. When every upstream failed it returns the last response received
// (SERVFAIL or REFUSED) if any, else an error. The upstream that answered is recorded in ctx's
// Route.
func (c *Chain) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	var last *dns.Msg
	var lastName string
	var errs []error
	for _, m := range c.order() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		actx, cancel := context.WithTimeout(ctx, c.timeout)
		start := c.now()
		r, err := m.ex.Exchange(actx, q)
		rtt := c.now().Sub(start)
		cancel()
		if err == nil {
			err = checkReply(q, r)
		}
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: %w", m.name, err))
			c.log.Debug("upstream attempt failed", "upstream", m.name, "error", err)
			if ctx.Err() == nil { // a cancelled caller says nothing about the upstream
				c.failed(m, err)
				c.noteAttempt(m.name, attemptKind(err))
			}
		case r.Rcode == dns.RcodeServerFailure || r.Rcode == dns.RcodeRefused:
			last, lastName = r, m.name
			c.log.Debug("upstream attempt failed", "upstream", m.name, "rcode", dns.RcodeToString[r.Rcode])
			c.succeeded(m, rtt, false)
			if r.Rcode == dns.RcodeRefused {
				c.noteAttempt(m.name, attemptRefused)
			} else {
				c.noteAttempt(m.name, attemptServfail)
			}
		default:
			c.succeeded(m, rtt, true)
			c.log.Debug("upstream answered", "upstream", m.name, "rtt", rtt, "rcode", dns.RcodeToString[r.Rcode])
			SetRoute(ctx, SourceUpstream, m.name)
			return r, nil
		}
	}
	if last != nil {
		SetRoute(ctx, SourceUpstream, lastName)
		return last, nil
	}
	if len(errs) == 0 {
		errs = append(errs, errors.New("no upstreams"))
	}
	c.noteFailedQuery(ctx)
	return nil, fmt.Errorf("all upstreams failed: %w", errors.Join(errs...))
}

// checkReply rejects a reply that cannot be the answer to q: not a response, or a question that
// differs from the query's (qname case-insensitive, qtype, qclass). An empty question section is
// allowed on a non-NOERROR rcode. The chain treats the failure like a transport error of that
// upstream: next upstream, nothing cached.
func checkReply(q, r *dns.Msg) error {
	if !r.Response {
		return errors.New("reply is not a response")
	}
	if len(r.Question) == 0 && r.Rcode != dns.RcodeSuccess {
		return nil
	}
	if len(r.Question) != 1 || len(q.Question) != 1 {
		return fmt.Errorf("reply has %d questions, want %d", len(r.Question), len(q.Question))
	}
	a, b := q.Question[0], r.Question[0]
	if !strings.EqualFold(a.Name, b.Name) || a.Qtype != b.Qtype || a.Qclass != b.Qclass {
		return fmt.Errorf("reply question %s does not match query %s", b.Name, a.Name)
	}
	return nil
}

// probe sends ". IN NS" to one upstream: a response marks it up (and samples its RTT unless it is
// SERVFAIL or REFUSED), an error counts as a transport failure.
func (c *Chain) probe(ctx context.Context, m *member) {
	q := new(dns.Msg)
	q.SetQuestion(".", dns.TypeNS)
	actx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	start := c.now()
	r, err := m.ex.Exchange(actx, q)
	rtt := c.now().Sub(start)
	if err == nil {
		err = checkReply(q, r)
	}
	if err != nil {
		c.log.Debug("upstream probe failed", "upstream", m.name, "error", err)
		if ctx.Err() == nil {
			c.failed(m, err)
		}
		return
	}
	c.succeeded(m, rtt, r.Rcode != dns.RcodeServerFailure && r.Rcode != dns.RcodeRefused)
}

// ProbeAll probes every upstream concurrently, down ones included, and returns when all are done.
func (c *Chain) ProbeAll(ctx context.Context) {
	c.mu.Lock()
	ms := append([]*member(nil), c.list...)
	c.mu.Unlock()
	var wg sync.WaitGroup
	for _, m := range ms {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.probe(ctx, m)
		}()
	}
	wg.Wait()
}

// Run probes once right away and then every health interval until ctx is done.
func (c *Chain) Run(ctx context.Context) {
	c.ProbeAll(ctx)
	t := time.NewTicker(c.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.ProbeAll(ctx)
		}
	}
}
