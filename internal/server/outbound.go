package server

import (
	"sync"
	"time"

	"github.com/miekg/dns"
)

// resolveWarnEvery is the shortest gap between two "resolve failed" warnings. A resolver that is
// down fails every query; the warning would drown the log, so the rest are counted in the next line.
const resolveWarnEvery = 10 * time.Second

// warnLimiter lets one event through per interval and counts the ones it held back. The zero value
// is ready: interval resolveWarnEvery, clock time.Now.
type warnLimiter struct {
	mu         sync.Mutex
	every      time.Duration
	now        func() time.Time
	last       time.Time
	suppressed int
}

// allow reports whether the event may be logged now and how many were held back since the previous
// logged one.
func (l *warnLimiter) allow() (ok bool, suppressed int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	every, now := l.every, l.now
	if every == 0 {
		every = resolveWarnEvery
	}
	if now == nil {
		now = time.Now
	}
	t := now()
	if !l.last.IsZero() && t.Sub(l.last) < every {
		l.suppressed++
		return false, 0
	}
	l.last = t
	suppressed, l.suppressed = l.suppressed, 0
	return true, suppressed
}

// warnResolveFailed logs a query that ended in SERVFAIL because no answer could be produced, at
// most once per resolveWarnEvery; the line carries `suppressed` when earlier ones were held back.
func (s *Server) warnResolveFailed(qname string, err error) {
	ok, suppressed := s.resolveLog.allow()
	if !ok {
		return
	}
	args := []any{"qname", qname, "error", err}
	if suppressed > 0 {
		args = append(args, "suppressed", suppressed)
	}
	s.log.Warn("resolve failed", args...)
}

// upstreamQuery is the query the resolver sends on behalf of req: a copy with a fresh ID, RD set,
// and, for an EDNS client, an OPT that carries only the DO bit and our UDP size. Client EDNS
// options (client subnet, cookies, padding, ...) are not forwarded; DoT padding is added later.
func upstreamQuery(req *dns.Msg) *dns.Msg {
	up := req.Copy()
	up.Id = dns.Id()
	up.RecursionDesired = true
	if opt := up.IsEdns0(); opt != nil {
		do := opt.Do()
		extra := up.Extra[:0:0]
		for _, rr := range up.Extra {
			if rr.Header().Rrtype != dns.TypeOPT {
				extra = append(extra, rr)
			}
		}
		up.Extra = extra
		up.SetEdns0(advertisedUDPSize, do)
	}
	return up
}
