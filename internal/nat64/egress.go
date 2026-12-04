package nat64

import (
	"sync"
	"time"

	"github.com/venus-8/circle6/internal/nat64/stats"
)

// EgressMinutes is the /v1/status egress window: the current minute and the four before it.
const EgressMinutes = 5

const (
	egressOK = iota
	egressFailed
	egressWidth
)

// EgressView is the egress object of GET /v1/status. The dial counts are the window; the last_*
// fields are since start and stay null until the first event of that kind. A later success does
// not clear last_error.
type EgressView struct {
	Minutes      int     `json:"minutes"`
	DialsOK      int64   `json:"dials_ok"`
	DialsFailed  int64   `json:"dials_failed"`
	LastOKAt     *string `json:"last_ok_at"`
	LastFailedAt *string `json:"last_failed_at"`
	LastError    *string `json:"last_error"`
}

// egress counts TCP dials and UDP socket opens. Refusals and cap drops are not dials. Not gated
// by metrics. The lock is once per dial, never per packet.
type egress struct {
	now  func() time.Time
	ring *stats.CounterRing

	mu                 sync.Mutex
	lastOK, lastFailed time.Time
	lastErr            string
}

func newEgress(now func() time.Time) *egress {
	if now == nil {
		now = time.Now
	}
	return &egress{now: now, ring: stats.NewCounterRing(EgressMinutes, egressWidth)}
}

// note records one dial. ok false stores err as the latest failure; err may be nil.
func (e *egress) note(ok bool, err error) {
	if e == nil {
		return
	}
	now := e.now()
	kind := egressFailed
	if ok {
		kind = egressOK
	}
	e.ring.AddAt(now, kind, 1)
	e.mu.Lock()
	defer e.mu.Unlock()
	if ok {
		e.lastOK = now
		return
	}
	e.lastFailed = now
	if err != nil {
		e.lastErr = err.Error()
	}
}

func (e *egress) view() EgressView {
	if e == nil {
		return EgressView{Minutes: EgressMinutes}
	}
	now := e.now()
	sum := e.ring.Sum(EgressMinutes, now)
	e.mu.Lock()
	defer e.mu.Unlock()
	return EgressView{
		Minutes:      EgressMinutes,
		DialsOK:      sum[egressOK],
		DialsFailed:  sum[egressFailed],
		LastOKAt:     timePtr(e.lastOK),
		LastFailedAt: timePtr(e.lastFailed),
		LastError:    strPtr(e.lastErr),
	}
}

// Egress is the egress object of /v1/status.
func (p *Proxy) Egress() EgressView {
	if p == nil || p.egress == nil {
		return EgressView{Minutes: EgressMinutes}
	}
	return p.egress.view()
}
