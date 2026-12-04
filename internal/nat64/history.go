package nat64

import (
	"sync"
	"time"

	"github.com/venus-8/circle6/internal/nat64/stats"
)

// History counters, in the order of a bucket row. Bytes are not added from the packet path:
// they are the delta of the atomic totals, folded when the minute ends or the ring is read.
const (
	histTCP = iota
	histUDP
	histTo
	histFrom
	histRefused
	histDial
	histCap
	histPing
	histWidth
)

// HistBucket is one minute of GET /v1/history. Counts are the same events as the *_total
// counters; Pings is pings_total.
type HistBucket struct {
	Minute        string `json:"minute"`
	FlowsTCP      int64  `json:"flows_tcp"`
	FlowsUDP      int64  `json:"flows_udp"`
	BytesToIPv4   int64  `json:"bytes_to_ipv4"`
	BytesFromIPv4 int64  `json:"bytes_from_ipv4"`
	Refused       int64  `json:"refused"`
	DialFailed    int64  `json:"dial_failed"`
	CapDropped    int64  `json:"cap_dropped"`
	Pings         int64  `json:"pings"`
}

// HistoryView is the body of GET /v1/history. Minutes is the requested window, not the number
// of buckets. Buckets is never nil.
type HistoryView struct {
	Minutes int          `json:"minutes"`
	Buckets []HistBucket `json:"buckets"`
}

// history is the 60-minute ring. on is the minute metrics were turned on; 0 means off.
// baseTo and baseFrom are the atomic byte totals at the last fold.
type history struct {
	mu               sync.Mutex
	ring             *stats.CounterRing
	on               int64
	baseTo, baseFrom int64
}

func newHistory() *history {
	return &history{ring: stats.NewCounterRing(stats.TopMinutes, histWidth)}
}

// start begins an empty window at now. to and from are the current byte totals, so bytes that
// were counted before the switch are not folded in.
func (h *history) start(now time.Time, to, from int64) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ring.Reset()
	h.on = now.Unix() / 60
	h.baseTo, h.baseFrom = to, from
}

// drop forgets the ring. to and from become the new baseline.
func (h *history) drop(to, from int64) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.on = 0
	h.ring.Reset()
	h.baseTo, h.baseFrom = to, from
}

// note records one non-byte event and folds byte deltas into now's minute. kind < 0 only folds.
// A negative byte delta (the totals were zeroed) moves the baseline and adds nothing.
func (h *history) note(kind int, n int64, now time.Time, to, from int64) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.foldLocked(now, to, from)
	if h.on == 0 || kind < 0 || n <= 0 {
		return
	}
	h.ring.AddAt(now, kind, n)
}

// fold attributes the byte delta to now's minute. The minute-boundary sampler passes the last
// instant of the minute that just ended.
func (h *history) fold(now time.Time, to, from int64) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.foldLocked(now, to, from)
	h.mu.Unlock()
}

func (h *history) foldLocked(now time.Time, to, from int64) {
	if h.on == 0 {
		h.baseTo, h.baseFrom = to, from
		return
	}
	dt, df := to-h.baseTo, from-h.baseFrom
	h.baseTo, h.baseFrom = to, from
	if dt > 0 {
		h.ring.AddAt(now, histTo, dt)
	}
	if df > 0 {
		h.ring.AddAt(now, histFrom, df)
	}
}

func (h *history) view(minutes int, now time.Time, to, from int64) HistoryView {
	if minutes < 1 {
		minutes = 1
	}
	if minutes > stats.TopMinutes {
		minutes = stats.TopMinutes
	}
	out := HistoryView{Minutes: minutes, Buckets: []HistBucket{}}
	if h == nil {
		return out
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.foldLocked(now, to, from)
	if h.on == 0 {
		return out
	}
	mins, rows := h.ring.Window(minutes, h.on, now)
	if len(mins) == 0 {
		return out
	}
	out.Buckets = make([]HistBucket, len(mins))
	for i, m := range mins {
		row := rows[i]
		out.Buckets[i] = HistBucket{
			Minute:        time.Unix(m*60, 0).UTC().Format(time.RFC3339),
			FlowsTCP:      row[histTCP],
			FlowsUDP:      row[histUDP],
			BytesToIPv4:   row[histTo],
			BytesFromIPv4: row[histFrom],
			Refused:       row[histRefused],
			DialFailed:    row[histDial],
			CapDropped:    row[histCap],
			Pings:         row[histPing],
		}
	}
	return out
}

// watchHistory folds byte deltas into the minute that just ended, once per wall-clock minute,
// until ctx ends. The packet path never takes the history lock; this is the boundary sampler.
func (p *Proxy) watchHistory() {
	defer p.wg.Done()
	for {
		now := p.now()
		next := now.Truncate(time.Minute).Add(time.Minute)
		wait := next.Sub(now)
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		t := time.NewTimer(wait)
		select {
		case <-p.ctx.Done():
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
			return
		case <-t.C:
			p.hist.fold(next.Add(-time.Nanosecond), p.ctr.bytesTo.Load(), p.ctr.bytesFrom.Load())
		}
	}
}

// History is the body of GET /v1/history. While metrics are off the buckets are empty; the
// handler answers 409 before calling this.
func (p *Proxy) History(minutes int) HistoryView {
	if p == nil || p.hist == nil {
		if minutes < 1 {
			minutes = 1
		}
		return HistoryView{Minutes: minutes, Buckets: []HistBucket{}}
	}
	return p.hist.view(minutes, p.now(), p.ctr.bytesTo.Load(), p.ctr.bytesFrom.Load())
}
