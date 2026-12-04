// Package capture records dns64 queries for clients holding GET /v1/capture.
// A query is stored only while at least one subscriber is connected. The ring is
// freed when the last subscriber leaves, under the same mutex Note takes, so a
// query that races the last leave is not retained and the next subscriber does
// not see the previous session. Capture is not the query log and not a metric.
package capture

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ringCap   = 4096
	ringAge   = 10 * time.Minute
	maxSubs   = 4
	queueCap  = 256
	pingEvery = 15 * time.Second
	writeWait = 5 * time.Second
)

var (
	errTooMany = errors.New("too many capture streams")
	errClosed  = errors.New("shutting down")
)

// row is one answered question. It is not a query-log line: no synthesized, listener, source or upstream.
type row struct {
	Time   time.Time
	Client netip.Addr
	QName  string
	QType  string
	RCode  string
}

// Hub is the shared ring and the per-subscriber queues.
// ping and ka are read when a stream starts; set them before a handler runs.
type Hub struct {
	ping time.Duration
	ka   net.KeepAliveConfig

	mu     sync.Mutex
	subs   map[*sub]struct{}
	ring   []row // nil iff there are no subscribers; live rows are ring[head:]
	head   int
	closed bool
}

type sub struct {
	ch        chan row
	dropped   atomic.Uint64
	done      chan struct{}
	filter    netip.Addr
	filterSet bool
}

// NewHub returns a hub with no subscribers and no ring.
func NewHub() *Hub {
	return &Hub{
		ping: pingEvery,
		ka: net.KeepAliveConfig{
			Enable:   true,
			Idle:     15 * time.Second,
			Interval: 5 * time.Second,
			Count:    3,
		},
		subs: map[*sub]struct{}{},
	}
}

// Note records one answered question. With no subscribers it returns without
// allocating a ring. It never blocks: a full queue drops the row for that
// subscriber only.
func (h *Hub) Note(client netip.Addr, qname, qtype, rcode string, at time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || len(h.subs) == 0 {
		return
	}
	client = client.Unmap().WithZone("")
	h.ring = append(h.ring, row{
		Time:   at.UTC(),
		Client: client,
		QName:  qname,
		QType:  qtype,
		RCode:  rcode,
	})
	h.trim(h.ring[len(h.ring)-1].Time)
	noted := h.ring[len(h.ring)-1]
	for s := range h.subs {
		if s.filterSet && s.filter != noted.Client {
			continue
		}
		select {
		case s.ch <- noted:
		default:
			s.dropped.Add(1)
		}
	}
}

// trim drops the oldest rows until the live ring is within the cap and the age window.
// now is the note just appended, so an older row is judged against that timestamp.
func (h *Hub) trim(now time.Time) {
	for h.head < len(h.ring) {
		overAge := now.Sub(h.ring[h.head].Time) >= ringAge
		overCap := len(h.ring)-h.head > ringCap
		if !overAge && !overCap {
			break
		}
		h.ring[h.head] = row{}
		h.head++
	}
	if h.head > 1024 && h.head*2 > len(h.ring) {
		h.ring = append([]row(nil), h.ring[h.head:]...)
		h.head = 0
	}
}

func (h *Hub) subscribe(filter netip.Addr, filtered bool) (*sub, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, errClosed
	}
	if len(h.subs) >= maxSubs {
		return nil, errTooMany
	}
	if h.ring == nil {
		h.ring = []row{}
		h.head = 0
	}
	s := &sub{
		ch:        make(chan row, queueCap),
		done:      make(chan struct{}),
		filter:    filter,
		filterSet: filtered,
	}
	h.subs[s] = struct{}{}
	return s, nil
}

// unsubscribe drops s. The last subscriber frees the ring before the lock is released,
// so a Note that runs next cannot retain the previous session.
func (h *Hub) unsubscribe(s *sub) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.subs, s)
	if len(h.subs) == 0 {
		h.ring = nil
		h.head = 0
	}
}

func (h *Hub) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

// Close ends every stream and frees the ring. A later subscribe is rejected.
func (h *Hub) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.closed = true
	for s := range h.subs {
		close(s.done)
	}
	h.subs = map[*sub]struct{}{}
	h.ring = nil
	h.head = 0
}
