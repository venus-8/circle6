// Package cache is an upstream.Exchanger that answers from memory while a response's TTL lasts.
// It wraps the chain, so DNS64 sub-queries are cached too. The TTL is always respected: an expired
// entry is deleted and never served. Positive entries that clients keep using are re-fetched in the
// background at half of their TTL (then at half of the remainder after a failure); negative entries
// live a fixed NegativeTTL. Entries are stored packed, so the byte limit tracks real memory; LRU
// eviction keeps the total under the limit.
package cache

import (
	"container/heap"
	"container/list"
	"context"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/upstream"
)

const (
	// NegativeTTL is how long NXDOMAIN and NOERROR-without-answer responses are cached. Fixed by
	// owner decision: the SOA of a negative answer is ignored.
	NegativeTTL = 5 * time.Second

	// MaxRefreshInFlight bounds the concurrent background refreshes.
	MaxRefreshInFlight = 8

	// minRetryGap is the least time between two refresh attempts of one entry.
	minRetryGap = time.Second

	// entryOverhead is the fixed accounting charge per entry on top of the packed message, the packed
	// query and the key: the entry struct, the map slot, the list element and the heap slot.
	entryOverhead = 256
)

type kind uint8

const (
	kindNone kind = iota // not cacheable
	kindPositive
	kindNegative
)

type entry struct {
	key     string
	kind    kind
	packed  []byte // the response
	query   []byte // the packed query a refresh re-asks; positive entries only
	stored  time.Time
	expires time.Time
	size    int

	// Guarded by Cache.mu.
	used bool          // served at least once since stored or last refreshed
	due  time.Time     // next scheduler action: a refresh attempt, or expiry
	hidx int           // index in the due heap, -1 when not in it
	el   *list.Element // position in the LRU list
	dead bool          // removed from the cache
}

// Cache caches successful and negative answers of next, class IN only.
type Cache struct {
	next upstream.Exchanger
	now  func() time.Time
	max  int
	log  *slog.Logger

	mu   sync.Mutex
	used int
	lru  *list.List // front is the most recently used; values are *entry
	idx  map[string]*entry
	due  dueHeap

	wake chan struct{} // 1-buffered; the scheduler re-reads the heap top
	sem  chan struct{} // refreshes in flight
	wg   sync.WaitGroup
}

// New returns a cache over next holding at most maxBytes (packed messages, keys and per-entry
// overhead). maxBytes <= 0 caches nothing. log receives the debug line of every refresh; nil
// discards it. Run must be started for refreshes and active expiry.
func New(next upstream.Exchanger, maxBytes int, log *slog.Logger) *Cache {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Cache{
		next: next, now: time.Now, max: maxBytes, log: log,
		lru: list.New(), idx: map[string]*entry{},
		wake: make(chan struct{}, 1), sem: make(chan struct{}, MaxRefreshInFlight),
	}
}

// Exchange implements upstream.Exchanger. A hit is a copy with TTLs decremented by the whole
// seconds spent in the cache and the ID and question of q; the source is recorded in ctx's Route.
// Anything that is not a plain class IN query goes straight to next.
func (c *Cache) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	if c.max <= 0 || len(q.Question) != 1 || q.Question[0].Qclass != dns.ClassINET || q.Opcode != dns.OpcodeQuery {
		return c.next.Exchange(ctx, q)
	}
	key := keyOf(q)
	if r := c.get(key, q); r != nil {
		upstream.SetRoute(ctx, upstream.SourceCache, "")
		return r, nil
	}
	r, err := c.next.Exchange(ctx, q)
	if err == nil {
		c.put(key, q, r)
	}
	return r, err
}

// keyOf is lowercased qname, qtype, qclass, DO and CD.
func keyOf(q *dns.Msg) string {
	qs := q.Question[0]
	var flags byte
	if opt := q.IsEdns0(); opt != nil && opt.Do() {
		flags |= 1
	}
	if q.CheckingDisabled {
		flags |= 2
	}
	var b strings.Builder
	b.WriteString(strings.ToLower(qs.Name))
	b.Write([]byte{0, byte(qs.Qtype >> 8), byte(qs.Qtype), byte(qs.Qclass >> 8), byte(qs.Qclass), flags})
	return b.String()
}

// classify decides how r is cached. Positive is NOERROR with at least one answer, its TTL the
// smallest answer TTL (OPT excluded), 0 meaning not cacheable. Negative is NXDOMAIN or NOERROR with
// no answer. Everything else (SERVFAIL, REFUSED, other rcodes, truncation, errors) is kindNone.
func classify(r *dns.Msg, err error) (kind, uint32) {
	if err != nil || r == nil || r.Truncated {
		return kindNone, 0
	}
	switch r.Rcode {
	case dns.RcodeNameError:
		return kindNegative, 0
	case dns.RcodeSuccess:
	default:
		return kindNone, 0
	}
	ttl, n := ^uint32(0), 0
	for _, rr := range r.Answer {
		if rr.Header().Rrtype == dns.TypeOPT {
			continue
		}
		ttl = min(ttl, rr.Header().Ttl)
		n++
	}
	switch {
	case n == 0:
		return kindNegative, 0
	case ttl == 0:
		return kindNone, 0
	}
	return kindPositive, ttl
}

// build packs the entry for response r to query q, or returns nil when it cannot be packed. r and
// q are not modified.
func build(key string, q, r *dns.Msg, k kind, ttl uint32, now time.Time) *entry {
	packed, err := pack(r)
	if err != nil {
		return nil
	}
	e := &entry{key: key, kind: k, packed: packed, stored: now, hidx: -1}
	if k == kindNegative {
		e.expires = now.Add(NegativeTTL)
		e.due = e.expires
	} else {
		if e.query, err = pack(q); err != nil {
			return nil
		}
		life := time.Duration(ttl) * time.Second
		e.expires = now.Add(life)
		e.due = now.Add(life / 2)
	}
	e.size = len(e.packed) + len(e.query) + len(key) + entryOverhead
	return e
}

func pack(m *dns.Msg) ([]byte, error) {
	was := m.Compress
	m.Compress = true
	defer func() { m.Compress = was }()
	return m.Pack()
}

func (c *Cache) put(key string, q, r *dns.Msg) {
	k, ttl := classify(r, nil)
	if k == kindNone {
		return
	}
	e := build(key, q, r, k, ttl, c.now())
	if e == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.addLocked(e, false)
}

// addLocked stores e under its key, replacing any entry there, and evicts from the LRU tail until
// the total fits. keepPos puts e where the replaced entry was in the LRU order (a refresh is not a
// use) instead of at the front. An entry larger than the whole limit is not stored.
func (c *Cache) addLocked(e *entry, keepPos bool) {
	old := c.idx[e.key]
	if e.size > c.max {
		if old != nil {
			c.removeLocked(old)
		}
		return
	}
	if old != nil && keepPos {
		e.el = c.lru.InsertAfter(e, old.el)
	} else {
		e.el = c.lru.PushFront(e)
	}
	c.idx[e.key] = e
	c.used += e.size
	heap.Push(&c.due, e)
	if old != nil {
		c.removeLocked(old)
	}
	for c.used > c.max {
		victim := c.lru.Back()
		if victim.Value.(*entry) == e {
			victim = victim.Prev()
		}
		if victim == nil {
			break
		}
		c.removeLocked(victim.Value.(*entry))
	}
	c.kick()
}

// removeLocked deletes e from the LRU, the index and the due heap, which cancels its pending refresh.
func (c *Cache) removeLocked(e *entry) {
	if e.dead {
		return
	}
	e.dead = true
	c.lru.Remove(e.el)
	if c.idx[e.key] == e {
		delete(c.idx, e.key)
	}
	if e.hidx >= 0 {
		heap.Remove(&c.due, e.hidx)
	}
	c.used -= e.size
}

// get returns a fresh copy for q, or nil on a miss or an expired entry (which is deleted).
func (c *Cache) get(key string, q *dns.Msg) *dns.Msg {
	now := c.now()
	c.mu.Lock()
	e, ok := c.idx[key]
	if !ok {
		c.mu.Unlock()
		return nil
	}
	if !now.Before(e.expires) {
		c.removeLocked(e)
		c.mu.Unlock()
		return nil
	}
	e.used = true
	c.lru.MoveToFront(e.el)
	c.mu.Unlock()

	r := new(dns.Msg)
	if err := r.Unpack(e.packed); err != nil {
		return nil
	}
	elapsed := uint32(now.Sub(e.stored) / time.Second)
	for _, rrs := range [][]dns.RR{r.Answer, r.Ns, r.Extra} {
		for _, rr := range rrs {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT {
				continue
			}
			h.Ttl -= min(h.Ttl, elapsed)
		}
	}
	r.Id = q.Id
	r.Question = append(r.Question[:0:0], q.Question...)
	return r
}

// Len returns the number of entries and the accounted bytes.
func (c *Cache) Len() (entries, bytes int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len(), c.used
}

// Run is the scheduler: it starts due refreshes (at most MaxRefreshInFlight at once) and deletes
// expired entries until ctx is done, then waits for the refreshes in flight, which share ctx.
func (c *Cache) Run(ctx context.Context) {
	defer c.wg.Wait()
	for {
		c.runDue(ctx)
		if ctx.Err() != nil {
			return
		}
		var timer <-chan time.Time
		var t *time.Timer
		if due, ok := c.nextDue(); ok {
			t = time.NewTimer(max(0, due.Sub(c.now())))
			timer = t.C
		}
		select {
		case <-ctx.Done():
		case <-timer:
		case <-c.wake:
		}
		if t != nil {
			t.Stop()
		}
	}
}

func (c *Cache) kick() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// nextDue is the time of the next scheduler action.
func (c *Cache) nextDue() (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.due) == 0 {
		return time.Time{}, false
	}
	return c.due[0].due, true
}

// runDue performs every action due at the current time. An expired entry is deleted. A positive
// entry at its refresh time is re-asked if it was used, else left to expire. It returns early when
// ctx is done while waiting for a refresh slot.
func (c *Cache) runDue(ctx context.Context) {
	for {
		c.mu.Lock()
		now := c.now()
		if len(c.due) == 0 || c.due[0].due.After(now) {
			c.mu.Unlock()
			return
		}
		e := c.due[0]
		if !now.Before(e.expires) {
			c.removeLocked(e)
			c.mu.Unlock()
			continue
		}
		// Park the entry at its expiry: a refresh result moves it, anything else lets it expire.
		e.due = e.expires
		heap.Fix(&c.due, e.hidx)
		refresh := e.kind == kindPositive && e.used
		c.mu.Unlock()
		if !refresh {
			continue
		}
		select {
		case c.sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		c.wg.Add(1)
		go c.refresh(ctx, e)
	}
}

// refresh re-asks the chain with the stored query and applies the result to e if e is still cached.
func (c *Cache) refresh(ctx context.Context, e *entry) {
	defer c.wg.Done()
	defer func() { <-c.sem }()

	q := new(dns.Msg)
	var r *dns.Msg
	err := q.Unpack(e.query)
	if err == nil {
		q.Id = dns.Id()
		r, err = c.next.Exchange(ctx, q)
	}
	k, ttl := classify(r, err)
	var ne *entry
	if k != kindNone {
		ne = build(e.key, q, r, k, ttl, c.now())
	}

	c.mu.Lock()
	if e.dead || ctx.Err() != nil {
		c.mu.Unlock()
		return
	}
	now := c.now()
	result, next := "failed", time.Time{}
	if ne != nil {
		c.addLocked(ne, true)
		result = "ok"
		if k == kindNegative {
			result = "negative"
		}
	} else {
		rem := e.expires.Sub(now)
		e.due = e.expires
		if half := rem / 2; half >= minRetryGap {
			e.due = now.Add(half)
		}
		heap.Fix(&c.due, e.hidx)
		next = e.due
		c.kick()
	}
	c.mu.Unlock()

	if len(q.Question) == 1 {
		args := []any{"qname", q.Question[0].Name, "qtype", dns.TypeToString[q.Question[0].Qtype], "result", result}
		if result == "failed" {
			args = append(args, "next", next.Format(time.RFC3339))
			switch {
			case err != nil:
				args = append(args, "error", err)
			case r != nil && r.Truncated:
				args = append(args, "error", "truncated answer")
			case r != nil:
				args = append(args, "rcode", dns.RcodeToString[r.Rcode])
			}
		}
		c.log.Debug("cache refresh", args...)
	}
}

// dueHeap is a min-heap of entries by due time; entry.hidx tracks the position.
type dueHeap []*entry

func (h dueHeap) Len() int           { return len(h) }
func (h dueHeap) Less(i, j int) bool { return h[i].due.Before(h[j].due) }
func (h dueHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].hidx, h[j].hidx = i, j
}
func (h *dueHeap) Push(x any) {
	e := x.(*entry)
	e.hidx = len(*h)
	*h = append(*h, e)
}
func (h *dueHeap) Pop() any {
	old := *h
	e := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	e.hidx = -1
	return e
}
