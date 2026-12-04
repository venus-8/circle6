package stats

import (
	"cmp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// ErrorMinutes is the /v1/errors window: the current minute and the four before it.
	// api.ErrorsMinutes reports the same number.
	ErrorMinutes = 5
	// errorUpstreamCap is the distinct upstream names kept in one bucket. A new name past it
	// counts in UpstreamsOther; an existing name still increments.
	errorUpstreamCap = 64
	// errorDomainN is how many domain keys Snapshot returns. The per-bucket cap is TopCap.
	errorDomainN = 10
)

// Kinds NoteAttempt accepts. Anything else, including an empty kind, adds nothing.
const (
	KindTimeout   = "timeout"
	KindTransport = "transport"
	KindServfail  = "servfail"
	KindRefused   = "refused"
)

var errorKinds = [4]string{KindTimeout, KindTransport, KindServfail, KindRefused}

func errorKind(kind string) (int, bool) {
	switch kind {
	case KindTimeout:
		return 0, true
	case KindTransport:
		return 1, true
	case KindServfail:
		return 2, true
	case KindRefused:
		return 3, true
	default:
		return 0, false
	}
}

// UpstreamCount is one upstream's failed attempts in the window.
type UpstreamCount struct {
	Upstream string
	Errors   int64
}

// TypeCount is one failure kind's count in the window.
type TypeCount struct {
	Type  string
	Count int64
}

// ErrorSnapshot is the last ErrorMinutes minutes, plus AttemptsTotal. Slices are never nil.
// Upstreams and Types omit zero counts. Domains is the top errorDomainN keys; DomainsOther is the
// cap overflow and DomainsTotal is every client error in the window. UpstreamsOther is attempt
// events whose name did not fit a full bucket. AttemptsTotal is failed attempts since start; the
// ring reset does not clear it.
type ErrorSnapshot struct {
	Upstreams      []UpstreamCount
	Types          []TypeCount
	Domains        []TopItem
	DomainsOther   int64
	DomainsTotal   int64
	UpstreamsOther int64
	AttemptsTotal  int64
}

type errBucket struct {
	minute        int64 // wall-clock minute (Unix seconds / 60); 0 = never used
	upstreams     map[string]int64
	upstreamOther int64
	types         [4]int64
	domains       topMap
}

func (b *errBucket) reset() {
	clear(b.upstreams)
	b.upstreamOther = 0
	b.types = [4]int64{}
	b.domains.reset()
}

// Errors is a ring of ErrorMinutes one-minute buckets: failed attempts (by upstream and by kind)
// and client queries that ended SERVFAIL or REFUSED. Separate from Top because one query can fail
// several attempts, and a cache refresh has no client query.
type Errors struct {
	now func() time.Time

	mu       sync.Mutex
	buckets  [ErrorMinutes]errBucket
	attempts int64 // NoteAttempt calls that passed the name and kind checks, since start
}

// NewErrors returns an empty ring; now is the wall clock (time.Now in production).
func NewErrors(now func() time.Time) *Errors {
	e := &Errors{now: now}
	for i := range e.buckets {
		e.buckets[i].upstreams = map[string]int64{}
		e.buckets[i].domains.counts = map[string]int64{}
	}
	return e
}

// NoteAttempt counts one failed attempt in the current minute. An empty upstream, an empty kind
// or an unknown kind adds nothing. The type count includes events whose upstream name overflowed.
func (e *Errors) NoteAttempt(upstream, kind string) {
	if upstream == "" || kind == "" {
		return
	}
	ki, ok := errorKind(kind)
	if !ok {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.attempts++
	b := e.bucket()
	b.types[ki]++
	if addCapped(b.upstreams, upstream, errorUpstreamCap) {
		b.upstreamOther++
	}
}

// NoteQueryError counts one client query whose reply was SERVFAIL or REFUSED. qname is
// lowercased; empty adds nothing. A new name on a full bucket counts in Other and Total only.
func (e *Errors) NoteQueryError(qname string) {
	if qname == "" {
		return
	}
	key := strings.ToLower(qname)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.bucket().domains.add(key)
}

// bucket is the current minute's slot, cleared when the slot is reused. Caller holds e.mu.
func (e *Errors) bucket() *errBucket {
	minute := e.now().Unix() / 60
	b := &e.buckets[minute%ErrorMinutes]
	if b.minute != minute {
		b.minute = minute
		b.reset()
	}
	return b
}

// addCapped increments key, or reports overflow when key is new and the map is full.
func addCapped(counts map[string]int64, key string, cap int) (overflow bool) {
	if _, ok := counts[key]; ok || len(counts) < cap {
		counts[key]++
		return false
	}
	return true
}

// Snapshot merges the current minute and the previous ErrorMinutes-1. Slices are never nil.
func (e *Errors) Snapshot() ErrorSnapshot {
	cur := e.now().Unix() / 60
	up := map[string]int64{}
	dom := map[string]int64{}
	var types [4]int64
	var snap ErrorSnapshot
	e.mu.Lock()
	snap.AttemptsTotal = e.attempts
	for i := range e.buckets {
		b := &e.buckets[i]
		if b.minute == 0 || b.minute > cur || b.minute <= cur-int64(ErrorMinutes) {
			continue
		}
		snap.UpstreamsOther += b.upstreamOther
		snap.DomainsOther += b.domains.other
		snap.DomainsTotal += b.domains.total
		for k, c := range b.upstreams {
			up[k] += c
		}
		for k, c := range b.domains.counts {
			dom[k] += c
		}
		for k, c := range b.types {
			types[k] += c
		}
	}
	e.mu.Unlock()

	snap.Upstreams = make([]UpstreamCount, 0, len(up))
	for name, c := range up {
		if c > 0 {
			snap.Upstreams = append(snap.Upstreams, UpstreamCount{Upstream: name, Errors: c})
		}
	}
	slices.SortFunc(snap.Upstreams, func(a, b UpstreamCount) int {
		return cmp.Or(cmp.Compare(b.Errors, a.Errors), strings.Compare(a.Upstream, b.Upstream))
	})

	snap.Types = make([]TypeCount, 0, len(errorKinds))
	for i, name := range errorKinds {
		if types[i] > 0 {
			snap.Types = append(snap.Types, TypeCount{Type: name, Count: types[i]})
		}
	}
	slices.SortFunc(snap.Types, func(a, b TypeCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Type, b.Type))
	})

	snap.Domains = topN(dom, errorDomainN)
	return snap
}

// topN returns at most n keys, count descending then key ascending. The result is never nil.
func topN(counts map[string]int64, n int) []TopItem {
	items := make([]TopItem, 0, len(counts))
	for key, c := range counts {
		if c > 0 {
			items = append(items, TopItem{Key: key, Count: c})
		}
	}
	slices.SortFunc(items, func(a, b TopItem) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Key, b.Key))
	})
	if len(items) > n {
		items = items[:n]
	}
	return items
}
