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
	// The nat64 API stamps the same number without importing this package.
	ErrorMinutes = 5
	// errorDomainN is how many destination and client keys FailureSnapshot returns.
	// The per-bucket cap is TopCap.
	errorDomainN = 10
)

// Kinds NoteFailure accepts. Anything else adds nothing. Order is the bucket index.
const (
	KindRefusedNonGlobal  = "refused_non_global"
	KindRefusedOwnAddress = "refused_own_address"
	KindCapDropped        = "cap_dropped"
	KindDialTimeout       = "dial_timeout"
	KindDialRefused       = "dial_refused"
	KindDialUnreachable   = "dial_unreachable"
	KindDialOther         = "dial_other"
)

var flowKinds = [7]string{
	KindRefusedNonGlobal, KindRefusedOwnAddress, KindCapDropped,
	KindDialTimeout, KindDialRefused, KindDialUnreachable, KindDialOther,
}

func flowKind(kind string) (int, bool) {
	for i, name := range flowKinds {
		if name == kind {
			return i, true
		}
	}
	return 0, false
}

// TypeCount is one failure kind's count in the window.
type TypeCount struct {
	Type  string
	Count int64
}

// FailureSnapshot is one count per refused, dropped or failed flow. Types omit zero counts.
// Destinations and Clients are the top errorDomainN keys (cap TopCap per minute). FailedTotal
// is every NoteFailure since the ring was created; a rotated minute does not clear it.
type FailureSnapshot struct {
	Types                                []TypeCount
	Destinations                         []TopItem
	DestinationsOther, DestinationsTotal int64
	Clients                              []TopItem
	ClientsOther, ClientsTotal           int64
	FailedTotal                          int64
}

type errBucket struct {
	minute       int64 // wall-clock minute (Unix seconds / 60); 0 = never used
	flowTypes    [7]int64
	destinations topMap
	clients      topMap
}

func (b *errBucket) reset() {
	b.flowTypes = [7]int64{}
	b.destinations.reset()
	b.clients.reset()
}

// Errors is a ring of ErrorMinutes one-minute buckets of refused, dropped and failed flows.
type Errors struct {
	now func() time.Time

	mu      sync.Mutex
	buckets [ErrorMinutes]errBucket
	failed  int64 // NoteFailure calls that passed the kind check, since start
}

// NewErrors returns an empty ring; now is the wall clock (time.Now in production).
func NewErrors(now func() time.Time) *Errors {
	e := &Errors{now: now}
	for i := range e.buckets {
		e.buckets[i].destinations.counts = map[string]int64{}
		e.buckets[i].clients.counts = map[string]int64{}
	}
	return e
}

// NoteFailure counts one refused, dropped or failed flow in the current minute. An unknown
// kind adds nothing. An empty destination or client still counts in that side's total and in
// FailedTotal, and is not stored as a key. The type count includes both.
func (e *Errors) NoteFailure(kind, destination, client string) {
	ki, ok := flowKind(kind)
	if !ok {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.failed++
	b := e.bucket()
	b.flowTypes[ki]++
	addFailureKey(&b.destinations, destination)
	addFailureKey(&b.clients, client)
}

// addFailureKey counts one failure. An empty key counts in total only, not as a stored key and
// not as cap overflow.
func addFailureKey(m *topMap, key string) {
	if key == "" {
		m.total++
		return
	}
	m.add(key)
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

// FailureSnapshot merges the current minute and the previous ErrorMinutes-1 of NoteFailure.
// Slices are never nil.
func (e *Errors) FailureSnapshot() FailureSnapshot {
	cur := e.now().Unix() / 60
	dst := map[string]int64{}
	cl := map[string]int64{}
	var types [7]int64
	var snap FailureSnapshot
	e.mu.Lock()
	snap.FailedTotal = e.failed
	for i := range e.buckets {
		b := &e.buckets[i]
		if b.minute == 0 || b.minute > cur || b.minute <= cur-int64(ErrorMinutes) {
			continue
		}
		snap.DestinationsOther += b.destinations.other
		snap.DestinationsTotal += b.destinations.total
		snap.ClientsOther += b.clients.other
		snap.ClientsTotal += b.clients.total
		for k, c := range b.destinations.counts {
			dst[k] += c
		}
		for k, c := range b.clients.counts {
			cl[k] += c
		}
		for k, c := range b.flowTypes {
			types[k] += c
		}
	}
	e.mu.Unlock()

	snap.Types = make([]TypeCount, 0, len(flowKinds))
	for i, name := range flowKinds {
		if types[i] > 0 {
			snap.Types = append(snap.Types, TypeCount{Type: name, Count: types[i]})
		}
	}
	slices.SortFunc(snap.Types, func(a, b TypeCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Type, b.Type))
	})
	snap.Destinations = topN(dst, errorDomainN)
	snap.Clients = topN(cl, errorDomainN)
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
