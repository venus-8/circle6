package stats

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// TopMinutes is the number of one-minute buckets, the longest window Query accepts.
	TopMinutes = 60
	// TopCap is the limit of distinct keys per top in one bucket; further new keys count as other.
	TopCap = 512
)

// Names of the three tops, in Query's order.
const (
	TopDomains     = "domains"
	TopSynthesized = "synthesized"
	TopClients     = "clients"
)

const (
	kindDomains = iota
	kindSynthesized
	kindClients
)

// TopItem is one key of a top with its count in the window.
type TopItem struct {
	Key   string
	Count int64
}

// TopResult is one top over a window: the N biggest keys, the events whose key did not fit a full
// bucket map (Other) and all events of the window (Total).
type TopResult struct {
	Name         string
	Items        []TopItem
	Other, Total int64
}

type topMap struct {
	counts       map[string]int64
	other, total int64
}

func (m *topMap) add(key string) {
	m.total++
	if _, ok := m.counts[key]; ok || len(m.counts) < TopCap {
		m.counts[key]++
		return
	}
	m.other++
}

func (m *topMap) reset() {
	clear(m.counts)
	m.other, m.total = 0, 0
}

type bucket struct {
	minute int64 // wall-clock minute (Unix seconds / 60) the bucket holds; 0 = never used
	tops   []topMap
}

// Top keeps the last TopMinutes minutes of per-minute top counts (domains, synthesized, clients).
// Memory is bounded: TopMinutes × len(names) × TopCap keys.
type Top struct {
	now   func() time.Time
	names []string

	mu      sync.Mutex
	buckets [TopMinutes]bucket
}

// NewTop returns an empty ring; now is the wall clock (time.Now in production).
func NewTop(now func() time.Time) *Top {
	return newTop(now, []string{TopDomains, TopSynthesized, TopClients})
}

func newTop(now func() time.Time, names []string) *Top {
	t := &Top{now: now, names: names}
	for i := range t.buckets {
		t.buckets[i].tops = make([]topMap, len(names))
		for k := range t.buckets[i].tops {
			t.buckets[i].tops[k].counts = map[string]int64{}
		}
	}
	return t
}

// slot is the current minute's bucket, cleared when the slot is reused. Caller holds t.mu.
func (t *Top) slot(minute int64) *bucket {
	b := &t.buckets[minute%TopMinutes]
	if b.minute != minute {
		b.minute = minute
		for k := range b.tops {
			b.tops[k].reset()
		}
	}
	return b
}

// Record counts one query in the current minute. qname is lowercased; an empty qname or an invalid
// client adds nothing to its top. synthesized adds the qname to the synthesized top.
func (t *Top) Record(qname string, client netip.Addr, synthesized bool) {
	var dom, cl string
	if qname != "" {
		dom = strings.ToLower(qname)
	}
	if client.IsValid() {
		cl = client.String()
	}
	minute := t.now().Unix() / 60
	t.mu.Lock()
	defer t.mu.Unlock()
	b := t.slot(minute)
	if dom != "" {
		b.tops[kindDomains].add(dom)
		if synthesized {
			b.tops[kindSynthesized].add(dom)
		}
	}
	if cl != "" {
		b.tops[kindClients].add(cl)
	}
}

// Query merges the current minute and the previous minutes-1 (minutes 1..TopMinutes) and returns the
// tops in name order, each with at most n items sorted by count descending, then key ascending.
// Items is never nil.
func (t *Top) Query(minutes, n int) []TopResult {
	minutes = max(1, min(minutes, TopMinutes))
	cur := t.now().Unix() / 60
	merged := make([]map[string]int64, len(t.names))
	res := make([]TopResult, len(t.names))
	t.mu.Lock()
	for k := range merged {
		merged[k] = map[string]int64{}
		res[k].Name = t.names[k]
	}
	for i := range t.buckets {
		b := &t.buckets[i]
		if b.minute == 0 || b.minute > cur || b.minute <= cur-int64(minutes) {
			continue
		}
		for k := range b.tops {
			m := &b.tops[k]
			res[k].Other += m.other
			res[k].Total += m.total
			for key, c := range m.counts {
				merged[k][key] += c
			}
		}
	}
	t.mu.Unlock()
	for k := range res {
		items := make([]TopItem, 0, len(merged[k]))
		for key, c := range merged[k] {
			items = append(items, TopItem{Key: key, Count: c})
		}
		slices.SortFunc(items, func(a, b TopItem) int {
			return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Key, b.Key))
		})
		res[k].Items = items[:min(max(n, 0), len(items))]
	}
	return res
}
