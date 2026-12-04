package stats

import (
	"cmp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// TopMinutes is the number of one-minute buckets, the longest window Query accepts.
	// History clamps its window to the same number.
	TopMinutes = 60
	// TopCap is the limit of distinct keys per top in one bucket; further new keys count as other.
	TopCap = 512
)

// Names of the four flow tops, in Query's order.
const (
	TopDestinations      = "destinations"
	TopPorts             = "ports"
	TopClients           = "clients"
	TopBytesDestinations = "bytes_destinations"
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

// add counts one event on key. A new key past TopCap counts in other.
func (m *topMap) add(key string) {
	m.total++
	if _, ok := m.counts[key]; ok || len(m.counts) < TopCap {
		m.counts[key]++
		return
	}
	m.other++
}

// addN adds n to key. n <= 0 or an empty key adds nothing. A new key past TopCap counts in other.
func (m *topMap) addN(key string, n int64) {
	if n <= 0 || key == "" {
		return
	}
	m.total += n
	if _, ok := m.counts[key]; ok || len(m.counts) < TopCap {
		m.counts[key] += n
		return
	}
	m.other += n
}

func (m *topMap) reset() {
	clear(m.counts)
	m.other, m.total = 0, 0
}

type bucket struct {
	minute int64 // wall-clock minute (Unix seconds / 60) the bucket holds; 0 = never used
	tops   []topMap
}

// Top keeps the last TopMinutes minutes of the four flow tops. Memory is bounded:
// TopMinutes × 4 × TopCap keys.
type Top struct {
	now   func() time.Time
	names []string

	mu      sync.Mutex
	buckets [TopMinutes]bucket
}

// NewFlowTop returns the flow ring: destinations, ports, clients, bytes_destinations.
// now is the wall clock (time.Now in production).
func NewFlowTop(now func() time.Time) *Top {
	return newTop(now, []string{TopDestinations, TopPorts, TopClients, TopBytesDestinations})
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

// Add counts n on the named top in the current minute. An unknown name, an empty key or n <= 0
// adds nothing.
func (t *Top) Add(name, key string, n int64) {
	if n <= 0 || key == "" {
		return
	}
	idx := -1
	for i, nm := range t.names {
		if nm == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		return
	}
	minute := t.now().Unix() / 60
	t.mu.Lock()
	defer t.mu.Unlock()
	t.slot(minute).tops[idx].addN(key, n)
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
