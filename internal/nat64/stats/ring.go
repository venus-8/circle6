// Package stats is nat64's rings: the flow top, the failure window, the client table and the
// minute counter ring. It does not import dns64's internal/stats.
package stats

import (
	"sync"
	"time"
)

// CounterRing is a ring of one-minute buckets of integer counters, keyed by wall-clock minute
// (Unix seconds / 60). A bucket that holds a different minute is cleared before a write.
// The flow top and the failure ring keep their own rings: those store capped string maps, not a
// fixed counter vector. History (TopMinutes buckets) and the egress window use this type.
type CounterRing struct {
	mu      sync.Mutex
	width   int
	buckets []counterBucket
}

type counterBucket struct {
	minute int64
	v      []int64
}

// NewCounterRing returns an empty ring of minutes buckets, each with width counters.
func NewCounterRing(minutes, width int) *CounterRing {
	if minutes < 1 {
		minutes = 1
	}
	if width < 1 {
		width = 1
	}
	r := &CounterRing{width: width, buckets: make([]counterBucket, minutes)}
	for i := range r.buckets {
		r.buckets[i].v = make([]int64, width)
	}
	return r
}

// AddAt adds n to counter i of the minute now falls in. A non-positive n or an index outside
// the width adds nothing. Safe for concurrent callers.
func (r *CounterRing) AddAt(now time.Time, i int, n int64) {
	if r == nil || n <= 0 || i < 0 || i >= r.width {
		return
	}
	minute := now.Unix() / 60
	r.mu.Lock()
	defer r.mu.Unlock()
	b := &r.buckets[int(minute%int64(len(r.buckets)))]
	if b.minute != minute {
		b.minute = minute
		clear(b.v)
	}
	b.v[i] += n
}

// Reset clears every bucket. A count that races with Reset may survive it.
func (r *CounterRing) Reset() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.buckets {
		r.buckets[i].minute = 0
		clear(r.buckets[i].v)
	}
}

// Sum adds the counters of the current minute and the previous span-1. span is clamped to the
// ring length. A bucket whose minute is outside that window is skipped.
func (r *CounterRing) Sum(span int, now time.Time) []int64 {
	out := make([]int64, 0)
	if r == nil {
		return out
	}
	out = make([]int64, r.width)
	span = clampSpan(span, len(r.buckets))
	cur := now.Unix() / 60
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.buckets {
		b := &r.buckets[i]
		if b.minute == 0 || b.minute > cur || b.minute <= cur-int64(span) {
			continue
		}
		for k, v := range b.v {
			out[k] += v
		}
	}
	return out
}

// Window returns one row per minute from the later of (current − span + 1) and since, through
// the current minute, oldest first. A minute the ring does not hold is a zero row. since 0 or a
// since after the current minute returns no rows. span is clamped to the ring length.
func (r *CounterRing) Window(span int, since int64, now time.Time) (minutes []int64, rows [][]int64) {
	if r == nil || since <= 0 {
		return nil, nil
	}
	span = clampSpan(span, len(r.buckets))
	cur := now.Unix() / 60
	start := cur - int64(span) + 1
	if since > start {
		start = since
	}
	if start > cur {
		return nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for m := start; m <= cur; m++ {
		minutes = append(minutes, m)
		row := make([]int64, r.width)
		b := &r.buckets[int(m%int64(len(r.buckets)))]
		if b.minute == m {
			copy(row, b.v)
		}
		rows = append(rows, row)
	}
	return minutes, rows
}

func clampSpan(span, n int) int {
	if span < 1 {
		return 1
	}
	if span > n {
		return n
	}
	return span
}
