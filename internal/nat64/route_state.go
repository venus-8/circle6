package nat64

import (
	"sync"
	"time"
)

// RouteView is the route object of GET /v1/status. Times and last_error are null when unset.
// Without a route table, Reassert is false, Present is true, Restored is 0 and the pointers are
// nil: the main-table route is added once and not checked again.
//
// With a table, Present is the last successful show. A failed show does not change it (the check
// produced no listing). Failing is true from "route re-assert failed" until "route re-assert
// recovered" or "route restored". LastError is kept after recovery.
type RouteView struct {
	Reassert       bool    `json:"reassert"`
	CheckedAt      *string `json:"checked_at"`
	Present        bool    `json:"present"`
	Restored       int64   `json:"restored"`
	LastRestoredAt *string `json:"last_restored_at"`
	Failing        bool    `json:"failing"`
	LastError      *string `json:"last_error"`
	LastErrorAt    *string `json:"last_error_at"`
}

// RouteState is the re-assert loop's record. NewRouteState(false) is the main table.
type RouteState struct {
	mu           sync.Mutex
	reassert     bool
	checked      time.Time
	present      bool
	nRestored    int64
	lastRestored time.Time
	failing      bool
	lastErr      string
	lastErrAt    time.Time
}

// NewRouteState is the state before any presence check. present starts true: the startup add
// has succeeded, or there is no loop (reassert false).
func NewRouteState(reassert bool) *RouteState {
	return &RouteState{reassert: reassert, present: true}
}

// View is the JSON object. A nil state is the main-table object.
func (s *RouteState) View() RouteView {
	if s == nil {
		s = NewRouteState(false)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return RouteView{
		Reassert:       s.reassert,
		CheckedAt:      timePtr(s.checked),
		Present:        s.present,
		Restored:       s.nRestored,
		LastRestoredAt: timePtr(s.lastRestored),
		Failing:        s.failing,
		LastError:      strPtr(s.lastErr),
		LastErrorAt:    timePtr(s.lastErrAt),
	}
}

// showFailed records a presence check whose command failed. present is left as it was.
func (s *RouteState) showFailed(now time.Time, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checked = now
	s.failing = true
	s.lastErr = err.Error()
	s.lastErrAt = now
}

// absent records a show that did not list our route, and an add that failed.
func (s *RouteState) absent(now time.Time, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checked = now
	s.present = false
	s.failing = true
	s.lastErr = err.Error()
	s.lastErrAt = now
}

// recovered records a show that listed our route. last_error is kept.
func (s *RouteState) recovered(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checked = now
	s.present = true
	s.failing = false
}

// restored records a successful re-add. last_error is kept.
func (s *RouteState) restored(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checked = now
	s.present = true
	s.failing = false
	s.nRestored++
	s.lastRestored = now
}
