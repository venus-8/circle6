// Package route installs /128 routes for the native AAAA answers of dns64 rules that carry a `route`
// object (#272). Manager owns the routes: expiry, refresh, re-assert after a table flush, pruning when a
// runtime list changes, and removal at shutdown. The kernel side is the Router interface; the Linux
// implementation is raw rtnetlink (netlink_linux.go). This package is dns64's own and imports nothing
// of nat64.
package route

import (
	"context"
	"log/slog"
	"net/netip"
	"sort"
	"sync"
	"time"
)

const (
	// MinTTL and MaxTTL clamp the lifetime of a route past the last answer that carried it.
	MinTTL = 300 * time.Second
	MaxTTL = 86400 * time.Second
	// SweepInterval is how often expired routes are deleted.
	SweepInterval = 30 * time.Second
	// ReassertInterval is how often the routes are dumped and missing ones re-added.
	ReassertInterval = 5 * time.Second
	// InstallBudget bounds how long one answer waits for its routes to be installed.
	InstallBudget = time.Second
	// MaxListed caps the routes array of Snapshot.
	MaxListed = 1000
	// MaxRoutes caps the live routes of the process: past it an answer is written without a route.
	MaxRoutes = 65536
)

var (
	maxRoutes    = MaxRoutes
	shutdownWait = 2 * time.Second // how long Shutdown waits for installs in flight
)

// Route is one /128 route: Addr in routing table Table over Dev, through Via when valid.
type Route struct {
	Addr  netip.Addr
	Table uint32
	Dev   string
	Via   netip.Addr
}

// Router is the kernel side. Add replaces an existing route of the same destination in the table; Del
// removes ours only and succeeds when the route is already gone; List dumps once and returns the
// destinations of all our routes grouped by table.
type Router interface {
	Add(Route) error
	Del(Route) error
	List() (map[uint32][]netip.Addr, error)
}

// Spec is the route object of a rule.
type Spec struct {
	Table uint32
	Dev   string
	Via   netip.Addr
}

// Answer is one native AAAA of a response: the address and its record TTL in seconds.
type Answer struct {
	Addr netip.Addr
	TTL  uint32
}

type key struct {
	table uint32
	addr  netip.Addr
}

type entry struct {
	key       key
	spec      Spec
	names     map[string]*Rule // question names that produced the route, with the rule that owned each
	expires   time.Time
	installed bool          // the kernel has it, as far as we know
	failing   bool          // the last install failed (warned once per streak)
	done      chan struct{} // non-nil while an install or a delete is in flight; closed when it ends
	gen       uint64        // Manager.seq when the last install attempt ended
	pruned    string        // smallest name Reeval removed from names, for the removal log line
}

// Manager owns every route of one process.
type Manager struct {
	rt  Router
	log *slog.Logger
	now func() time.Time

	mu          sync.Mutex
	rules       []*Rule
	entries     map[key]*entry
	closed      bool
	seq         uint64
	dumpFailing bool
	capWarned   bool
}

// New returns a Manager over rt. now nil means time.Now.
func New(rt Router, log *slog.Logger, now func() time.Time) *Manager {
	if now == nil {
		now = time.Now
	}
	return &Manager{rt: rt, log: log, now: now, entries: map[key]*entry{}}
}

// Rule is one dns64 rule with a route object, registered with the Manager.
type Rule struct {
	m        *Manager
	Listener string
	Prefix   netip.Prefix
	Spec     Spec
	match    func(name string) bool
	errors   int // under m.mu
}

// NewRule registers a rule. Do it before the first query.
func (m *Manager) NewRule(listener string, prefix netip.Prefix, spec Spec) *Rule {
	r := &Rule{m: m, Listener: listener, Prefix: prefix, Spec: spec}
	m.mu.Lock()
	m.rules = append(m.rules, r)
	m.mu.Unlock()
	return r
}

// SetMatch sets the predicate that says whether a question name still belongs to this rule; Reeval uses
// it. Call it before the first query.
func (r *Rule) SetMatch(fn func(name string) bool) {
	r.m.mu.Lock()
	r.match = fn
	r.m.mu.Unlock()
}

func clampTTL(ttl uint32) time.Duration {
	return min(max(time.Duration(ttl)*time.Second, MinTTL), MaxTTL)
}

func (e *entry) route() Route {
	return Route{Addr: e.key.addr, Table: e.key.table, Dev: e.spec.Dev, Via: e.spec.Via}
}

// dropLocked removes e from the table of entries. Call it under m.mu.
func (m *Manager) dropLocked(e *entry) {
	delete(m.entries, e.key)
	if len(m.entries) < maxRoutes {
		m.capWarned = false
	}
}

// Ensure records that name was answered with addrs and installs the missing routes, waiting for them
// (at most InstallBudget) so the caller can write its response after it returns. A route being deleted
// is waited for and put back. A failed or slow install is logged and counted; it never fails the answer.
// Past MaxRoutes live routes a new address is not installed: it is counted and warned once per streak.
func (r *Rule) Ensure(name string, addrs []Answer) {
	m := r.m
	now := m.now()
	var todo []*entry
	var waits []chan struct{}
	capHit := false
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	for _, a := range addrs {
		k := key{r.Spec.Table, a.Addr}
		e := m.entries[k]
		if e == nil {
			if len(m.entries) >= maxRoutes {
				r.errors++
				if !m.capWarned {
					m.capWarned, capHit = true, true
				}
				continue
			}
			e = &entry{key: k, names: map[string]*Rule{}}
			m.entries[k] = e
		}
		e.spec = r.Spec
		e.names[name] = r
		if exp := now.Add(clampTTL(a.TTL)); exp.After(e.expires) {
			e.expires = exp
		}
		switch {
		case e.done != nil:
			waits = append(waits, e.done)
		case e.installed:
		default:
			e.done = make(chan struct{})
			waits = append(waits, e.done)
			todo = append(todo, e)
		}
	}
	m.mu.Unlock()
	if capHit {
		m.log.Warn("route limit reached: answering without a route", "limit", maxRoutes, "name", name)
	}
	if len(waits) == 0 {
		return
	}
	if len(todo) > 0 {
		go m.install(todo, false)
	}
	t := time.NewTimer(InstallBudget)
	defer t.Stop()
	for _, w := range waits {
		select {
		case <-w:
		case <-t.C:
			m.mu.Lock()
			r.errors++
			m.mu.Unlock()
			m.log.Warn("route install timed out", "name", name, "table", r.Spec.Table)
			return
		}
	}
}

// install adds the routes of todo (each has done set). restored marks routes that had been installed
// and went missing.
func (m *Manager) install(todo []*entry, restored bool) {
	for _, e := range todo {
		m.addOne(e, restored)
	}
}

// addOne adds the route of e, whose done channel is set, and ends the in-flight state. An install that
// finishes after Shutdown deletes its own route again.
func (m *Manager) addOne(e *entry, restored bool) {
	m.mu.Lock()
	rt := e.route()
	m.mu.Unlock()
	err := m.rt.Add(rt)
	m.mu.Lock()
	leaked := err == nil && m.closed
	if leaked {
		m.mu.Unlock()
		if derr := m.rt.Del(rt); derr != nil {
			m.log.Warn("route delete failed", "addr", rt.Addr, "table", rt.Table, "error", derr)
		}
		m.mu.Lock()
	}
	e.installed = err == nil && !leaked
	m.seq++
	e.gen = m.seq
	warn := err != nil && !e.failing
	e.failing = err != nil
	name := e.firstName()
	if err != nil {
		e.countErrors()
	}
	close(e.done)
	e.done = nil
	m.mu.Unlock()
	switch {
	case err != nil && warn:
		m.log.Warn("route install failed", "addr", rt.Addr, "table", rt.Table, "name", name, "error", err)
	case err != nil || leaked:
	case restored:
		m.log.Warn("route restored", "addr", rt.Addr, "table", rt.Table, "name", name)
	default:
		m.log.Debug("route added", "addr", rt.Addr, "table", rt.Table, "name", name)
	}
}

// firstName is the smallest recorded question name. Call it under m.mu.
func (e *entry) firstName() string {
	first := ""
	for n := range e.names {
		if first == "" || n < first {
			first = n
		}
	}
	return first
}

// countErrors adds one error to every rule that owns the entry. Call it under m.mu.
func (e *entry) countErrors() {
	seen := map[*Rule]bool{}
	for _, r := range e.names {
		if !seen[r] {
			seen[r] = true
			r.errors++
		}
	}
}

// Cleanup deletes the routes of our protocol that are left in the tables the rules name (a crash
// leftover; other tables are not looked at). Call it once before serving.
func (m *Manager) Cleanup() {
	all, err := m.rt.List()
	if err != nil {
		m.log.Warn("route cleanup failed", "error", err)
		return
	}
	for _, t := range m.tables() {
		for _, a := range all[t] {
			if err := m.rt.Del(Route{Addr: a, Table: t}); err != nil {
				m.log.Warn("route cleanup failed", "addr", a, "table", t, "error", err)
				continue
			}
			m.log.Debug("route removed", "addr", a, "table", t, "name", "stale")
		}
	}
}

func (m *Manager) tables() []uint32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := map[uint32]bool{}
	var out []uint32
	for _, r := range m.rules {
		if !seen[r.Spec.Table] {
			seen[r.Spec.Table] = true
			out = append(out, r.Spec.Table)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Run sweeps expired routes and re-asserts missing ones until ctx is done, then deletes every route.
// The caller cancels ctx only after the DNS servers have stopped answering.
func (m *Manager) Run(ctx context.Context) {
	sweep := time.NewTicker(SweepInterval)
	reassert := time.NewTicker(ReassertInterval)
	defer sweep.Stop()
	defer reassert.Stop()
	for {
		select {
		case <-ctx.Done():
			m.Shutdown()
			return
		case <-sweep.C:
			m.Sweep()
		case <-reassert.C:
			m.Reassert()
		}
	}
}

// Sweep deletes the routes whose expiry has passed.
func (m *Manager) Sweep() {
	now := m.now()
	expired := func(e *entry) bool { return !e.expires.After(now) }
	m.mu.Lock()
	var gone []*entry
	for _, e := range m.entries {
		if expired(e) && e.done == nil {
			gone = append(gone, e)
		}
	}
	m.mu.Unlock()
	m.remove(gone, "route expired", expired)
}

// remove deletes the routes of cands. Each is rechecked under the lock (still), marked in flight during
// the delete so Ensure waits for it, and dropped afterwards. A route refreshed during the delete is
// added back before the waiters are released. A failed delete keeps the entry, expired, for the next
// sweep.
func (m *Manager) remove(cands []*entry, msg string, still func(*entry) bool) {
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].key.table != cands[j].key.table {
			return cands[i].key.table < cands[j].key.table
		}
		return cands[i].key.addr.Less(cands[j].key.addr)
	})
	for _, e := range cands {
		m.mu.Lock()
		if m.closed || m.entries[e.key] != e || e.done != nil || !still(e) {
			m.mu.Unlock()
			continue
		}
		e.done = make(chan struct{})
		rt, name, installed := e.route(), e.firstName(), e.installed
		if name == "" {
			name = e.pruned
		}
		m.mu.Unlock()
		var err error
		if installed {
			err = m.rt.Del(rt)
		}
		m.mu.Lock()
		switch {
		case err != nil:
			e.countErrors()
			if still(e) {
				e.expires = m.now()
				e.names = map[string]*Rule{}
			}
			close(e.done)
			e.done = nil
			m.mu.Unlock()
			m.log.Warn("route delete failed", "addr", rt.Addr, "table", rt.Table, "error", err)
		case still(e):
			m.dropLocked(e)
			close(e.done)
			e.done = nil
			m.mu.Unlock()
			m.log.Debug(msg, "addr", rt.Addr, "table", rt.Table, "name", name)
		default: // refreshed meanwhile: the route is gone, put it back before anyone is released
			e.installed = false
			m.mu.Unlock()
			m.addOne(e, false)
		}
	}
}

// Reeval deletes at once the routes whose recorded question names no rule claims any more (a runtime
// list was cleared or replaced).
func (m *Manager) Reeval() {
	m.mu.Lock()
	var gone []*entry
	for _, e := range m.entries {
		e.pruned = ""
		for n, r := range e.names {
			if r.match != nil && !r.match(n) {
				if e.pruned == "" || n < e.pruned {
					e.pruned = n // kept for the "route removed" line: the names are gone after this loop
				}
				delete(e.names, n)
			}
		}
		if len(e.names) == 0 && e.done == nil {
			gone = append(gone, e)
		}
	}
	m.mu.Unlock()
	m.remove(gone, "route removed", func(e *entry) bool { return len(e.names) == 0 })
}

// Reassert dumps our routes once and re-adds the live ones that are missing. An entry whose install
// ended after the dump began is left alone: the dump may predate it.
func (m *Manager) Reassert() {
	if len(m.tables()) == 0 {
		return
	}
	now := m.now()
	m.mu.Lock()
	start := m.seq
	m.mu.Unlock()
	all, err := m.rt.List()
	m.mu.Lock()
	was := m.dumpFailing
	m.dumpFailing = err != nil
	if err != nil {
		for _, r := range m.rules {
			r.errors++
		}
	}
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return
	}
	if err != nil {
		if !was {
			m.log.Warn("route re-assert failed", "error", err)
		}
		return
	}
	if was {
		m.log.Info("route re-assert recovered")
	}
	have := map[key]bool{}
	for t, addrs := range all {
		for _, a := range addrs {
			have[key{t, a}] = true
		}
	}
	var lost, fresh []*entry
	m.mu.Lock()
	for k, e := range m.entries {
		if !e.expires.After(now) || e.done != nil || len(e.names) == 0 || e.gen > start || have[k] {
			continue
		}
		e.done = make(chan struct{})
		if e.installed {
			lost = append(lost, e)
		} else {
			fresh = append(fresh, e)
		}
	}
	m.mu.Unlock()
	m.install(sortEntries(lost), true)
	m.install(sortEntries(fresh), false)
}

func sortEntries(es []*entry) []*entry {
	sort.Slice(es, func(i, j int) bool {
		if es[i].key.table != es[j].key.table {
			return es[i].key.table < es[j].key.table
		}
		return es[i].key.addr.Less(es[j].key.addr)
	})
	return es
}

// Shutdown stops accepting new routes, waits (at most shutdownWait) for installs and deletes in flight,
// and deletes every route. An install that outlives the wait deletes its own route when it ends.
func (m *Manager) Shutdown() {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	for deadline := time.Now().Add(shutdownWait); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		m.mu.Lock()
		busy := false
		for _, e := range m.entries {
			busy = busy || e.done != nil
		}
		m.mu.Unlock()
		if !busy {
			break
		}
	}
	m.mu.Lock()
	var all []Route
	for _, e := range m.entries {
		if e.installed {
			all = append(all, e.route())
		}
	}
	m.entries = map[key]*entry{}
	m.mu.Unlock()
	for _, rt := range all {
		if err := m.rt.Del(rt); err != nil {
			m.log.Warn("route delete failed", "addr", rt.Addr, "table", rt.Table, "error", err)
		}
	}
}

// RuleInfo is the state of one rule.
type RuleInfo struct {
	Listener string
	Prefix   netip.Prefix
	Spec     Spec
	Routes   int
	Errors   int
}

// RouteInfo is one live route.
type RouteInfo struct {
	Addr      netip.Addr
	Table     uint32
	Name      string
	ExpiresAt time.Time
}

// Snapshot returns the rules in registration order and the routes sorted by table and address, at most
// limit of them; truncated is true when more exist.
func (m *Manager) Snapshot(limit int) (rules []RuleInfo, routes []RouteInfo, truncated bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	count := map[*Rule]int{}
	for _, e := range m.entries {
		seen := map[*Rule]bool{}
		for _, r := range e.names {
			if !seen[r] {
				seen[r] = true
				count[r]++
			}
		}
		if len(e.names) == 0 {
			continue
		}
		routes = append(routes, RouteInfo{Addr: e.key.addr, Table: e.key.table, Name: e.firstName(), ExpiresAt: e.expires})
	}
	for _, r := range m.rules {
		rules = append(rules, RuleInfo{Listener: r.Listener, Prefix: r.Prefix, Spec: r.Spec, Routes: count[r], Errors: r.errors})
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Table != routes[j].Table {
			return routes[i].Table < routes[j].Table
		}
		return routes[i].Addr.Less(routes[j].Addr)
	})
	if len(routes) > limit {
		routes, truncated = routes[:limit], true
	}
	return rules, routes, truncated
}
