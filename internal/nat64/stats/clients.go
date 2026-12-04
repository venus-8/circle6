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
	// ClientCap is the limit of distinct clients with their own row; further new clients count in Other.
	ClientCap = 1024
	// OtherCap is the limit of distinct addresses remembered for Other.Clients; past it that number is a lower bound.
	OtherCap = 16384
)

// Transports RecordFlow counts as one live flow. An echo uses the name "icmp" and is not live.
const (
	TransportTCP = "tcp"
	TransportUDP = "udp"
)

// TransportCount is the number of flows that arrived as one transport.
type TransportCount struct {
	Name  string
	Count int64
}

type clientRow struct {
	transports         []TransportCount // few entries: linear scan, no map allocation per client
	total              int64
	last               time.Time
	live               int64
	bytesTo, bytesFrom int64
	refused            int64
}

func (r *clientRow) add(transport string, now time.Time) {
	r.total++
	r.last = now
	for i := range r.transports {
		if r.transports[i].Name == transport {
			r.transports[i].Count++
			return
		}
	}
	r.transports = append(r.transports, TransportCount{Name: transport, Count: 1})
}

// ClientEntry is one client's counts since the table was created. Transports is sorted by name.
type ClientEntry struct {
	Address    string
	Transports []TransportCount
	Total      int64
	LastSeen   time.Time
	Live       int64
	BytesTo    int64
	BytesFrom  int64
	Refused    int64
}

// OtherEntry aggregates the clients beyond ClientCap. Clients is the number of distinct addresses seen
// (a lower bound once OtherCap is reached).
type OtherEntry struct {
	Clients    int64
	Transports []TransportCount
	Total      int64
	Live       int64
	BytesTo    int64
	BytesFrom  int64
	Refused    int64
}

// ClientsSnapshot is the content of /v1/clients. Clients is sorted by Total descending, then Address.
type ClientsSnapshot struct {
	Since   time.Time
	Clients []ClientEntry
	Other   OtherEntry
}

// ClientTable counts flows per client address and transport since its creation. Memory is bounded:
// ClientCap rows plus OtherCap overflow addresses.
type ClientTable struct {
	now   func() time.Time
	since time.Time

	mu        sync.Mutex
	rows      map[netip.Addr]*clientRow
	other     clientRow
	otherSeen map[netip.Addr]struct{}
}

// NewClientTable returns an empty table; now is the wall clock (time.Now in production).
func NewClientTable(now func() time.Time) *ClientTable {
	return &ClientTable{
		now:       now,
		since:     now(),
		rows:      map[netip.Addr]*clientRow{},
		otherSeen: map[netip.Addr]struct{}{},
	}
}

// rowFor returns the client's row, creating it, or the overflow row once ClientCap is full.
// Caller holds t.mu.
func (t *ClientTable) rowFor(client netip.Addr) *clientRow {
	if r, ok := t.rows[client]; ok {
		return r
	}
	if len(t.rows) < ClientCap {
		r := &clientRow{}
		t.rows[client] = r
		return r
	}
	if len(t.otherSeen) < OtherCap {
		t.otherSeen[client] = struct{}{}
	}
	return &t.other
}

// existing is the client's row, or the overflow row if the address was remembered there.
// Nil when the address was never recorded. Caller holds t.mu.
func (t *ClientTable) existing(client netip.Addr) *clientRow {
	if r, ok := t.rows[client]; ok {
		return r
	}
	if _, ok := t.otherSeen[client]; ok {
		return &t.other
	}
	return nil
}

// RecordFlow counts one admitted flow. proto is tcp, udp or icmp (an echo request). An invalid
// client or an empty proto adds nothing. tcp and udp also count as one live flow.
func (t *ClientTable) RecordFlow(client netip.Addr, proto string) {
	if !client.IsValid() || proto == "" {
		return
	}
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.rowFor(client)
	r.add(proto, now)
	if proto == TransportTCP || proto == TransportUDP {
		r.live++
	}
}

// EndFlow records the payload bytes of a finished admitted flow and drops one live flow.
// A client that was never recorded adds nothing. Negative byte counts are treated as zero.
func (t *ClientTable) EndFlow(client netip.Addr, to, from int64) {
	if !client.IsValid() {
		return
	}
	if to < 0 {
		to = 0
	}
	if from < 0 {
		from = 0
	}
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.existing(client)
	if r == nil {
		return
	}
	if r.live > 0 {
		r.live--
	}
	r.bytesTo += to
	r.bytesFrom += from
	r.last = now
}

// NoteRefused counts one refusal (non-global or own address) for the client. It does not
// increment Total. An invalid client adds nothing. Past ClientCap the count is in Other.
func (t *ClientTable) NoteRefused(client netip.Addr) {
	if !client.IsValid() {
		return
	}
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.rowFor(client)
	r.refused++
	r.last = now
}

// Snapshot returns the counts. Clients is never nil, transports are sorted by name.
func (t *ClientTable) Snapshot() ClientsSnapshot {
	t.mu.Lock()
	out := ClientsSnapshot{Since: t.since, Clients: make([]ClientEntry, 0, len(t.rows))}
	for addr, r := range t.rows {
		out.Clients = append(out.Clients, ClientEntry{
			Address:    addr.String(),
			Transports: slices.Clone(r.transports),
			Total:      r.total,
			LastSeen:   r.last,
			Live:       r.live,
			BytesTo:    r.bytesTo,
			BytesFrom:  r.bytesFrom,
			Refused:    r.refused,
		})
	}
	out.Other = OtherEntry{
		Clients:    int64(len(t.otherSeen)),
		Transports: slices.Clone(t.other.transports),
		Total:      t.other.total,
		Live:       t.other.live,
		BytesTo:    t.other.bytesTo,
		BytesFrom:  t.other.bytesFrom,
		Refused:    t.other.refused,
	}
	t.mu.Unlock()
	for i := range out.Clients {
		sortTransports(out.Clients[i].Transports)
	}
	sortTransports(out.Other.Transports)
	slices.SortFunc(out.Clients, func(a, b ClientEntry) int {
		return cmp.Or(cmp.Compare(b.Total, a.Total), strings.Compare(a.Address, b.Address))
	})
	return out
}

func sortTransports(s []TransportCount) {
	slices.SortFunc(s, func(a, b TransportCount) int { return strings.Compare(a.Name, b.Name) })
}
