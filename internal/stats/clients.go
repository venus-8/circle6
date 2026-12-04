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
	// DDRName is the RFC 9462 discovery name; a query for it (any qtype) counts as a DDR probe.
	DDRName = "_dns.resolver.arpa."
)

// Transports of Record. The key set is open: a new listener passes its own name.
const (
	TransportUDP = "udp"
	TransportTCP = "tcp"
	TransportDoT = "dot"
)

// TransportCount is the number of queries that arrived over one transport.
type TransportCount struct {
	Name  string
	Count int64
}

type clientRow struct {
	transports []TransportCount // few entries: linear scan, no map allocation per client
	ddr, total int64
	last       time.Time
}

func (r *clientRow) add(transport string, ddr bool, now time.Time) {
	r.total++
	r.last = now
	if ddr {
		r.ddr++
	}
	for i := range r.transports {
		if r.transports[i].Name == transport {
			r.transports[i].Count++
			return
		}
	}
	r.transports = append(r.transports, TransportCount{Name: transport, Count: 1})
}

// ClientEntry is one client's counts since start. Transports is sorted by name.
type ClientEntry struct {
	Address    string
	Transports []TransportCount
	DDR, Total int64
	LastSeen   time.Time
}

// OtherEntry aggregates the clients beyond ClientCap. Clients is the number of distinct addresses seen
// (a lower bound once OtherCap is reached).
type OtherEntry struct {
	Clients    int64
	Transports []TransportCount
	DDR, Total int64
}

// ClientsSnapshot is the content of /v1/clients. Clients is sorted by Total descending, then Address.
type ClientsSnapshot struct {
	Since   time.Time
	Clients []ClientEntry
	Other   OtherEntry
}

// ClientTable counts queries per client address and transport since its creation. Memory is bounded:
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

// Record counts one query. An invalid client adds nothing. qname equal to DDRName ignoring case also
// counts as a DDR probe.
func (t *ClientTable) Record(client netip.Addr, transport, qname string) {
	if !client.IsValid() {
		return
	}
	ddr := strings.EqualFold(qname, DDRName)
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if r, ok := t.rows[client]; ok {
		r.add(transport, ddr, now)
		return
	}
	if len(t.rows) < ClientCap {
		r := &clientRow{}
		t.rows[client] = r
		r.add(transport, ddr, now)
		return
	}
	if len(t.otherSeen) < OtherCap {
		t.otherSeen[client] = struct{}{}
	}
	t.other.add(transport, ddr, now)
}

// Snapshot returns the counts. Clients is never nil, transports are sorted by name.
func (t *ClientTable) Snapshot() ClientsSnapshot {
	t.mu.Lock()
	out := ClientsSnapshot{Since: t.since, Clients: make([]ClientEntry, 0, len(t.rows))}
	for addr, r := range t.rows {
		out.Clients = append(out.Clients, ClientEntry{
			Address:    addr.String(),
			Transports: slices.Clone(r.transports),
			DDR:        r.ddr,
			Total:      r.total,
			LastSeen:   r.last,
		})
	}
	out.Other = OtherEntry{
		Clients:    int64(len(t.otherSeen)),
		Transports: slices.Clone(t.other.transports),
		DDR:        t.other.ddr,
		Total:      t.other.total,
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
