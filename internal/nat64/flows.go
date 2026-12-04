package nat64

import (
	"cmp"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// flowListCap is the most entries GET /v1/flows returns. Past it the body sets truncated;
// the registry itself is bounded only by the flow cap (0 means none).
const flowListCap = 4096

// FlowEntry is one live TCP or UDP flow. ICMP echoes are not flows.
type FlowEntry struct {
	Proto         string `json:"proto"`
	Client        string `json:"client"`
	Dst           string `json:"dst"`
	StartedAt     string `json:"started_at"`
	IdleS         int64  `json:"idle_s"`
	BytesToIPv4   int64  `json:"bytes_to_ipv4"`
	BytesFromIPv4 int64  `json:"bytes_from_ipv4"`
}

// FlowList is the body of GET /v1/flows. TCPLive, UDPLive and Max are the live gauges, not the
// length of Flows (the list is capped at flowListCap). Flows is never nil.
type FlowList struct {
	TCPLive   int64       `json:"tcp_live"`
	UDPLive   int64       `json:"udp_live"`
	Max       int64       `json:"max"`
	Flows     []FlowEntry `json:"flows"`
	Truncated bool        `json:"truncated"`
}

// LiveFlows is the flows object of GET /v1/status.
type LiveFlows struct {
	TCPLive       int64 `json:"tcp_live"`
	UDPLive       int64 `json:"udp_live"`
	Max           int64 `json:"max"`
	PingsInFlight int64 `json:"pings_in_flight"`
}

// liveFlow is one admitted flow. The packet path writes only the atomics; the registry lock is
// taken by add and remove.
type liveFlow struct {
	proto    string
	client   string
	dst      string
	started  time.Time
	last     atomic.Int64 // unix nano of the last payload byte; the admit time until the first
	to, from atomic.Int64
}

func (f *liveFlow) touch() { f.last.Store(time.Now().UnixNano()) }

func (f *liveFlow) entry(now time.Time) FlowEntry {
	idle := int64(now.Sub(time.Unix(0, f.last.Load())) / time.Second)
	if idle < 0 {
		idle = 0
	}
	return FlowEntry{
		Proto:         f.proto,
		Client:        f.client,
		Dst:           f.dst,
		StartedAt:     f.started.UTC().Format(time.RFC3339),
		IdleS:         idle,
		BytesToIPv4:   f.to.Load(),
		BytesFromIPv4: f.from.Load(),
	}
}

// flowReg is the set of live flows. mu is not taken on the packet path.
type flowReg struct {
	mu  sync.Mutex
	set map[*liveFlow]struct{}
}

func (r *flowReg) add(proto string, client netip.AddrPort, dst string, started time.Time) *liveFlow {
	f := &liveFlow{proto: proto, client: client.String(), dst: dst, started: started}
	f.last.Store(started.UnixNano())
	r.mu.Lock()
	r.set[f] = struct{}{}
	r.mu.Unlock()
	return f
}

func (r *flowReg) remove(f *liveFlow) {
	if f == nil {
		return
	}
	r.mu.Lock()
	delete(r.set, f)
	r.mu.Unlock()
}

// list copies the set. The caller reads atomics after the lock is released.
func (r *flowReg) list() []*liveFlow {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*liveFlow, 0, len(r.set))
	for f := range r.set {
		out = append(out, f)
	}
	return out
}

// Flows is the live set: admitted TCP and UDP flows, newest start first.
func (p *Proxy) Flows() FlowList {
	s := p.Stats()
	now := p.now()
	items := p.flows.list()
	slices.SortFunc(items, func(a, b *liveFlow) int {
		return cmp.Or(b.started.Compare(a.started), cmp.Compare(a.client, b.client), cmp.Compare(a.dst, b.dst))
	})
	trunc := len(items) > flowListCap
	if trunc {
		items = items[:flowListCap]
	}
	out := make([]FlowEntry, 0, len(items))
	for _, f := range items {
		out = append(out, f.entry(now))
	}
	return FlowList{TCPLive: s.FlowsTCPLive, UDPLive: s.FlowsUDPLive, Max: s.FlowsMax, Flows: out, Truncated: trunc}
}

// LiveFlows is the flows object of /v1/status.
func (p *Proxy) LiveFlows() LiveFlows {
	s := p.Stats()
	return LiveFlows{TCPLive: s.FlowsTCPLive, UDPLive: s.FlowsUDPLive, Max: s.FlowsMax, PingsInFlight: s.PingsInFlight}
}
