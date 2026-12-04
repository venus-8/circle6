package nat64

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/venus-8/circle6/internal/nat64/api"
	"github.com/venus-8/circle6/internal/nat64/stats"
)

// observe is the metrics-gated window behind /v1/errors, /v1/top and /v1/clients.
// Nil while metrics are off. The packet path does not touch it; admission, refusal, dial
// result and flow end do.
type observe struct {
	errs    *stats.Errors
	top     *stats.Top
	clients *stats.ClientTable
}

func (p *Proxy) observe() *observe {
	if !p.ctr.enabled.Load() {
		return nil
	}
	return p.obs.Load()
}

// SetLogFlows switches the per-flow line between info (on) and debug (off).
func (p *Proxy) SetLogFlows(on bool) { p.logFlows.Store(on) }

// flowLogLevel is info while the flow log is on and debug while it is off.
func (p *Proxy) flowLogLevel() slog.Level {
	if p.logFlows.Load() {
		return slog.LevelInfo
	}
	return slog.LevelDebug
}

// LogFlows reports whether the per-flow line is written at info.
func (p *Proxy) LogFlows() bool { return p.logFlows.Load() }

// classifyDial maps a failed dial onto the /v1/errors type. Timeout (net.Error.Timeout or a
// deadline) wins over the syscall classes. Anything else is dial_other.
func classifyDial(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return stats.KindDialTimeout
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return stats.KindDialTimeout
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return stats.KindDialRefused
	}
	if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
		return stats.KindDialUnreachable
	}
	return stats.KindDialOther
}

func refusalKind(reason string) string {
	if reason == "own_address" {
		return stats.KindRefusedOwnAddress
	}
	return stats.KindRefusedNonGlobal
}

// noteAdmit counts one admitted TCP or UDP flow in the tops and the client row.
func (p *Proxy) noteAdmit(proto string, client, dst netip.AddrPort) {
	o := p.observe()
	if o == nil {
		return
	}
	o.top.Add(stats.TopDestinations, dst.Addr().String(), 1)
	o.top.Add(stats.TopPorts, proto+"/"+strconv.Itoa(int(dst.Port())), 1)
	o.top.Add(stats.TopClients, client.Addr().String(), 1)
	o.clients.RecordFlow(client.Addr(), proto)
}

// noteEcho counts one echo request on the client's icmp transport. Echoes are not flows:
// they are not in the event tops and they do not change live.
func (p *Proxy) noteEcho(client netip.Addr) {
	o := p.observe()
	if o == nil {
		return
	}
	o.clients.RecordFlow(client, "icmp")
}

// noteEnd records the payload bytes of a finished admitted flow and drops one live flow.
// up and down are read when the flow ends (the caller passes pointers the splice fills).
func (p *Proxy) noteEnd(client, dst netip.Addr, up, down *int64) {
	o := p.observe()
	if o == nil {
		return
	}
	var to, from int64
	if up != nil {
		to = *up
	}
	if down != nil {
		from = *down
	}
	o.clients.EndFlow(client, to, from)
	o.top.Add(stats.TopBytesDestinations, dst.String(), to+from)
}

// noteFailure counts one refused, dropped or failed flow in the error window. A refusal
// also increments the client's refused field.
func (p *Proxy) noteFailure(kind string, client netip.Addr, dst string) {
	o := p.observe()
	if o == nil {
		return
	}
	o.errs.NoteFailure(kind, dst, client.String())
	if kind == stats.KindRefusedNonGlobal || kind == stats.KindRefusedOwnAddress {
		o.clients.NoteRefused(client)
	}
}

// ErrorReport is the body of nat64 GET /v1/errors. Empty while metrics are off.
func (p *Proxy) ErrorReport() api.FlowErrorsReport {
	o := p.obs.Load()
	if o == nil || !p.ctr.enabled.Load() {
		return api.FlowErrorsReport{}
	}
	s := o.errs.FailureSnapshot()
	out := api.FlowErrorsReport{
		Types:        make([]api.ErrorType, len(s.Types)),
		Destinations: api.ErrorDomains{Items: make([]api.TopItem, len(s.Destinations)), Other: s.DestinationsOther, Total: s.DestinationsTotal},
		Clients:      api.ErrorDomains{Items: make([]api.TopItem, len(s.Clients)), Other: s.ClientsOther, Total: s.ClientsTotal},
		FailedTotal:  s.FailedTotal,
	}
	for i, ty := range s.Types {
		out.Types[i] = api.ErrorType{Type: ty.Type, Count: ty.Count}
	}
	for i, d := range s.Destinations {
		out.Destinations.Items[i] = api.TopItem{Key: d.Key, Count: d.Count}
	}
	for i, c := range s.Clients {
		out.Clients.Items[i] = api.TopItem{Key: c.Key, Count: c.Count}
	}
	return out
}

// TopLists is the body of nat64 GET /v1/top: destinations, ports, clients, bytes_destinations.
func (p *Proxy) TopLists(minutes, n int) []api.TopList {
	o := p.obs.Load()
	if o == nil || !p.ctr.enabled.Load() {
		return emptyFlowTops()
	}
	res := o.top.Query(minutes, n)
	out := make([]api.TopList, len(res))
	for i, r := range res {
		items := make([]api.TopItem, len(r.Items))
		for j, it := range r.Items {
			items[j] = api.TopItem{Key: it.Key, Count: it.Count}
		}
		out[i] = api.TopList{Name: r.Name, Items: items, Other: r.Other, Total: r.Total}
	}
	return out
}

func emptyFlowTops() []api.TopList {
	names := []string{stats.TopDestinations, stats.TopPorts, stats.TopClients, stats.TopBytesDestinations}
	out := make([]api.TopList, len(names))
	for i, name := range names {
		out[i] = api.TopList{Name: name, Items: []api.TopItem{}}
	}
	return out
}

// ClientList is the body of nat64 GET /v1/clients.
func (p *Proxy) ClientList() api.FlowClientList {
	o := p.obs.Load()
	if o == nil || !p.ctr.enabled.Load() {
		return api.FlowClientList{Since: time.Now().UTC().Format(time.RFC3339)}
	}
	snap := o.clients.Snapshot()
	out := api.FlowClientList{
		Since:   snap.Since.UTC().Format(time.RFC3339),
		Clients: make([]api.FlowClientEntry, len(snap.Clients)),
		Other: api.FlowClientOther{
			Clients:       snap.Other.Clients,
			Transports:    flowTransports(snap.Other.Transports),
			Total:         snap.Other.Total,
			Live:          snap.Other.Live,
			BytesToIPv4:   snap.Other.BytesTo,
			BytesFromIPv4: snap.Other.BytesFrom,
			Refused:       snap.Other.Refused,
		},
	}
	for i, e := range snap.Clients {
		out.Clients[i] = api.FlowClientEntry{
			Address:       e.Address,
			Transports:    flowTransports(e.Transports),
			Total:         e.Total,
			LastSeen:      e.LastSeen.UTC().Format(time.RFC3339),
			Live:          e.Live,
			BytesToIPv4:   e.BytesTo,
			BytesFromIPv4: e.BytesFrom,
			Refused:       e.Refused,
		}
	}
	return out
}

func flowTransports(ts []stats.TransportCount) map[string]int64 {
	m := make(map[string]int64, len(ts))
	for _, t := range ts {
		if t.Count > 0 {
			m[t.Name] = t.Count
		}
	}
	return m
}
