package nat64

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/venus-8/circle6/internal/nat64/stats"
)

// DefaultMaxFlows is the default cap on live TCP+UDP flows (--max-flows).
const DefaultMaxFlows = 4096

// ownAddrInterval is how often the host's interface addresses are re-read.
const ownAddrInterval = 30 * time.Second

// Stats is a snapshot of the flow counters. The JSON names are the ones /v1/metrics uses.
//
// The live gauges and the maximum are always counted (the flow cap needs them). Every other field
// counts only while metrics are enabled (SetMetrics) and reads zero otherwise.
type Stats struct {
	FlowsTCPLive         int64 `json:"flows_tcp_live"`
	FlowsUDPLive         int64 `json:"flows_udp_live"`
	FlowsMax             int64 `json:"flows_max"` // 0: no cap
	FlowsTCPTotal        int64 `json:"flows_tcp_total"`
	FlowsUDPTotal        int64 `json:"flows_udp_total"`
	FlowsRefusedTotal    int64 `json:"flows_refused_total"`
	FlowsDialFailedTotal int64 `json:"flows_dial_failed_total"`
	FlowsCapDroppedTotal int64 `json:"flows_cap_dropped_total"`
	BytesToIPv4Total     int64 `json:"bytes_to_ipv4_total"`
	BytesFromIPv4Total   int64 `json:"bytes_from_ipv4_total"`
	PingsInFlight        int64 `json:"pings_in_flight"`
	PingsTotal           int64 `json:"pings_total"`
	PingsFailedTotal     int64 `json:"pings_failed_total"`
}

// counters holds the atomics behind Stats. The totals are touched only when enabled is true: one
// atomic load per flow, ping or read, never per packet.
type counters struct {
	tcpLive, udpLive atomic.Int64

	enabled                         atomic.Bool
	tcpTotal, udpTotal              atomic.Int64
	refused, dialFailed, capDropped atomic.Int64
	bytesTo, bytesFrom              atomic.Int64
	pingsTotal, pingsFailed         atomic.Int64
}

func (c *counters) all() []*atomic.Int64 {
	return []*atomic.Int64{&c.tcpTotal, &c.udpTotal, &c.refused, &c.dialFailed, &c.capDropped,
		&c.bytesTo, &c.bytesFrom, &c.pingsTotal, &c.pingsFailed}
}

// add counts n on a total while metrics are enabled. The packet path uses this for byte totals
// only: those must not take the history lock. History folds the delta of the totals.
func (c *counters) add(v *atomic.Int64, n int64) {
	if c.enabled.Load() {
		v.Add(n)
	}
}

// count adds n to a total and, when kind >= 0, to the history ring. Both happen only while
// metrics are enabled. kind < 0 counts the total only (pings_failed has no history column).
// Not used on the packet path.
func (p *Proxy) count(v *atomic.Int64, n int64, kind int) {
	if !p.ctr.enabled.Load() {
		return
	}
	v.Add(n)
	if kind >= 0 {
		p.hist.note(kind, n, p.now(), p.ctr.bytesTo.Load(), p.ctr.bytesFrom.Load())
	}
}

// SetMetrics switches the totals on or off. On starts an empty history ring and empty
// errors, top and client tables before the totals arm, so bytes already counted are not
// folded in; on while already on does not reset. Off disarms, zeroes the totals, drops the
// ring, then drops the tables. A count racing with the switch may survive it. Default off.
func (p *Proxy) SetMetrics(on bool) {
	if on {
		if p.ctr.enabled.Load() {
			return
		}
		p.obs.Store(&observe{
			errs:    stats.NewErrors(p.now),
			top:     stats.NewFlowTop(p.now),
			clients: stats.NewClientTable(p.now),
		})
		p.hist.start(p.now(), p.ctr.bytesTo.Load(), p.ctr.bytesFrom.Load())
		p.ctr.enabled.Store(true)
		return
	}
	p.ctr.enabled.Store(false)
	for _, v := range p.ctr.all() {
		v.Store(0)
	}
	p.hist.drop(p.ctr.bytesTo.Load(), p.ctr.bytesFrom.Load())
	p.obs.Store(nil)
}

// Stats returns the counters.
func (p *Proxy) Stats() Stats {
	c := &p.ctr
	return Stats{
		FlowsTCPLive:         c.tcpLive.Load(),
		FlowsUDPLive:         c.udpLive.Load(),
		FlowsMax:             int64(p.maxFlows),
		FlowsTCPTotal:        c.tcpTotal.Load(),
		FlowsUDPTotal:        c.udpTotal.Load(),
		FlowsRefusedTotal:    c.refused.Load(),
		FlowsDialFailedTotal: c.dialFailed.Load(),
		FlowsCapDroppedTotal: c.capDropped.Load(),
		BytesToIPv4Total:     c.bytesTo.Load(),
		BytesFromIPv4Total:   c.bytesFrom.Load(),
		PingsInFlight:        int64(len(p.pingSem)),
		PingsTotal:           c.pingsTotal.Load(),
		PingsFailedTotal:     c.pingsFailed.Load(),
	}
}

// admit takes a flow slot: false (and counted) at the cap. The slot is taken first and given back
// when over, so concurrent admissions never overshoot; two racing at the edge may both be refused.
func (p *Proxy) admit(udp bool) bool {
	live := &p.ctr.tcpLive
	total := &p.ctr.tcpTotal
	kind := histTCP
	if udp {
		live, total, kind = &p.ctr.udpLive, &p.ctr.udpTotal, histUDP
	}
	live.Add(1)
	if p.maxFlows > 0 && p.ctr.tcpLive.Load()+p.ctr.udpLive.Load() > int64(p.maxFlows) {
		live.Add(-1)
		p.count(&p.ctr.capDropped, 1, histCap)
		return false
	}
	p.count(total, 1, kind)
	return true
}

// release gives a flow slot back.
func (p *Proxy) release(udp bool) {
	if udp {
		p.ctr.udpLive.Add(-1)
		return
	}
	p.ctr.tcpLive.Add(-1)
}

// ownAddrs is the set of IPv4 addresses of the host's interfaces.
type ownAddrs map[netip.Addr]struct{}

// readOwnAddrs lists the IPv4 addresses ifaceAddrs returns.
func readOwnAddrs(ifaceAddrs func() ([]net.Addr, error)) (ownAddrs, error) {
	as, err := ifaceAddrs()
	if err != nil {
		return nil, err
	}
	set := ownAddrs{}
	for _, a := range as {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if addr, ok := netip.AddrFromSlice(ip); ok && addr.Unmap().Is4() {
			set[addr.Unmap()] = struct{}{}
		}
	}
	return set, nil
}

// OwnView is the own_addresses object of GET /v1/status. The address list itself is not in the
// body. RefreshedAt is the last successful refresh; Error is the last failed one and is cleared
// by a success. A startup failure leaves Count 0, RefreshedAt null and Error set.
type OwnView struct {
	Count       int     `json:"count"`
	RefreshedAt *string `json:"refreshed_at"`
	Error       *string `json:"error"`
}

// ownInfo is the refresh record behind OwnView. The address set stays in Proxy.own.
type ownInfo struct {
	mu    sync.Mutex
	count int
	at    time.Time
	err   string
}

func (o *ownInfo) ok(n int, at time.Time) {
	o.mu.Lock()
	o.count, o.at, o.err = n, at, ""
	o.mu.Unlock()
}

func (o *ownInfo) fail(err error) {
	if err == nil {
		return
	}
	o.mu.Lock()
	o.err = err.Error()
	o.mu.Unlock()
}

func (o *ownInfo) view() OwnView {
	o.mu.Lock()
	defer o.mu.Unlock()
	return OwnView{Count: o.count, RefreshedAt: timePtr(o.at), Error: strPtr(o.err)}
}

// OwnAddresses is the own_addresses object of /v1/status.
func (p *Proxy) OwnAddresses() OwnView {
	if p == nil {
		return OwnView{}
	}
	return p.ownInfo.view()
}

// refreshOwn re-reads the interface addresses; on error the previous set stays and Error is the
// new failure. A success replaces the set and clears Error.
func (p *Proxy) refreshOwn() error {
	set, err := readOwnAddrs(p.ifaceAddrs)
	if err != nil {
		p.ownInfo.fail(err)
		return err
	}
	p.own.Store(&set)
	p.ownInfo.ok(len(set), p.now())
	return nil
}

// watchOwn refreshes the set every interval until ctx ends; a failure is warned once per streak.
func (p *Proxy) watchOwn(interval time.Duration) {
	defer p.wg.Done()
	t := time.NewTicker(interval)
	defer t.Stop()
	failing := false
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-t.C:
			err := p.refreshOwn()
			switch {
			case err != nil && !failing:
				p.log.Warn("own address refresh failed", "error", err)
			case err == nil && failing:
				p.log.Info("own address refresh recovered")
			}
			failing = err != nil
		}
	}
}

// refuseReason is why v4 must not be dialed ("" when it may): not a global IPv4 (RFC 6052
// section 3.1) or an address of this host, which would reach the process itself past any WAN-side
// filter.
func (p *Proxy) refuseReason(v4 netip.Addr) string {
	if !IsGlobalIPv4(v4) {
		return "non_global"
	}
	if set := p.own.Load(); set != nil {
		if _, ok := (*set)[v4]; ok {
			return "own_address"
		}
	}
	return ""
}
