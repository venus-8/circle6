package nat64

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestFlowRegistryAddRemoveAndCap(t *testing.T) {
	started := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	p := &Proxy{
		maxFlows: 1024,
		now:      func() time.Time { return started.Add(3 * time.Second) },
	}
	p.ctr.tcpLive.Store(2)
	p.ctr.udpLive.Store(1)
	p.flows.set = map[*liveFlow]struct{}{}

	client := netip.MustParseAddrPort("[2001:db8::1]:51000")
	f := p.flows.add("tcp", client, "192.0.2.1:443", started)
	f.to.Store(1234)
	f.from.Store(56789)
	gone := p.flows.add("udp", netip.MustParseAddrPort("[2001:db8::2]:1"), "192.0.2.2:53", started)
	p.flows.remove(gone)

	body, err := json.Marshal(p.Flows())
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"tcp_live":2,"udp_live":1,"max":1024,"flows":[{"proto":"tcp","client":"[2001:db8::1]:51000","dst":"192.0.2.1:443","started_at":"2026-11-17T10:00:00Z","idle_s":3,"bytes_to_ipv4":1234,"bytes_from_ipv4":56789}],"truncated":false}`
	if string(body) != want {
		t.Fatalf("flows:\n%s\nwant\n%s", body, want)
	}
	t.Logf("LIVEJSON /v1/flows %s", body)

	// Newest start first, then client, then dst. The gauges stay the live counters.
	base := started
	p2 := &Proxy{maxFlows: 1024, now: func() time.Time { return base }}
	p2.flows.set = map[*liveFlow]struct{}{}
	type row struct {
		proto, client, dst string
		at                 time.Time
	}
	rows := []row{
		{"tcp", "[2001:db8::1]:1", "192.0.2.1:1", base},
		{"tcp", "[2001:db8::1]:2", "192.0.2.1:9", base.Add(time.Second)},
		{"tcp", "[2001:db8::1]:2", "192.0.2.1:2", base.Add(time.Second)},
		{"udp", "[2001:db8::2]:1", "192.0.2.1:1", base.Add(time.Second)},
	}
	for _, r := range rows {
		p2.flows.add(r.proto, netip.MustParseAddrPort(r.client), r.dst, r.at)
	}
	got := p2.Flows().Flows
	wantOrder := []row{rows[2], rows[1], rows[3], rows[0]}
	if len(got) != len(wantOrder) {
		t.Fatalf("sorted len %d", len(got))
	}
	for i, w := range wantOrder {
		if got[i].Client != w.client || got[i].Dst != w.dst || got[i].StartedAt != w.at.Format(time.RFC3339) {
			t.Errorf("order[%d] = %s %s %s, want %s %s %s", i, got[i].Client, got[i].Dst, got[i].StartedAt, w.client, w.dst, w.at.Format(time.RFC3339))
		}
	}

	p3 := &Proxy{maxFlows: 0, now: func() time.Time { return base }}
	p3.flows.set = map[*liveFlow]struct{}{}
	for i := 1; i <= flowListCap+1; i++ {
		c := netip.AddrPortFrom(netip.MustParseAddr("2001:db8::1"), uint16(i))
		p3.flows.add("tcp", c, "192.0.2.1:443", base.Add(time.Duration(i)*time.Second))
	}
	list := p3.Flows()
	if !list.Truncated || len(list.Flows) != flowListCap || list.TCPLive != 0 || list.Max != 0 {
		t.Fatalf("cap: truncated=%v len=%d tcp_live=%d max=%d", list.Truncated, len(list.Flows), list.TCPLive, list.Max)
	}
	if list.Flows[0].Client != "[2001:db8::1]:4097" {
		t.Errorf("newest kept: %s", list.Flows[0].Client)
	}
	for _, e := range list.Flows {
		if e.Client == "[2001:db8::1]:1" {
			t.Fatal("oldest flow was kept past the cap")
		}
	}
}

func TestLiveFlowIdleAndBytes(t *testing.T) {
	d := newFakeDialer(t)
	px, nep, _ := newProxy(t, wkp, d, nil)
	c := newClient(t, nep)
	// 192.0.2.0/24 is non-global here and is refused before dial. 192.0.3.1 is admitted;
	// the fake dialer still connects on [::1].
	conn, err := dialTCP(t, c, "[64:ff9b::c000:301]:443", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	live := waitFlows(t, px, "payload counted", func(l FlowList) bool {
		return len(l.Flows) == 1 && l.Flows[0].BytesToIPv4 == 5
	})
	e := live.Flows[0]
	if e.Proto != "tcp" || e.Dst != "192.0.3.1:443" || len(e.Client) < len("[2001:db8::1]:") || e.Client[:len("[2001:db8::1]:")] != "[2001:db8::1]:" {
		t.Fatalf("flow: %+v", e)
	}
	if e.BytesFromIPv4 != 0 || live.TCPLive != 1 || live.UDPLive != 0 {
		t.Fatalf("while held: %+v list=%+v", e, live)
	}
	before := e.IdleS
	time.Sleep(1100 * time.Millisecond)
	again := px.Flows()
	if len(again.Flows) != 1 || again.Flows[0].IdleS < 1 || again.Flows[0].IdleS < before || again.Flows[0].BytesToIPv4 != 5 || again.Flows[0].BytesFromIPv4 != 0 {
		t.Fatalf("after idle: before=%d %+v", before, again)
	}
	body, err := json.Marshal(again)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("LIVEJSON /v1/flows-live %s", body)
	_ = conn.Close()
	waitFlows(t, px, "flow gone", func(l FlowList) bool { return len(l.Flows) == 0 && l.TCPLive == 0 })
}

func waitFlows(t *testing.T, px *Proxy, what string, cond func(FlowList) bool) FlowList {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var last FlowList
	for {
		last = px.Flows()
		if cond(last) {
			return last
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s: %+v", what, last)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestEgressWindowRotates(t *testing.T) {
	var now time.Time
	e := newEgress(func() time.Time { return now })
	failAt := time.Date(2026, 11, 17, 9, 58, 0, 0, time.UTC)
	okAt := time.Date(2026, 11, 17, 10, 0, 4, 0, time.UTC)
	dialErr := errors.New("dial tcp 192.0.2.1:443: i/o timeout")
	now = failAt
	e.note(false, dialErr)
	now = okAt
	e.note(true, nil)
	v := e.view()
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"minutes":5,"dials_ok":1,"dials_failed":1,"last_ok_at":"2026-11-17T10:00:04Z","last_failed_at":"2026-11-17T09:58:00Z","last_error":"dial tcp 192.0.2.1:443: i/o timeout"}`
	if string(body) != want {
		t.Fatalf("egress:\n%s\nwant\n%s", body, want)
	}
	t.Logf("LIVEJSON egress %s", body)

	now = failAt.Add(4 * time.Minute)
	if v = e.view(); v.DialsOK != 1 || v.DialsFailed != 1 {
		t.Fatalf("still in window at +4m: %+v", v)
	}
	now = failAt.Add(5 * time.Minute)
	if v = e.view(); v.DialsOK != 1 || v.DialsFailed != 0 {
		t.Fatalf("failure should have rotated out: %+v", v)
	}
	if v.LastError == nil || *v.LastError != dialErr.Error() || v.LastFailedAt == nil || v.LastOKAt == nil {
		t.Fatalf("last_* cleared by rotation: %+v", v)
	}
	now = okAt.Add(5 * time.Minute)
	if v = e.view(); v.DialsOK != 0 || v.DialsFailed != 0 {
		t.Fatalf("both should have rotated out: %+v", v)
	}
	later := okAt.Add(6 * time.Minute)
	now = later
	e.note(true, nil)
	v = e.view()
	if v.DialsOK != 1 || v.LastOKAt == nil || *v.LastOKAt != later.Format(time.RFC3339) || v.LastError == nil || *v.LastError != dialErr.Error() {
		t.Fatalf("later success: %+v", v)
	}
}

func TestEgressCountsDialsOnly(t *testing.T) {
	d := newFakeDialer(t)
	d.fail["192.0.3.1:443"] = errors.New("dial tcp 192.0.3.1:443: i/o timeout")
	px, nep, _ := newProxyCfg(t, Config{Prefix: wkp, Dialer: d, MaxFlows: 4})
	c := newClient(t, nep)
	tcpEcho(t, c, "[64:ff9b::c000:302]:443", "ok")
	if _, err := dialTCP(t, c, "[64:ff9b::c000:301]:443", 5*time.Second); err == nil {
		t.Fatal("failed dial connected")
	}
	if _, err := dialTCP(t, c, "[64:ff9b::a00:1]:443", 5*time.Second); err == nil {
		t.Fatal("non-global destination connected")
	}
	v := px.Egress()
	if v.DialsOK != 1 || v.DialsFailed != 1 || v.Minutes != EgressMinutes || v.LastError == nil {
		t.Fatalf("dials: %+v calls=%v", v, d.Calls())
	}
	for _, call := range d.Calls() {
		if call == "tcp4 10.0.0.1:443" {
			t.Fatalf("refusal was dialed: %v", d.Calls())
		}
	}

	d2 := newFakeDialer(t)
	px2, nep2, _ := newProxyCfg(t, Config{Prefix: wkp, Dialer: d2, MaxFlows: 1})
	c2 := newClient(t, nep2)
	held, err := dialTCP(t, c2, "[64:ff9b::c000:302]:443", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	waitStats(t, px2, "one live flow", func(s Stats) bool { return s.FlowsTCPLive == 1 })
	if _, err := dialTCP(t, c2, "[64:ff9b::c000:303]:443", 5*time.Second); err == nil {
		t.Fatal("flow over the cap connected")
	}
	if v := px2.Egress(); v.DialsOK != 1 || v.DialsFailed != 0 {
		t.Fatalf("cap drop counted as a dial: %+v calls=%v", v, d2.Calls())
	}
}

func TestHistoryBuckets(t *testing.T) {
	h := newHistory()
	t0 := time.Date(2026, 11, 17, 10, 0, 30, 0, time.UTC)
	t1 := time.Date(2026, 11, 17, 10, 1, 0, 0, time.UTC)
	t2 := time.Date(2026, 11, 17, 10, 2, 10, 0, time.UTC)
	h.start(t0, 0, 0)
	h.note(histTCP, 12, t0, 0, 0)
	h.note(histDial, 1, t0, 0, 0)
	h.note(histPing, 2, t0, 0, 0)
	h.fold(t0, 1024, 65536)
	h.note(histUDP, 4, t2, 1024, 65536)

	v := h.view(60, t2, 1024, 65536)
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"minutes":60,"buckets":[{"minute":"2026-11-17T10:00:00Z","flows_tcp":12,"flows_udp":0,"bytes_to_ipv4":1024,"bytes_from_ipv4":65536,"refused":0,"dial_failed":1,"cap_dropped":0,"pings":2},{"minute":"2026-11-17T10:01:00Z","flows_tcp":0,"flows_udp":0,"bytes_to_ipv4":0,"bytes_from_ipv4":0,"refused":0,"dial_failed":0,"cap_dropped":0,"pings":0},{"minute":"2026-11-17T10:02:00Z","flows_tcp":0,"flows_udp":4,"bytes_to_ipv4":0,"bytes_from_ipv4":0,"refused":0,"dial_failed":0,"cap_dropped":0,"pings":0}]}`
	if string(body) != want {
		t.Fatalf("history:\n%s\nwant\n%s", body, want)
	}
	t.Logf("LIVEJSON /v1/history %s", body)
	if v.Minutes != 60 || len(v.Buckets) != 3 {
		t.Fatalf("minutes echoes the request, not the bucket count: %+v", v)
	}

	one := h.view(1, t2, 1024, 65536)
	if one.Minutes != 1 || len(one.Buckets) != 1 || one.Buckets[0].Minute != "2026-11-17T10:02:00Z" || one.Buckets[0].FlowsUDP != 4 {
		t.Fatalf("one minute: %+v", one)
	}

	// A negative byte delta (totals zeroed) moves the baseline and adds nothing.
	h.fold(t2, 0, 0)
	after := h.view(1, t2, 0, 0)
	if after.Buckets[0].BytesToIPv4 != 0 || after.Buckets[0].FlowsUDP != 4 {
		t.Fatalf("negative delta: %+v", after)
	}
	full := h.view(60, t2, 0, 0)
	if full.Buckets[0].BytesToIPv4 != 1024 || full.Buckets[0].BytesFromIPv4 != 65536 {
		t.Fatalf("rolled-back totals rewrote the old minute: %+v", full.Buckets[0])
	}

	// Bytes sampled at the last instant of a minute land in that minute.
	b := newHistory()
	b.start(t0, 0, 0)
	b.fold(t1.Add(-time.Nanosecond), 100, 200)
	edge := b.view(60, t1, 100, 200)
	if len(edge.Buckets) != 2 || edge.Buckets[0].BytesToIPv4 != 100 || edge.Buckets[0].BytesFromIPv4 != 200 || edge.Buckets[1].BytesToIPv4 != 0 {
		t.Fatalf("boundary fold: %+v", edge)
	}

	b.drop(100, 200)
	b.start(t1, 100, 200)
	fresh := b.view(60, t1, 100, 200)
	if fresh.Minutes != 60 || len(fresh.Buckets) != 1 || fresh.Buckets[0].Minute != "2026-11-17T10:01:00Z" || fresh.Buckets[0].BytesToIPv4 != 0 || fresh.Buckets[0].FlowsUDP != 0 {
		t.Fatalf("after drop+start: %+v", fresh)
	}
}

func TestHistoryCountsEvents(t *testing.T) {
	px, _, _ := newProxyCfg(t, Config{Prefix: wkp, Dialer: &fakeDialer{}, Log: slog.New(slog.DiscardHandler)})
	px.SetMetrics(true)
	zero := px.History(60)
	if zero.Minutes != 60 || len(zero.Buckets) < 1 || histSum(zero) != (HistBucket{}) {
		t.Fatalf("just enabled: %+v", zero)
	}
	px.count(&px.ctr.pingsTotal, 2, histPing)
	px.SetMetrics(true) // already on: the count stays
	if got := histSum(px.History(60)); got.Pings != 2 {
		t.Fatalf("SetMetrics(true) while on reset history: %+v", got)
	}
	px.count(&px.ctr.refused, 1, histRefused)
	px.count(&px.ctr.capDropped, 3, histCap)
	px.ctr.add(&px.ctr.bytesTo, 1024)
	px.ctr.add(&px.ctr.bytesFrom, 65536)
	b := histSum(px.History(60))
	if b.Pings != 2 || b.Refused != 1 || b.CapDropped != 3 || b.BytesToIPv4 != 1024 || b.BytesFromIPv4 != 65536 {
		t.Fatalf("counted: %+v", b)
	}
	px.SetMetrics(false)
	if s := px.Stats(); s.PingsTotal != 0 || s.BytesToIPv4Total != 0 || s.FlowsRefusedTotal != 0 {
		t.Fatalf("off did not zero totals: %+v", s)
	}
	if off := px.History(60); len(off.Buckets) != 0 {
		t.Fatalf("off kept buckets: %+v", off)
	}
	px.count(&px.ctr.refused, 1, histRefused)
	if px.Stats().FlowsRefusedTotal != 0 {
		t.Fatal("count while off recorded")
	}
	px.SetMetrics(true)
	again := px.History(60)
	if len(again.Buckets) < 1 || histSum(again) != (HistBucket{}) {
		t.Fatalf("on after off: %+v", again)
	}
}

func histSum(v HistoryView) HistBucket {
	var s HistBucket
	for _, b := range v.Buckets {
		s.FlowsTCP += b.FlowsTCP
		s.FlowsUDP += b.FlowsUDP
		s.BytesToIPv4 += b.BytesToIPv4
		s.BytesFromIPv4 += b.BytesFromIPv4
		s.Refused += b.Refused
		s.DialFailed += b.DialFailed
		s.CapDropped += b.CapDropped
		s.Pings += b.Pings
	}
	return s
}

func TestHistoryRecordsAdmittedFlow(t *testing.T) {
	d := newFakeDialer(t)
	px, nep, _ := newProxy(t, wkp, d, nil)
	px.SetMetrics(true)
	c := newClient(t, nep)
	tcpEcho(t, c, "[64:ff9b::c000:301]:443", "hi")
	v := px.History(60)
	if len(v.Buckets) == 0 {
		t.Fatal("no bucket")
	}
	var tcp, to, from int64
	for _, b := range v.Buckets {
		tcp += b.FlowsTCP
		to += b.BytesToIPv4
		from += b.BytesFromIPv4
	}
	if tcp < 1 || to < 1 || from < 1 {
		t.Fatalf("admitted flow not in history: %+v", v)
	}
}

func TestOwnAddressView(t *testing.T) {
	fail := errors.New("fake: netlink down")
	var ips []string
	fn := func() ([]net.Addr, error) {
		if fail != nil {
			return nil, fail
		}
		return ifaceList(ips...)()
	}
	px, _, _ := newProxyCfg(t, Config{Prefix: wkp, Dialer: &fakeDialer{}, InterfaceAddrs: fn, Log: slog.New(slog.DiscardHandler)})
	v := px.OwnAddresses()
	if v.Count != 0 || v.RefreshedAt != nil || v.Error == nil || *v.Error != fail.Error() {
		t.Fatalf("startup failure: %+v", v)
	}
	fail = nil
	ips = []string{"192.0.2.10"}
	if err := px.refreshOwn(); err != nil {
		t.Fatal(err)
	}
	v = px.OwnAddresses()
	if v.Count != 1 || v.Error != nil || v.RefreshedAt == nil {
		t.Fatalf("after refresh: %+v", v)
	}
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte("192.0.2")) {
		t.Errorf("address leaked into own_addresses: %s", body)
	}
	t.Logf("LIVEJSON own_addresses %s", body)
}
