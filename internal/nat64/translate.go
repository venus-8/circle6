package nat64

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

const (
	// translateMSS is the TCP MSS clamp. No MSS option is added when the SYN has none.
	translateMSS = 1440
	// icmpQueryIdle is the idle timeout of an ICMP echo session (not a flow gauge).
	icmpQueryIdle = 60 * time.Second
	// portFirst and portLast are the inclusive pool-port window. Tests in this
	// package may narrow Translator.portLo/portHi; there is no flag.
	portFirst = 1024
	portLast  = 65535

	xTCP  = 6
	xUDP  = 17
	xICMP = 1

	// maxQuote6 is the most transport bytes an ICMPv6 error quotes: the error is
	// no longer than the IPv6 minimum MTU, 1280 (RFC 4443 section 2.4).
	maxQuote6 = 1280 - header.IPv6MinimumSize - header.ICMPv6MinimumSize - header.IPv6MinimumSize
	// fragQuoteMax is the most bytes of the original packet that a Fragmentation
	// Needed quotes: the whole message stays within 576 bytes (RFC 1812 section 4.3.2.3).
	fragQuoteMax = 576 - header.IPv4MinimumSize - header.ICMPv4MinimumSize
	// paramPointerNextHeader is the ICMPv6 Parameter Problem pointer to the IPv6
	// Next Header field (RFC 7915 section 4.2, protocol unreachable).
	paramPointerNextHeader = 6
)

// RejectTranslateMark reports a non-zero mark. translate has no per-flow socket,
// so a mark cannot be applied. The caller checks this before the TUN is opened.
func RejectTranslateMark(mark uint32) error {
	if mark != 0 {
		return errors.New("nat64: --mark cannot be used with mode translate")
	}
	return nil
}

// TranslateConfig wires a Translator. PoolFrom and PoolTo are inclusive IPv4.
// Mark must be 0. MaxFlows 0 means no cap; a negative value is an error.
type TranslateConfig struct {
	Prefix         netip.Prefix
	PoolFrom       netip.Addr
	PoolTo         netip.Addr
	MaxFlows       int
	Mark           uint32
	Log            *slog.Logger
	InterfaceAddrs func() ([]net.Addr, error)
	Now            func() time.Time
	// FakeIP nil leaves v6-v6 translation off. The IPv4 path is then unchanged.
	FakeIP *FakeIPConfig
}

// Translator is the packet path: one goroutine owns the BIB and the session
// table. It does not dial, mark, or run a userspace TCP stack.
type Translator struct {
	prefix   netip.Prefix
	poolFrom uint32
	poolTo   uint32
	maxFlows int
	log      *slog.Logger
	now      func() time.Time

	ifaceAddrs func() ([]net.Addr, error)
	own        atomic.Pointer[ownAddrs]
	ownInfo    ownInfo
	ownFailing bool

	// portLo and portHi are inclusive. Production stays portFirst..portLast.
	portLo, portHi uint16
	ipID           uint16

	mu        sync.Mutex // the datapath and Flows; not held across a TUN read
	sessions  map[sessKey]*session
	byRet     map[retKey]*session
	bibs      map[bibKey]*bibEntry
	used      map[portKey]struct{}
	tcpLive   int64
	udpLive   int64
	echoLive  int64 // ICMP echo sessions: they count against maxFlows like TCP and UDP
	lastSweep time.Time
	pktNow    time.Time

	// Pool slots are numbered addr offset * port count + port offset. frontier is
	// the first slot never handed out; free holds slots released since, oldest
	// first, and queued is the set of slots in it, so a slot is in it once. An
	// echo id taken by preference leaves its slot in free as a stale entry, which
	// allocPort skips. Both give an allocation at a full pool in O(1).
	frontier uint64
	free     []uint64
	queued   map[uint64]struct{}

	// fake is the v6-v6 table. Nil when nat64.fakeip is absent. Its mapping
	// mutex is not Translator.mu; see fakeState.
	fake *fakeState
}

type portKey struct {
	addr uint32
	port uint16
}

type bibKey struct {
	proto uint8
	src   netip.Addr
	port  uint16
}

type bibEntry struct {
	addr uint32
	port uint16
	n    int
}

type sessKey struct {
	proto uint8
	src   netip.Addr
	sport uint16
	dst   netip.Addr
	dport uint16
}

type retKey struct {
	proto    uint8
	pool     uint32
	poolPort uint16
	dst      uint32
	dport    uint16
}

type session struct {
	key     sessKey
	ret     retKey
	bib     bibKey
	last    time.Time // last packet either way: session expiry
	payload time.Time // last payload byte either way, admission before the first: idle_s
	started time.Time
	idle    time.Duration
	to      int64
	from    int64
}

// NewTranslator checks the mark, the prefix and the pool. It does not open a TUN.
func NewTranslator(cfg TranslateConfig) (*Translator, error) {
	if err := RejectTranslateMark(cfg.Mark); err != nil {
		return nil, err
	}
	p := cfg.Prefix.Masked()
	if !p.IsValid() || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() != 96 {
		return nil, fmt.Errorf("nat64: prefix %v must be an IPv6 /96", cfg.Prefix)
	}
	if !cfg.PoolFrom.Is4() || !cfg.PoolTo.Is4() {
		return nil, errors.New("nat64: pool required")
	}
	from, to := addr4u(cfg.PoolFrom), addr4u(cfg.PoolTo)
	if to < from {
		return nil, errors.New("nat64: pool range is reversed")
	}
	if cfg.MaxFlows < 0 {
		return nil, fmt.Errorf("nat64: MaxFlows %d is negative", cfg.MaxFlows)
	}
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	ifaces := cfg.InterfaceAddrs
	if ifaces == nil {
		ifaces = net.InterfaceAddrs
	}
	t := &Translator{
		prefix:     p,
		poolFrom:   from,
		poolTo:     to,
		maxFlows:   cfg.MaxFlows,
		log:        log,
		now:        now,
		ifaceAddrs: ifaces,
		portLo:     portFirst,
		portHi:     portLast,
		sessions:   map[sessKey]*session{},
		byRet:      map[retKey]*session{},
		bibs:       map[bibKey]*bibEntry{},
		used:       map[portKey]struct{}{},
		queued:     map[uint64]struct{}{},
	}
	if cfg.FakeIP != nil {
		fs, ferr := newFakeState(cfg.FakeIP, p)
		if ferr != nil {
			return nil, ferr
		}
		t.fake = fs
	}
	t.own.Store(&ownAddrs{})
	t.refreshOwn()
	return t, nil
}

// Run reads and writes dev at tunOffset until ctx ends or the device closes.
// One goroutine owns the table. A second goroutine only refreshes own addresses.
func (t *Translator) Run(ctx context.Context, dev tun.Device) error {
	if dev == nil {
		return errors.New("nat64: tun device is nil")
	}
	ownCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go t.watchOwn(ownCtx)

	readBuf := make([]byte, tunOffset+maxPacket)
	writeBuf := make([]byte, tunOffset+maxPacket)
	bufs := [][]byte{readBuf}
	sizes := []int{0}
	for {
		if ctx.Err() != nil {
			return nil
		}
		n, err := dev.Read(bufs, sizes, tunOffset)
		if errors.Is(err, tun.ErrTooManySegments) {
			n = min(n+1, len(bufs))
			err = nil
		}
		if n > 0 && sizes[0] > 0 && sizes[0] <= maxPacket {
			in := readBuf[tunOffset : tunOffset+sizes[0]]
			wn := t.translate(in, writeBuf[tunOffset:tunOffset+maxPacket])
			if wn > 0 {
				w := writeBuf[:tunOffset+wn]
				if _, werr := dev.Write([][]byte{w}, tunOffset); werr != nil && errors.Is(werr, os.ErrClosed) {
					return nil
				}
			}
		}
		switch {
		case err == nil:
		case errors.Is(err, os.ErrClosed):
			return nil
		default:
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("tun read: %w", err)
		}
	}
}

func (t *Translator) watchOwn(ctx context.Context) {
	tick := time.NewTicker(ownAddrInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			t.refreshOwn()
		}
	}
}

func (t *Translator) refreshOwn() {
	set, err := readOwnAddrs(t.ifaceAddrs)
	if err != nil {
		t.ownInfo.fail(err)
		if !t.ownFailing {
			t.log.Warn("own address refresh failed", "error", err)
		}
		t.ownFailing = true
		return
	}
	t.own.Store(&set)
	t.ownInfo.ok(len(set), t.now())
	t.ownFailing = false
	if t.fake != nil {
		t.refreshOwn6()
	}
}

// OwnAddresses is the own_addresses object of /v1/status.
func (t *Translator) OwnAddresses() OwnView {
	if t == nil {
		return OwnView{}
	}
	return t.ownInfo.view()
}

// Egress is the egress object of /v1/status. translate does not dial.
func (t *Translator) Egress() EgressView { return EgressView{Minutes: EgressMinutes} }

// LiveFlows is the flows object of /v1/status. Live echo sessions are reported
// as pings_in_flight; they count against the cap like TCP and UDP flows.
func (t *Translator) LiveFlows() LiveFlows {
	if t == nil {
		return LiveFlows{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return LiveFlows{TCPLive: t.tcpLive, UDPLive: t.udpLive, Max: int64(t.maxFlows), PingsInFlight: t.echoLive}
}

// Flows is the body of /v1/flows. ICMP sessions are omitted. The list is capped
// at flowListCap, newest start first.
func (t *Translator) Flows() FlowList {
	if t == nil {
		return FlowList{Flows: []FlowEntry{}}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	items := make([]*session, 0, len(t.sessions))
	for _, s := range t.sessions {
		if s.key.proto == xTCP || s.key.proto == xUDP {
			items = append(items, s)
		}
	}
	slices.SortFunc(items, func(a, b *session) int {
		ac := netip.AddrPortFrom(a.key.src, a.key.sport).String()
		bc := netip.AddrPortFrom(b.key.src, b.key.sport).String()
		ad := netip.AddrPortFrom(a.key.dst, a.key.dport).String()
		bd := netip.AddrPortFrom(b.key.dst, b.key.dport).String()
		return cmp.Or(b.started.Compare(a.started), cmp.Compare(ac, bc), cmp.Compare(ad, bd))
	})
	trunc := len(items) > flowListCap
	if trunc {
		items = items[:flowListCap]
	}
	out := make([]FlowEntry, 0, len(items))
	for _, s := range items {
		idle := int64(now.Sub(s.payload) / time.Second)
		if idle < 0 {
			idle = 0
		}
		proto := "tcp"
		if s.key.proto == xUDP {
			proto = "udp"
		}
		out = append(out, FlowEntry{
			Proto:         proto,
			Client:        netip.AddrPortFrom(s.key.src, s.key.sport).String(),
			Dst:           netip.AddrPortFrom(s.key.dst, s.key.dport).String(),
			StartedAt:     s.started.UTC().Format(time.RFC3339),
			IdleS:         idle,
			BytesToIPv4:   s.to,
			BytesFromIPv4: s.from,
		})
	}
	return FlowList{TCPLive: t.tcpLive, UDPLive: t.udpLive, Max: int64(t.maxFlows), Flows: out, Truncated: trunc}
}

// translate writes one packet into out and returns its length. 0 means drop.
// in and out must not overlap. The caller is the datapath goroutine or a test.
func (t *Translator) translate(in, out []byte) int {
	if len(in) == 0 || len(out) < header.IPv6MinimumSize {
		return 0
	}
	// A packet for the fake prefix or the fakeip source range is v6-v6.
	// Anything else, and the whole path when fake is nil, is the IPv4 path.
	if t.fake != nil {
		if n, handled := t.fakeTranslate(in, out); handled {
			return n
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pktNow = t.now()
	t.expire(t.pktNow)
	switch header.IPVersion(in) {
	case header.IPv6Version:
		return t.from6(in, out)
	case header.IPv4Version:
		return t.from4(in, out)
	default:
		return 0
	}
}

func (t *Translator) expire(now time.Time) {
	if !t.lastSweep.IsZero() && now.Sub(t.lastSweep) < time.Second {
		return
	}
	t.lastSweep = now
	for _, s := range t.sessions {
		if now.Sub(s.last) >= s.idle {
			t.freeSession(s)
		}
	}
	t.expireFake(now)
}

func (t *Translator) from6(in, out []byte) int {
	if len(in) < header.IPv6MinimumSize {
		return 0
	}
	ip := header.IPv6(in)
	dst6 := addrOf(ip.DestinationAddress())
	if !dst6.Is6() || !t.prefix.Contains(dst6) {
		return 0
	}
	proto, ok := map6(ip.NextHeader())
	if !ok {
		return 0 // extension headers, fragments included, are not walked
	}
	plen := int(ip.PayloadLength())
	if header.IPv6MinimumSize+plen > len(in) {
		return 0
	}
	seg := in[header.IPv6MinimumSize : header.IPv6MinimumSize+plen]
	src6 := addrOf(ip.SourceAddress())
	if !src6.Is6() || src6.IsMulticast() || src6.IsLoopback() || src6.IsUnspecified() || t.prefix.Contains(src6) {
		return 0 // not a client: a reply to an in-prefix source would re-enter the translator
	}
	dst4, ok := extract4(dst6)
	if !ok || !IsGlobalIPv4(dst4) || t.isOwn(dst4) {
		return 0
	}
	hop, ok := decHop(ip.HopLimit())
	if !ok {
		return 0 // 0 or 1: drop before a session exists; no time exceeded
	}
	if proto == xICMP {
		return t.icmp6(src6, dst6, dst4, hop, seg, out)
	}
	sport, dport, ok := tuplePorts(proto, seg)
	if !ok || !transportOK(proto, seg) {
		return 0
	}
	key := sessKey{proto: proto, src: src6, sport: sport, dst: dst4, dport: dport}
	// A TCP 5-tuple is created only by SYN. After RST frees it, a later
	// non-SYN packet on the same ports is dropped; a new SYN may allocate.
	if proto == xTCP && header.TCP(seg).Flags()&header.TCPFlagSyn == 0 {
		if _, exists := t.sessions[key]; !exists {
			return 0
		}
	}
	s := t.establish(key, 0, false)
	if s == nil {
		if proto != xTCP {
			return 0
		}
		return t.rst6(out, dst6, src6, dport, sport, header.TCP(seg))
	}
	if len(out) < header.IPv4MinimumSize+len(seg) || header.IPv4MinimumSize+len(seg) > 65535 {
		return 0
	}
	copy(out[header.IPv4MinimumSize:], seg)
	oseg := out[header.IPv4MinimumSize : header.IPv4MinimumSize+len(seg)]
	rewriteSrcPort(oseg, s.ret.poolPort)
	if proto == xTCP {
		clampMSS(header.TCP(oseg))
	} else {
		setUDPLen(oseg)
	}
	pool := u4addr(s.ret.pool)
	transportSum(wireProto(proto), tcpip.AddrFrom4(pool.As4()), tcpip.AddrFrom4(dst4.As4()), oseg)
	n := finishV4(out, pool, dst4, proto, hop, t.nextID(), len(seg))
	if pay := payloadLen(proto, seg); pay > 0 {
		s.to += int64(pay)
		s.payload = t.pktNow
	}
	if proto == xTCP && header.TCP(oseg).Flags()&header.TCPFlagRst != 0 {
		t.freeSession(s)
	}
	return n
}

func (t *Translator) from4(in, out []byte) int {
	if len(in) < header.IPv4MinimumSize || header.IPVersion(in) != header.IPv4Version {
		return 0
	}
	ip := header.IPv4(in)
	hlen := int(ip.HeaderLength())
	tlen := int(ip.TotalLength())
	if hlen < header.IPv4MinimumSize || tlen < hlen || tlen > len(in) {
		return 0
	}
	if ip.More() || ip.FragmentOffset() != 0 {
		return 0
	}
	dst4 := addrOf(ip.DestinationAddress())
	src4 := addrOf(ip.SourceAddress())
	if !dst4.Is4() || !src4.Is4() || !t.inPool(dst4) {
		return 0
	}
	hop, ok := decHop(ip.TTL())
	if !ok {
		return 0 // 0 or 1: drop before the session is touched; no time exceeded
	}
	proto, ok := map4(ip.Protocol())
	if !ok {
		return 0
	}
	seg := in[hlen:tlen]
	if proto == xICMP {
		return t.icmp4(in[:tlen], src4, dst4, hop, seg, out)
	}
	sport, dport, ok := tuplePorts(proto, seg)
	if !ok || !transportOK(proto, seg) {
		return 0
	}
	s := t.byRet[retKey{proto: proto, pool: addr4u(dst4), poolPort: dport, dst: addr4u(src4), dport: sport}]
	if s == nil {
		return 0
	}
	s.last = t.pktNow
	if header.IPv6MinimumSize+len(seg) > MTU {
		return t.fragNeeded(in[:tlen], out)
	}
	if len(out) < header.IPv6MinimumSize+len(seg) {
		return 0
	}
	copy(out[header.IPv6MinimumSize:], seg)
	oseg := out[header.IPv6MinimumSize : header.IPv6MinimumSize+len(seg)]
	rewriteDstPort(oseg, s.key.sport)
	if proto == xTCP {
		clampMSS(header.TCP(oseg))
	} else {
		setUDPLen(oseg)
	}
	v6src := t.embed(src4)
	v6dst := s.key.src
	transportSum(wireProto(proto), tcpip.AddrFrom16(v6src.As16()), tcpip.AddrFrom16(v6dst.As16()), oseg)
	n := finishV6(out, v6src, v6dst, v6Next(proto), hop, len(seg))
	if pay := payloadLen(proto, seg); pay > 0 {
		s.from += int64(pay)
		s.payload = t.pktNow
	}
	if proto == xTCP && header.TCP(oseg).Flags()&header.TCPFlagRst != 0 {
		t.freeSession(s)
	}
	return n
}

func (t *Translator) establish(key sessKey, prefer uint16, hasPrefer bool) *session {
	if s := t.sessions[key]; s != nil {
		s.last = t.pktNow
		return s
	}
	// No forced sweep when the pool or the cap is full: translate already sweeps
	// once a second, and a sweep per refused SYN would hand one client the datapath.
	return t.allocSession(key, prefer, hasPrefer)
}

func (t *Translator) allocSession(key sessKey, prefer uint16, hasPrefer bool) *session {
	if t.atCap() {
		return nil
	}
	bk := bibKey{proto: key.proto, src: key.src, port: key.sport}
	b := t.bibs[bk]
	if b == nil {
		addr, port, ok := t.allocPort(prefer, hasPrefer)
		if !ok {
			return nil
		}
		b = &bibEntry{addr: addr, port: port}
		t.bibs[bk] = b
	}
	s := &session{
		key:     key,
		bib:     bk,
		ret:     retKey{proto: key.proto, pool: b.addr, poolPort: b.port, dst: addr4u(key.dst), dport: key.dport},
		last:    t.pktNow,
		payload: t.pktNow,
		started: t.pktNow,
		idle:    idleOf(key.proto),
	}
	t.sessions[key] = s
	t.byRet[s.ret] = s
	b.n++
	switch key.proto {
	case xTCP:
		t.tcpLive++
	case xUDP:
		t.udpLive++
	default:
		t.echoLive++
	}
	return s
}

func (t *Translator) atCap() bool {
	return t.maxFlows > 0 && t.tcpLive+t.udpLive+t.echoLive >= int64(t.maxFlows)
}

func (t *Translator) freeSession(s *session) {
	if s == nil {
		return
	}
	delete(t.sessions, s.key)
	delete(t.byRet, s.ret)
	switch s.key.proto {
	case xTCP:
		if t.tcpLive > 0 {
			t.tcpLive--
		}
	case xUDP:
		if t.udpLive > 0 {
			t.udpLive--
		}
	default:
		if t.echoLive > 0 {
			t.echoLive--
		}
	}
	b := t.bibs[s.bib]
	if b == nil {
		return
	}
	b.n--
	if b.n > 0 {
		return
	}
	delete(t.bibs, s.bib)
	delete(t.used, portKey{addr: b.addr, port: b.port})
	t.release(b.addr, b.port)
}

// slot is the number of a pool address and port inside the port window.
func (t *Translator) slot(addr uint32, port uint16) (uint64, bool) {
	if addr < t.poolFrom || addr > t.poolTo || port < t.portLo || port > t.portHi {
		return 0, false
	}
	return uint64(addr-t.poolFrom)*t.portCount() + uint64(port-t.portLo), true
}

// release queues a freed slot for allocPort unless it is queued already.
func (t *Translator) release(addr uint32, port uint16) {
	idx, ok := t.slot(addr, port)
	if !ok {
		return
	}
	if _, in := t.queued[idx]; in {
		return
	}
	t.queued[idx] = struct{}{}
	t.free = append(t.free, idx)
}

func (t *Translator) allocPort(prefer uint16, hasPrefer bool) (uint32, uint16, bool) {
	if hasPrefer {
		a := t.poolFrom
		for {
			k := portKey{addr: a, port: prefer}
			if _, used := t.used[k]; !used {
				t.used[k] = struct{}{}
				return a, prefer, true
			}
			if a == t.poolTo {
				break
			}
			a++
		}
	}
	nPort := t.portCount()
	nAddr := uint64(t.poolTo-t.poolFrom) + 1
	if nPort == 0 || nAddr == 0 {
		return 0, 0, false
	}
	total := nAddr * nPort
	// Never-used slots first, then released ones oldest first; a slot an echo id
	// took by preference is skipped where it is met, once.
	for t.frontier < total {
		idx := t.frontier
		t.frontier++
		if addr, port, ok := t.takeSlot(idx, nPort); ok {
			return addr, port, true
		}
	}
	for len(t.free) > 0 {
		idx := t.free[0]
		t.free = t.free[1:]
		delete(t.queued, idx)
		if idx >= total {
			continue
		}
		if addr, port, ok := t.takeSlot(idx, nPort); ok {
			return addr, port, true
		}
	}
	t.free = nil
	return 0, 0, false
}

func (t *Translator) takeSlot(idx, nPort uint64) (uint32, uint16, bool) {
	addr := t.poolFrom + uint32(idx/nPort)
	port := t.portLo + uint16(idx%nPort)
	k := portKey{addr: addr, port: port}
	if _, used := t.used[k]; used {
		return 0, 0, false
	}
	t.used[k] = struct{}{}
	return addr, port, true
}

func (t *Translator) portCount() uint64 {
	if t.portHi < t.portLo {
		return 0
	}
	return uint64(t.portHi-t.portLo) + 1
}

func (t *Translator) inPool(a netip.Addr) bool {
	if !a.Is4() {
		return false
	}
	v := addr4u(a)
	return v >= t.poolFrom && v <= t.poolTo
}

func (t *Translator) isOwn(a netip.Addr) bool {
	set := t.own.Load()
	if set == nil {
		return false
	}
	_, ok := (*set)[a]
	return ok
}

func (t *Translator) embed(v4 netip.Addr) netip.Addr {
	b := t.prefix.Addr().As16()
	v := v4.As4()
	copy(b[12:], v[:])
	return netip.AddrFrom16(b)
}

func (t *Translator) nextID() uint16 {
	t.ipID++
	if t.ipID == 0 {
		t.ipID = 1
	}
	return t.ipID
}

func (t *Translator) rst6(out []byte, src, dst netip.Addr, sport, dport uint16, tcp header.TCP) int {
	const tlen = header.TCPMinimumSize
	if len(tcp) < header.TCPMinimumSize || len(out) < header.IPv6MinimumSize+tlen {
		return 0
	}
	pay := 0
	if off := int(tcp.DataOffset()); off >= header.TCPMinimumSize && off <= len(tcp) {
		pay = len(tcp) - off
	}
	ack := tcp.SequenceNumber() + tcpSegLen(tcp.Flags(), pay)
	th := header.TCP(out[header.IPv6MinimumSize : header.IPv6MinimumSize+tlen])
	th.Encode(&header.TCPFields{
		SrcPort:    sport,
		DstPort:    dport,
		SeqNum:     0,
		AckNum:     ack,
		DataOffset: tlen,
		Flags:      header.TCPFlagRst | header.TCPFlagAck,
	})
	transportSum(header.TCPProtocolNumber, tcpip.AddrFrom16(src.As16()), tcpip.AddrFrom16(dst.As16()), th)
	return finishV6(out, src, dst, uint8(header.TCPProtocolNumber), 64, tlen)
}

func (t *Translator) icmp6(src6, dst6, dst4 netip.Addr, hop uint8, seg, out []byte) int {
	if len(seg) < header.ICMPv6MinimumSize {
		return 0
	}
	switch seg[0] {
	case 128:
		return t.echo6(src6, dst4, hop, seg, out)
	case 1, 2:
		return t.err6(dst4, hop, seg, out)
	default:
		return 0
	}
}

func (t *Translator) echo6(src6, dst4 netip.Addr, hop uint8, seg, out []byte) int {
	id := binary.BigEndian.Uint16(seg[4:6])
	s := t.establish(sessKey{proto: xICMP, src: src6, sport: id, dst: dst4, dport: 0}, id, true)
	if s == nil {
		return 0
	}
	if len(out) < header.IPv4MinimumSize+len(seg) || header.IPv4MinimumSize+len(seg) > 65535 {
		return 0
	}
	copy(out[header.IPv4MinimumSize:], seg)
	oseg := out[header.IPv4MinimumSize : header.IPv4MinimumSize+len(seg)]
	oseg[0] = 8 // echo request
	binary.BigEndian.PutUint16(oseg[4:6], s.ret.poolPort)
	icmp4Sum(oseg)
	pool := u4addr(s.ret.pool)
	return finishV4(out, pool, dst4, xICMP, hop, t.nextID(), len(seg))
}

func (t *Translator) err6(dst4 netip.Addr, hop uint8, seg, out []byte) int {
	code, tooBig, ok := icmp6to4(seg[0], seg[1])
	if !ok {
		return 0
	}
	q := t.sessionFrom6(seg[header.ICMPv6MinimumSize:])
	if q == nil {
		return 0
	}
	// An error never refreshes the session: only traffic of the session does.
	s := q.s
	need := header.IPv4MinimumSize + header.ICMPv4MinimumSize + header.IPv4MinimumSize + len(q.body)
	if len(out) < need || need > 65535 || header.IPv4MinimumSize+q.plen > 65535 {
		return 0
	}
	icmp := out[header.IPv4MinimumSize : header.IPv4MinimumSize+header.ICMPv4MinimumSize]
	clear(icmp)
	icmp[0] = 3
	icmp[1] = code
	if tooBig {
		header.ICMPv4(icmp).SetMTU(mtu4(header.ICMPv6(seg).MTU()))
	}
	ih := out[header.IPv4MinimumSize+header.ICMPv4MinimumSize:]
	copy(ih[header.IPv4MinimumSize:], q.body)
	server := u4addr(s.ret.dst)
	pool := u4addr(s.ret.pool)
	quote6to4(q, ih[header.IPv4MinimumSize:header.IPv4MinimumSize+len(q.body)], t.embed(server), s.key.src, server, pool, s.ret.poolPort)
	finishV4(ih, server, pool, q.proto, q.ttl, t.nextID(), q.plen)
	icmp4Sum(out[header.IPv4MinimumSize:need])
	return finishV4(out, pool, dst4, xICMP, hop, t.nextID(), need-header.IPv4MinimumSize)
}

func (t *Translator) icmp4(pkt []byte, src4, dst4 netip.Addr, hop uint8, seg, out []byte) int {
	if len(seg) < header.ICMPv4MinimumSize {
		return 0
	}
	switch seg[0] {
	case 0:
		return t.echoReply4(pkt, src4, dst4, hop, seg, out)
	case 3:
		return t.err4(src4, hop, seg, out)
	default:
		return 0
	}
}

func (t *Translator) echoReply4(pkt []byte, src4, dst4 netip.Addr, hop uint8, seg, out []byte) int {
	id := binary.BigEndian.Uint16(seg[4:6])
	s := t.byRet[retKey{proto: xICMP, pool: addr4u(dst4), poolPort: id, dst: addr4u(src4), dport: 0}]
	if s == nil {
		return 0
	}
	s.last = t.pktNow
	if header.IPv6MinimumSize+len(seg) > MTU {
		return t.fragNeeded(pkt, out)
	}
	if len(out) < header.IPv6MinimumSize+len(seg) {
		return 0
	}
	copy(out[header.IPv6MinimumSize:], seg)
	oseg := out[header.IPv6MinimumSize : header.IPv6MinimumSize+len(seg)]
	oseg[0] = 129 // echo reply
	binary.BigEndian.PutUint16(oseg[4:6], s.key.sport)
	v6src := t.embed(src4)
	v6dst := s.key.src
	icmp6Sum(oseg, v6src, v6dst)
	return finishV6(out, v6src, v6dst, uint8(header.ICMPv6ProtocolNumber), hop, len(seg))
}

func (t *Translator) err4(src4 netip.Addr, hop uint8, seg, out []byte) int {
	typ, code, ok := icmp4to6(seg[1])
	if !ok {
		return 0
	}
	q := t.sessionFrom4(seg[header.ICMPv4MinimumSize:])
	if q == nil {
		return 0
	}
	// An error never refreshes the session: only traffic of the session does.
	s := q.s
	body := q.body[:min(len(q.body), maxQuote6)]
	need := header.IPv6MinimumSize + header.ICMPv6MinimumSize + header.IPv6MinimumSize + len(body)
	if len(out) < need {
		return 0
	}
	icmp := out[header.IPv6MinimumSize : header.IPv6MinimumSize+header.ICMPv6MinimumSize]
	clear(icmp)
	icmp[0] = typ
	icmp[1] = code
	switch typ {
	case 2:
		header.ICMPv6(icmp).SetMTU(mtu6(header.ICMPv4(seg).MTU(), q.total))
	case 4:
		binary.BigEndian.PutUint32(icmp[4:8], paramPointerNextHeader)
	}
	ih := out[header.IPv6MinimumSize+header.ICMPv6MinimumSize:]
	copy(ih[header.IPv6MinimumSize:], body)
	client := s.key.src
	server := t.embed(u4addr(s.ret.dst))
	quote4to6(q, ih[header.IPv6MinimumSize:header.IPv6MinimumSize+len(body)], u4addr(s.ret.pool), u4addr(s.ret.dst), client, server, s.key.sport)
	finishV6(ih, client, server, v6Next(q.proto), q.ttl, q.plen)
	v6src := t.embed(src4)
	icmp6Sum(out[header.IPv6MinimumSize:need], v6src, client)
	return finishV6(out, v6src, client, uint8(header.ICMPv6ProtocolNumber), hop, need-header.IPv6MinimumSize)
}

// fragNeeded answers an IPv4 packet whose translation would be longer than the
// TUN MTU with ICMPv4 Fragmentation Needed to its sender, from the address it was
// sent to. RFC 7915 section 4 asks for IPv6 fragmentation when DF is clear; this
// path does not fragment and answers the same for both.
func (t *Translator) fragNeeded(pkt, out []byte) int {
	ip := header.IPv4(pkt)
	head := pkt[:min(len(pkt), fragQuoteMax)]
	need := header.IPv4MinimumSize + header.ICMPv4MinimumSize + len(head)
	if len(out) < need {
		return 0
	}
	icmp := out[header.IPv4MinimumSize:need]
	clear(icmp[:header.ICMPv4MinimumSize])
	icmp[0] = 3
	icmp[1] = 4
	binary.BigEndian.PutUint16(icmp[6:8], MTU-(header.IPv6MinimumSize-header.IPv4MinimumSize))
	copy(icmp[header.ICMPv4MinimumSize:], head)
	icmp4Sum(icmp)
	return finishV4(out, addrOf(ip.DestinationAddress()), addrOf(ip.SourceAddress()), xICMP, 64, t.nextID(), need-header.IPv4MinimumSize)
}

// quote is an embedded packet of an ICMP error, matched to its session.
type quote struct {
	s     *session
	proto uint8
	ttl   uint8
	total int    // IPv4 quote only: the total length the quoted header claims, for the MTU plateau rule
	plen  int    // transport length the quoted header claims
	body  []byte // transport bytes present in the quote, at most plen
}

// sessionFrom4 reads an embedded IPv4 packet that may be shorter than its total
// length (ICMP errors quote a prefix) or longer (RFC 4884 pads the quote and
// appends an extension structure: the total length says where the packet ends,
// the rest is dropped). The quote is of a packet we sent to the server, so for
// ICMP it is an echo request.
func (t *Translator) sessionFrom4(b []byte) *quote {
	if len(b) < header.IPv4MinimumSize || header.IPVersion(b) != header.IPv4Version {
		return nil
	}
	ip := header.IPv4(b)
	hlen := int(ip.HeaderLength())
	if hlen < header.IPv4MinimumSize || hlen > len(b) {
		return nil
	}
	if ip.More() || ip.FragmentOffset() != 0 {
		return nil
	}
	proto, ok := map4(ip.Protocol())
	if !ok {
		return nil
	}
	body := b[hlen:]
	plen := len(body)
	if tl := int(ip.TotalLength()); tl >= hlen {
		plen = tl - hlen
		body = body[:min(len(body), plen)]
	}
	sport, dport, ok := tuplePorts(proto, body)
	if !ok || (proto == xICMP && body[0] != 8) {
		return nil
	}
	src := addrOf(ip.SourceAddress())
	dst := addrOf(ip.DestinationAddress())
	if !src.Is4() || !dst.Is4() {
		return nil
	}
	s := t.byRet[retKey{proto: proto, pool: addr4u(src), poolPort: sport, dst: addr4u(dst), dport: dport}]
	if s == nil {
		return nil
	}
	return &quote{s: s, proto: proto, ttl: ip.TTL(), total: hlen + plen, plen: plen, body: body}
}

// sessionFrom6 is sessionFrom4 for an embedded IPv6 packet: the quote is of a
// packet we sent to the client, so for ICMP it is an echo reply.
func (t *Translator) sessionFrom6(b []byte) *quote {
	if len(b) < header.IPv6MinimumSize || header.IPVersion(b) != header.IPv6Version {
		return nil
	}
	ip := header.IPv6(b)
	proto, ok := map6(ip.NextHeader())
	if !ok {
		return nil
	}
	body := b[header.IPv6MinimumSize:]
	plen := len(body)
	if pl := int(ip.PayloadLength()); pl > 0 {
		plen = pl
		body = body[:min(len(body), pl)]
	}
	sport, dport, ok := tuplePorts(proto, body)
	if !ok || (proto == xICMP && body[0] != 129) {
		return nil
	}
	client := addrOf(ip.DestinationAddress())
	server, ok := extract4(addrOf(ip.SourceAddress()))
	if !ok || !client.Is6() || !server.Is4() {
		return nil
	}
	// The quoted packet is one we wrote to the client: source port is the
	// server's, destination port is the client's. An echo session is keyed by the
	// client's identifier alone.
	key := sessKey{proto: proto, src: client, sport: dport, dst: server, dport: sport}
	if proto == xICMP {
		key = sessKey{proto: proto, src: client, sport: sport, dst: server, dport: 0}
	}
	s := t.sessions[key]
	if s == nil {
		return nil
	}
	return &quote{s: s, proto: proto, ttl: ip.HopLimit(), plen: plen, body: body}
}

// quote4to6 rewrites the quoted transport bytes b of a packet we sent from the
// pool to the server, so that they read as the packet the client sent: the
// source port is the client's and, by RFC 7915 section 4.3, an echo request is
// an ICMPv6 echo request. The transport checksum is updated incrementally
// (RFC 1624) for the changed addresses, port and type, so it is the one the
// client computed also when the quote is cut short.
func quote4to6(q *quote, b []byte, pool, server, client, server6 netip.Addr, port uint16) {
	switch q.proto {
	case xTCP, xUDP:
		requote(q.proto, b, true, port, addrSum(pool, addrSum(server, 0)), addrSum(client, addrSum(server6, 0)))
	case xICMP:
		oldWords := checksum.Combine(uint16(b[0])<<8|uint16(b[1]), binary.BigEndian.Uint16(b[4:6]))
		b[0] = 128
		binary.BigEndian.PutUint16(b[4:6], port)
		newWords := checksum.Combine(uint16(b[0])<<8|uint16(b[1]), port)
		newWords = checksum.Combine(newWords, pseudo6(client, server6, q.plen))
		binary.BigEndian.PutUint16(b[2:4], csumUpdate(binary.BigEndian.Uint16(b[2:4]), oldWords, newWords))
	}
}

// quote6to4 is quote4to6 for a packet we sent from the server to the client:
// the destination port is the pool port and an echo reply is an ICMPv4 echo reply.
func quote6to4(q *quote, b []byte, server6, client, server, pool netip.Addr, port uint16) {
	switch q.proto {
	case xTCP, xUDP:
		requote(q.proto, b, false, port, addrSum(client, addrSum(server6, 0)), addrSum(pool, addrSum(server, 0)))
	case xICMP:
		oldWords := checksum.Combine(uint16(b[0])<<8|uint16(b[1]), binary.BigEndian.Uint16(b[4:6]))
		oldWords = checksum.Combine(oldWords, pseudo6(server6, client, q.plen))
		b[0] = 0
		binary.BigEndian.PutUint16(b[4:6], port)
		newWords := checksum.Combine(uint16(b[0])<<8|uint16(b[1]), port)
		binary.BigEndian.PutUint16(b[2:4], csumUpdate(binary.BigEndian.Uint16(b[2:4]), oldWords, newWords))
	}
}

// requote sets the source or destination port of a quoted TCP or UDP header and
// moves its checksum from the old address words to the new ones. A quote cut
// before the checksum field, and a UDP checksum of 0 (none), are left alone
// apart from the port.
func requote(proto uint8, b []byte, srcPort bool, port, oldAddr, newAddr uint16) {
	off := header.TCPChecksumOffset
	if proto == xUDP {
		off = 6
	}
	if len(b) < off+2 || (proto == xUDP && binary.BigEndian.Uint16(b[off:]) == 0) {
		if srcPort {
			rewriteSrcPort(b, port)
		} else {
			rewriteDstPort(b, port)
		}
		return
	}
	var tp header.ChecksummableTransport = header.TCP(b)
	if proto == xUDP {
		tp = header.UDP(b)
	}
	if srcPort {
		tp.SetSourcePortWithChecksumUpdate(port)
	} else {
		tp.SetDestinationPortWithChecksumUpdate(port)
	}
	hc := csumUpdate(binary.BigEndian.Uint16(b[off:]), oldAddr, newAddr)
	if proto == xUDP && hc == 0 {
		hc = 0xffff
	}
	binary.BigEndian.PutUint16(b[off:], hc)
}

// csumUpdate is RFC 1624 equation 3 for the changed words m -> m': HC' = ~(~HC + ~m + m'),
// with oldSum the sum of the old words and newSum the sum of the new ones.
func csumUpdate(hc, oldSum, newSum uint16) uint16 {
	return ^checksum.Combine(checksum.Combine(^hc, ^oldSum), newSum)
}

// addrSum adds the words of an address to a running sum.
func addrSum(a netip.Addr, sum uint16) uint16 {
	if a.Is4() {
		b := a.As4()
		return checksum.Checksum(b[:], sum)
	}
	b := a.As16()
	return checksum.Checksum(b[:], sum)
}

// pseudo6 is the checksum of an ICMPv6 pseudo-header over n bytes.
func pseudo6(src, dst netip.Addr, n int) uint16 {
	return header.PseudoHeaderChecksum(header.ICMPv6ProtocolNumber, tcpip.AddrFrom16(src.As16()), tcpip.AddrFrom16(dst.As16()), uint16(n))
}

// payloadLen is the transport payload of a checked TCP or UDP segment: the bytes
// bytes_to_ipv4 and bytes_from_ipv4 count. ICMP has none that a session counts.
func payloadLen(proto uint8, seg []byte) int {
	switch proto {
	case xTCP:
		return len(seg) - int(header.TCP(seg).DataOffset())
	case xUDP:
		return len(seg) - header.UDPMinimumSize
	default:
		return 0
	}
}

func idleOf(proto uint8) time.Duration {
	switch proto {
	case xTCP:
		return TCPIdleTimeout
	case xUDP:
		return UDPIdleTimeout
	default:
		return icmpQueryIdle
	}
}

func map6(next uint8) (uint8, bool) {
	switch next {
	case uint8(header.TCPProtocolNumber):
		return xTCP, true
	case uint8(header.UDPProtocolNumber):
		return xUDP, true
	case uint8(header.ICMPv6ProtocolNumber):
		return xICMP, true
	default:
		return 0, false
	}
}

func map4(p uint8) (uint8, bool) {
	switch p {
	case xTCP, xUDP, xICMP:
		return p, true
	default:
		return 0, false
	}
}

func v6Next(p uint8) uint8 {
	if p == xICMP {
		return uint8(header.ICMPv6ProtocolNumber)
	}
	return p
}

func wireProto(p uint8) tcpip.TransportProtocolNumber {
	if p == xUDP {
		return header.UDPProtocolNumber
	}
	return header.TCPProtocolNumber
}

func tuplePorts(proto uint8, seg []byte) (uint16, uint16, bool) {
	if proto == xICMP {
		if len(seg) < 8 {
			return 0, 0, false
		}
		return binary.BigEndian.Uint16(seg[4:6]), 0, true
	}
	if len(seg) < 4 {
		return 0, 0, false
	}
	return binary.BigEndian.Uint16(seg[0:2]), binary.BigEndian.Uint16(seg[2:4]), true
}

func transportOK(proto uint8, seg []byte) bool {
	switch proto {
	case xTCP:
		if len(seg) < header.TCPMinimumSize {
			return false
		}
		off := int(header.TCP(seg).DataOffset())
		return off >= header.TCPMinimumSize && off <= len(seg)
	case xUDP:
		return len(seg) >= header.UDPMinimumSize
	default:
		return len(seg) >= 8
	}
}

func rewriteSrcPort(seg []byte, port uint16) {
	if len(seg) >= 2 {
		binary.BigEndian.PutUint16(seg[0:2], port)
	}
}

func rewriteDstPort(seg []byte, port uint16) {
	if len(seg) >= 4 {
		binary.BigEndian.PutUint16(seg[2:4], port)
	}
}

func clampMSS(tcp header.TCP) {
	if len(tcp) < header.TCPMinimumSize || tcp.Flags()&header.TCPFlagSyn == 0 {
		return
	}
	opts := tcp.Options()
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == header.TCPOptionEOL {
			return
		}
		if kind == header.TCPOptionNOP {
			i++
			continue
		}
		if i+1 >= len(opts) {
			return
		}
		n := int(opts[i+1])
		if n < 2 || i+n > len(opts) {
			return
		}
		if kind == header.TCPOptionMSS && n == header.TCPOptionMSSLength {
			mss := binary.BigEndian.Uint16(opts[i+2 : i+4])
			if mss > translateMSS {
				binary.BigEndian.PutUint16(opts[i+2:i+4], translateMSS)
			}
		}
		i += n
	}
}

func setUDPLen(seg []byte) {
	if len(seg) >= header.UDPMinimumSize && len(seg) <= 65535 {
		binary.BigEndian.PutUint16(seg[4:6], uint16(len(seg)))
	}
}

func transportSum(proto tcpip.TransportProtocolNumber, src, dst tcpip.Address, seg []byte) {
	off := header.TCPChecksumOffset
	if proto == header.UDPProtocolNumber {
		off = 6
	}
	if len(seg) < off+2 {
		return
	}
	binary.BigEndian.PutUint16(seg[off:off+2], 0)
	xsum := header.PseudoHeaderChecksum(proto, src, dst, uint16(len(seg)))
	sum := ^checksum.Checksum(seg, xsum)
	if proto == header.UDPProtocolNumber && sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(seg[off:off+2], sum)
}

func icmp4Sum(seg []byte) {
	if len(seg) < 4 {
		return
	}
	binary.BigEndian.PutUint16(seg[2:4], 0)
	binary.BigEndian.PutUint16(seg[2:4], header.ICMPv4Checksum(seg, 0))
}

func icmp6Sum(seg []byte, src, dst netip.Addr) {
	if len(seg) < 4 {
		return
	}
	binary.BigEndian.PutUint16(seg[2:4], 0)
	sum := header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header: seg,
		Src:    tcpip.AddrFrom16(src.As16()),
		Dst:    tcpip.AddrFrom16(dst.As16()),
	})
	binary.BigEndian.PutUint16(seg[2:4], sum)
}

func finishV4(out []byte, src, dst netip.Addr, proto, ttl uint8, id uint16, transportLen int) int {
	total := header.IPv4MinimumSize + transportLen
	// Only the header is written: an embedded packet's transport may be cut short.
	ip := header.IPv4(out[:header.IPv4MinimumSize])
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(total),
		ID:          id,
		Flags:       header.IPv4FlagDontFragment,
		TTL:         ttl,
		Protocol:    proto,
		SrcAddr:     tcpip.AddrFrom4(src.As4()),
		DstAddr:     tcpip.AddrFrom4(dst.As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	return total
}

func finishV6(out []byte, src, dst netip.Addr, next, hop uint8, payloadLen int) int {
	out[0] = 0x60
	out[1], out[2], out[3] = 0, 0, 0
	ip := header.IPv6(out)
	ip.SetPayloadLength(uint16(payloadLen))
	ip.SetNextHeader(next)
	ip.SetHopLimit(hop)
	ip.SetSourceAddress(tcpip.AddrFrom16(src.As16()))
	ip.SetDestinationAddress(tcpip.AddrFrom16(dst.As16()))
	return header.IPv6MinimumSize + payloadLen
}

func tcpSegLen(flags header.TCPFlags, payload int) uint32 {
	n := uint32(payload)
	if flags&(header.TCPFlagSyn|header.TCPFlagFin) != 0 {
		n++
	}
	return n
}

// decHop subtracts one. A hop limit or TTL of 0 or 1 cannot be forwarded.
func decHop(h uint8) (uint8, bool) {
	if h < 2 {
		return 0, false
	}
	return h - 1, true
}

// plateaus is the RFC 1191 table of MTU plateaus, largest first.
var plateaus = [...]uint32{65535, 32000, 17914, 8166, 4352, 2002, 1492, 1006, 508, 296, 68}

// mtu6 is the MTU of the Packet Too Big for a Fragmentation Needed with the
// next-hop MTU field: field + 20 for the larger IPv6 header, never above the TUN
// MTU (the IPv6 next hop here) and never below 1280 (RFC 7915 section 4.2). A
// field of 0 (a router without RFC 1191) gets the largest plateau below the
// quoted total length, taken as it is.
func mtu6(field uint16, quotedTotal int) uint32 {
	v := uint32(field) + (header.IPv6MinimumSize - header.IPv4MinimumSize)
	if field == 0 {
		v = 0
		for _, p := range plateaus {
			if int(p) < quotedTotal {
				v = p
				break
			}
		}
	}
	return max(1280, min(v, MTU))
}

// mtu4 is the next-hop MTU of the Fragmentation Needed for a Packet Too Big
// with MTU mtu6: the smaller of mtu6 and the IPv6 next hop (the TUN) less the 20
// bytes the IPv4 header saves, never below 68 (RFC 7915 section 5.2).
func mtu4(mtu6 uint32) uint16 {
	const saved = header.IPv6MinimumSize - header.IPv4MinimumSize
	v := min(mtu6, MTU)
	if v < saved+68 {
		return 68
	}
	return uint16(v - saved)
}

// icmp4to6 maps an ICMPv4 destination-unreachable code onto ICMPv6 (RFC 7915
// section 4.2). ok is false for a code that is silently dropped.
func icmp4to6(code uint8) (typ, c uint8, ok bool) {
	switch code {
	case 0, 1, 5, 6, 7, 8, 11, 12:
		return 1, 0, true // no route
	case 2:
		return 4, 1, true // parameter problem, unrecognized Next Header
	case 3:
		return 1, 4, true // port unreachable
	case 4:
		return 2, 0, true // packet too big
	case 9, 10, 13, 15:
		return 1, 1, true // administratively prohibited
	default:
		return 0, 0, false
	}
}

// icmp6to4 maps an ICMPv6 destination-unreachable or packet-too-big onto an
// ICMPv4 destination-unreachable code (RFC 7915 section 5.2). ok is false for a
// code that is silently dropped.
func icmp6to4(typ, code uint8) (c uint8, tooBig, ok bool) {
	if typ == 2 {
		return 4, true, true
	}
	switch code {
	case 0, 2, 3:
		return 1, false, true // host unreachable
	case 1:
		return 10, false, true // administratively prohibited
	case 4:
		return 3, false, true // port unreachable
	default:
		return 0, false, false
	}
}

func addr4u(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func u4addr(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

func addrOf(a tcpip.Address) netip.Addr {
	ip, ok := netip.AddrFromSlice(a.AsSlice())
	if !ok {
		return netip.Addr{}
	}
	return ip.Unmap()
}

func extract4(a netip.Addr) (netip.Addr, bool) {
	if !a.Is6() {
		return netip.Addr{}, false
	}
	v := a.As16()
	return netip.AddrFrom4([4]byte{v[12], v[13], v[14], v[15]}), true
}
