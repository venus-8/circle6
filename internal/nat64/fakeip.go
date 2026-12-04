package nat64

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// FakeIPConfig is nat64.fakeip. Nil on TranslateConfig leaves the feature off
// and the IPv4 path unchanged. The operator routes prefix and source to the
// TUN; the program installs no route for either.
type FakeIPConfig struct {
	Prefix     netip.Prefix
	SourceFrom netip.Addr
	SourceTo   netip.Addr
	TTL        time.Duration
	MaxEntries int
}

// FakeIPEntry is one mapping in a PUT response and in GET entries.
type FakeIPEntry struct {
	Fake       string `json:"fake"`
	Real       string `json:"real"`
	ExpiresInS int64  `json:"expires_in_s"`
}

// FakeIPView is the body of GET /v1/fakeip. Entries is never null.
type FakeIPView struct {
	Prefix  string        `json:"prefix"`
	Source  string        `json:"source"`
	Entries []FakeIPEntry `json:"entries"`
	Count   int           `json:"count"`
}

// FakeIPStatus is the fakeip object of /v1/status while the feature is on.
type FakeIPStatus struct {
	Entries         int    `json:"entries"`
	NoFakeIPMapping uint64 `json:"no_fakeip_mapping"`
	NoSession       uint64 `json:"no_session"`
}

// fakeState is the v6-v6 table. mapMu guards entries only. Sessions, the port
// pool and the indexes are touched only under Translator.mu, never while mapMu
// is held, so a mapping read is never a lock the IPv4 path waits on and the
// two locks are never nested. A session keeps translating after its mapping
// expires until the session itself idles out; byOut is keyed by the fake
// address, not by the mapping's real address.
type fakeState struct {
	prefix  netip.Prefix
	srcFrom netip.Addr
	srcTo   netip.Addr
	ttl     time.Duration
	max     int
	source  string

	mapMu   sync.RWMutex
	entries map[netip.Addr]*fakeEntry

	sessions map[fakeSessKey]*fakeSession
	byOut    map[fakeOutKey]*fakeSession
	byRet    map[fakeRetKey]*fakeSession
	bibs     map[bibKey]*fakeBIB
	used     map[fakePortKey]struct{}
	frontier uint64
	free     []uint64
	queued   map[uint64]struct{}
	portLo   uint16
	portHi   uint16

	noMapping atomic.Uint64
	noSession atomic.Uint64
	own6      atomic.Pointer[map[netip.Addr]struct{}]
}

type fakeEntry struct {
	fake    netip.Addr
	real    netip.Addr
	expires time.Time
}

// fakeSessKey is the session: proto, client, client port, real, dest port.
// Two fakes that map to the same real share one session for the same client
// tuple; replies restore the first fake.
type fakeSessKey struct {
	proto uint8
	src   netip.Addr
	sport uint16
	real  netip.Addr
	dport uint16
}

type fakeOutKey struct {
	proto uint8
	src   netip.Addr
	sport uint16
	fake  netip.Addr
	dport uint16
}

type fakeRetKey struct {
	proto uint8
	src   netip.Addr
	sport uint16
	real  netip.Addr
	dport uint16
}

type fakeSession struct {
	key     fakeSessKey
	ret     fakeRetKey
	bib     bibKey
	fake    netip.Addr
	outs    []fakeOutKey
	last    time.Time
	started time.Time
	idle    time.Duration
	to      int64
	from    int64
}

type fakeBIB struct {
	addr netip.Addr
	port uint16
	n    int
}

type fakePortKey struct {
	addr netip.Addr
	port uint16
}

type v6quote struct {
	proto            uint8
	src, dst         netip.Addr
	sport, dport, id uint16
	hop              uint8
	plen             int
	icmpType         byte
}

const (
	fakeOK        = 200
	fakeNoContent = 204
	fakeBad       = 400
	fakeMissing   = 404
	fakeFull      = 409
)

func newFakeState(cfg *FakeIPConfig, nat netip.Prefix) (*fakeState, error) {
	if cfg == nil {
		return nil, errors.New("nat64: fakeip config is nil")
	}
	p := cfg.Prefix
	if !p.IsValid() || !p.Addr().Is6() || p.Addr().Is4In6() || p.Addr().Zone() != "" || p.Bits() < 64 || p.Bits() > 120 || p.Masked() != p {
		return nil, fmt.Errorf("nat64: fakeip prefix %v must be an IPv6 prefix of length /64 to /120 with no host bits", cfg.Prefix)
	}
	if !fakeSourceOK(cfg.SourceFrom) || !fakeSourceOK(cfg.SourceTo) || cfg.SourceTo.Compare(cfg.SourceFrom) < 0 {
		return nil, errors.New("nat64: fakeip source must be an IPv6 unicast range")
	}
	if nat.IsValid() && nat.Overlaps(p) {
		return nil, errors.New("nat64: fakeip prefix overlaps the NAT64 prefix")
	}
	if fakeSourceOverlaps(cfg.SourceFrom, cfg.SourceTo, p) || (nat.IsValid() && fakeSourceOverlaps(cfg.SourceFrom, cfg.SourceTo, nat)) {
		return nil, errors.New("nat64: fakeip source overlaps the fakeip prefix or the NAT64 prefix")
	}
	if !fakeSpanOK(cfg.SourceFrom, cfg.SourceTo) {
		return nil, errors.New("nat64: fakeip source range is too wide to allocate ports")
	}
	if cfg.TTL < time.Second {
		return nil, errors.New("nat64: fakeip ttl must be at least 1s")
	}
	if cfg.MaxEntries <= 0 {
		return nil, errors.New("nat64: fakeip max_entries must be positive")
	}
	f := &fakeState{
		prefix:   p,
		srcFrom:  cfg.SourceFrom,
		srcTo:    cfg.SourceTo,
		ttl:      cfg.TTL,
		max:      cfg.MaxEntries,
		source:   fakeRangeLabel(cfg.SourceFrom, cfg.SourceTo),
		entries:  map[netip.Addr]*fakeEntry{},
		sessions: map[fakeSessKey]*fakeSession{},
		byOut:    map[fakeOutKey]*fakeSession{},
		byRet:    map[fakeRetKey]*fakeSession{},
		bibs:     map[bibKey]*fakeBIB{},
		used:     map[fakePortKey]struct{}{},
		queued:   map[uint64]struct{}{},
		portLo:   portFirst,
		portHi:   portLast,
	}
	empty := map[netip.Addr]struct{}{}
	f.own6.Store(&empty)
	return f, nil
}

func fakeRangeLabel(from, to netip.Addr) string {
	if from == to {
		return from.String()
	}
	return from.String() + "-" + to.String()
}

func (t *Translator) FakeIPOn() bool { return t != nil && t.fake != nil }

func (t *Translator) FakeIPGet() (int, any, string) {
	if !t.FakeIPOn() {
		return fakeMissing, nil, "not found"
	}
	f := t.fake
	now := t.now()
	f.mapMu.Lock()
	defer f.mapMu.Unlock()
	f.sweepLocked(now)
	addrs := make([]netip.Addr, 0, len(f.entries))
	for a := range f.entries {
		addrs = append(addrs, a)
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	entries := make([]FakeIPEntry, 0, len(addrs))
	for _, a := range addrs {
		entries = append(entries, f.entryJSON(f.entries[a], now))
	}
	return fakeOK, FakeIPView{Prefix: f.prefix.String(), Source: f.source, Entries: entries, Count: len(entries)}, ""
}

func (t *Translator) FakeIPPut(fakeS, realS string, ttlS int) (int, any, string) {
	if !t.FakeIPOn() {
		return fakeMissing, nil, "not found"
	}
	f := t.fake
	fake, err := netip.ParseAddr(fakeS)
	if err != nil || !fake.Is6() || fake.Is4In6() || fake.Zone() != "" {
		return fakeBad, nil, "fake is not an IPv6 address"
	}
	if !f.prefix.Contains(fake) {
		return fakeBad, nil, "fake is outside nat64.fakeip.prefix"
	}
	real, err := netip.ParseAddr(realS)
	if err != nil || !real.Is6() || real.Is4In6() || real.Zone() != "" || !real.IsGlobalUnicast() {
		return fakeBad, nil, "real is not a global unicast IPv6 address"
	}
	if t.prefix.Contains(real) {
		return fakeBad, nil, "real is inside the NAT64 prefix"
	}
	if f.prefix.Contains(real) {
		return fakeBad, nil, "real is inside nat64.fakeip.prefix"
	}
	if f.inSource(real) {
		return fakeBad, nil, "real is inside nat64.fakeip.source"
	}
	t.refreshOwn6()
	if f.isOwn6(real) {
		return fakeBad, nil, "real is an own address of the host"
	}
	if ttlS <= 0 {
		return fakeBad, nil, "ttl_s must be positive"
	}
	now := t.now()
	exp := fakeExpiry(now, ttlS, f.ttl)
	f.mapMu.Lock()
	defer f.mapMu.Unlock()
	f.sweepLocked(now)
	e := f.entries[fake]
	if e == nil && len(f.entries) >= f.max {
		return fakeFull, nil, "fakeip table full"
	}
	if e == nil {
		e = &fakeEntry{fake: fake}
		f.entries[fake] = e
	}
	// An existing session keeps the real it was opened with. Later packets of
	// that tuple hit byOut and do not read this update.
	e.real = real
	e.expires = exp
	return fakeOK, f.entryJSON(e, now), ""
}

func (t *Translator) FakeIPDelete(fakeS string) (int, any, string) {
	if !t.FakeIPOn() {
		return fakeMissing, nil, "not found"
	}
	fake, err := netip.ParseAddr(fakeS)
	if err != nil || !fake.Is6() || fake.Is4In6() || fake.Zone() != "" {
		return fakeMissing, nil, "not found"
	}
	f := t.fake
	now := t.now()
	f.mapMu.Lock()
	defer f.mapMu.Unlock()
	f.sweepLocked(now)
	if _, ok := f.entries[fake]; !ok {
		return fakeMissing, nil, "not found"
	}
	delete(f.entries, fake)
	return fakeNoContent, nil, ""
}

// FakeIPStatus sweeps expired mappings so the count matches GET. The counters
// are the drops since start. ok is false when the feature is off: the status
// object is then omitted and the IPv4 status JSON is unchanged.
func (t *Translator) FakeIPStatus() (FakeIPStatus, bool) {
	if !t.FakeIPOn() {
		return FakeIPStatus{}, false
	}
	f := t.fake
	now := t.now()
	f.mapMu.Lock()
	f.sweepLocked(now)
	n := len(f.entries)
	f.mapMu.Unlock()
	return FakeIPStatus{Entries: n, NoFakeIPMapping: f.noMapping.Load(), NoSession: f.noSession.Load()}, true
}

func (f *fakeState) entryJSON(e *fakeEntry, now time.Time) FakeIPEntry {
	sec := int64(e.expires.Sub(now) / time.Second)
	if sec < 0 {
		sec = 0
	}
	return FakeIPEntry{Fake: e.fake.String(), Real: e.real.String(), ExpiresInS: sec}
}

func (f *fakeState) sweepLocked(now time.Time) {
	for a, e := range f.entries {
		if !now.Before(e.expires) {
			delete(f.entries, a)
		}
	}
}

func (f *fakeState) live(fake netip.Addr, now time.Time) (netip.Addr, bool) {
	f.mapMu.RLock()
	defer f.mapMu.RUnlock()
	e := f.entries[fake]
	if e == nil || !now.Before(e.expires) {
		return netip.Addr{}, false
	}
	return e.real, true
}

func (f *fakeState) inSource(a netip.Addr) bool {
	return a.IsValid() && a.Compare(f.srcFrom) >= 0 && a.Compare(f.srcTo) <= 0
}

func (f *fakeState) isOwn6(a netip.Addr) bool {
	set := f.own6.Load()
	if set == nil {
		return false
	}
	_, ok := (*set)[a]
	return ok
}

func fakeExpiry(now time.Time, ttlS int, cap time.Duration) time.Time {
	sec := int64(ttlS)
	capSec := int64(cap / time.Second)
	if capSec < 1 {
		capSec = 1
	}
	if sec > capSec {
		sec = capSec
	}
	return now.Add(time.Duration(sec) * time.Second)
}

func (t *Translator) refreshOwn6() {
	if t == nil || t.fake == nil {
		return
	}
	set, err := readOwn6(t.ifaceAddrs)
	if err != nil {
		return
	}
	t.fake.own6.Store(&set)
}

func readOwn6(ifaceAddrs func() ([]net.Addr, error)) (map[netip.Addr]struct{}, error) {
	as, err := ifaceAddrs()
	if err != nil {
		return nil, err
	}
	set := map[netip.Addr]struct{}{}
	for _, a := range as {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.Is6() && !addr.Is4In6() {
			set[addr] = struct{}{}
		}
	}
	return set, nil
}

// fakeTranslate handles a packet whose destination is inside the fake prefix
// or the source range. handled is false for everything else, and then the
// IPv4 path runs without this packet having changed translator state.
func (t *Translator) fakeTranslate(in, out []byte) (int, bool) {
	if header.IPVersion(in) != header.IPv6Version || len(in) < header.IPv6MinimumSize {
		return 0, false
	}
	dst := addrOf(header.IPv6(in).DestinationAddress())
	if !dst.Is6() {
		return 0, false
	}
	switch {
	case t.fake.prefix.Contains(dst):
		return t.fakeOut(in, out), true
	case t.fake.inSource(dst):
		return t.fakeIn(in, out), true
	default:
		return 0, false
	}
}

func (t *Translator) expireFake(now time.Time) {
	if t.fake == nil {
		return
	}
	for _, s := range t.fake.sessions {
		if now.Sub(s.last) >= s.idle {
			t.freeFake(s, "idle")
		}
	}
}

func (t *Translator) lockTable() {
	t.mu.Lock()
	t.pktNow = t.now()
	t.expire(t.pktNow)
}

func (t *Translator) fakeOut(in, out []byte) int {
	ip := header.IPv6(in)
	plen := int(ip.PayloadLength())
	if header.IPv6MinimumSize+plen > len(in) {
		return 0
	}
	proto, ok := map6(ip.NextHeader())
	if !ok {
		return 0
	}
	seg := in[header.IPv6MinimumSize : header.IPv6MinimumSize+plen]
	src := addrOf(ip.SourceAddress())
	dst := addrOf(ip.DestinationAddress())
	if !t.fakeClientOK(src) {
		return 0
	}
	hop, ok := decHop(ip.HopLimit())
	if !ok {
		return 0
	}
	if proto == xICMP {
		return t.fakeICMPOut(src, dst, hop, seg, out)
	}
	sport, dport, ok := tuplePorts(proto, seg)
	if !ok || !transportOK(proto, seg) {
		return 0
	}
	return t.fakeFlowOut(src, dst, proto, sport, dport, hop, seg, out, 0, false)
}

// fakeClientOK is the outbound source check. A ULA client is a client. An
// address inside the fake prefix, the source range or the NAT64 prefix is not:
// a reply to it would re-enter the translator.
func (t *Translator) fakeClientOK(a netip.Addr) bool {
	if !a.Is6() || a.Is4In6() || a.IsMulticast() || a.IsLoopback() || a.IsUnspecified() {
		return false
	}
	f := t.fake
	return !t.prefix.Contains(a) && !f.prefix.Contains(a) && !f.inSource(a)
}

func (t *Translator) fakeFlowOut(src, fake netip.Addr, proto uint8, sport, dport uint16, hop uint8, seg, out []byte, prefer uint16, hasPrefer bool) int {
	outKey := fakeOutKey{proto: proto, src: src, sport: sport, fake: fake, dport: dport}
	t.lockTable()
	if s := t.fake.byOut[outKey]; s != nil {
		n := t.fakeWrite(s, proto, hop, seg, out, false)
		t.mu.Unlock()
		return n
	}
	now := t.pktNow
	t.mu.Unlock()

	real, mapped := t.fake.live(fake, now)

	t.lockTable()
	defer t.mu.Unlock()
	if s := t.fake.byOut[outKey]; s != nil {
		return t.fakeWrite(s, proto, hop, seg, out, false)
	}
	if !mapped {
		t.fake.noMapping.Add(1)
		return 0
	}
	key := fakeSessKey{proto: proto, src: src, sport: sport, real: real, dport: dport}
	if s := t.fake.sessions[key]; s != nil {
		t.aliasFake(s, outKey)
		return t.fakeWrite(s, proto, hop, seg, out, false)
	}
	if proto == xTCP && header.TCP(seg).Flags()&header.TCPFlagSyn == 0 {
		t.fake.noSession.Add(1)
		return 0
	}
	s := t.allocFake(key, outKey, prefer, hasPrefer)
	if s == nil {
		if proto == xTCP {
			return t.rst6(out, fake, src, dport, sport, header.TCP(seg))
		}
		return 0
	}
	return t.fakeWrite(s, proto, hop, seg, out, false)
}

func (t *Translator) fakeICMPOut(src, fake netip.Addr, hop uint8, seg, out []byte) int {
	if len(seg) < header.ICMPv6MinimumSize {
		return 0
	}
	switch seg[0] {
	case 128:
		id := binary.BigEndian.Uint16(seg[4:6])
		return t.fakeFlowOut(src, fake, xICMP, id, 0, hop, seg, out, id, true)
	case 1, 2:
		return t.fakeErr(hop, seg, out, true)
	default:
		return 0
	}
}

func (t *Translator) fakeIn(in, out []byte) int {
	ip := header.IPv6(in)
	plen := int(ip.PayloadLength())
	if header.IPv6MinimumSize+plen > len(in) {
		return 0
	}
	proto, ok := map6(ip.NextHeader())
	if !ok {
		return 0
	}
	seg := in[header.IPv6MinimumSize : header.IPv6MinimumSize+plen]
	hop, ok := decHop(ip.HopLimit())
	if !ok {
		return 0
	}
	src := addrOf(ip.SourceAddress())
	dst := addrOf(ip.DestinationAddress())
	if proto == xICMP {
		if len(seg) < header.ICMPv6MinimumSize {
			return 0
		}
		switch seg[0] {
		case 129:
			return t.fakeEchoIn(src, dst, hop, seg, out)
		case 1, 2:
			return t.fakeErr(hop, seg, out, false)
		default:
			return 0
		}
	}
	sport, dport, ok := tuplePorts(proto, seg)
	if !ok || !transportOK(proto, seg) {
		return 0
	}
	t.lockTable()
	defer t.mu.Unlock()
	s := t.fake.byRet[fakeRetKey{proto: proto, src: dst, sport: dport, real: src, dport: sport}]
	if s == nil {
		t.fake.noSession.Add(1)
		return 0
	}
	return t.fakeWrite(s, proto, hop, seg, out, true)
}

func (t *Translator) fakeEchoIn(src, dst netip.Addr, hop uint8, seg, out []byte) int {
	if len(seg) < 8 {
		return 0
	}
	id := binary.BigEndian.Uint16(seg[4:6])
	t.lockTable()
	defer t.mu.Unlock()
	s := t.fake.byRet[fakeRetKey{proto: xICMP, src: dst, sport: id, real: src, dport: 0}]
	if s == nil {
		t.fake.noSession.Add(1)
		return 0
	}
	return t.fakeWrite(s, xICMP, hop, seg, out, true)
}

func (t *Translator) fakeWrite(s *fakeSession, proto, hop uint8, seg, out []byte, reverse bool) int {
	if header.IPv6MinimumSize+len(seg) > len(out) {
		return 0
	}
	copy(out[header.IPv6MinimumSize:], seg)
	oseg := out[header.IPv6MinimumSize : header.IPv6MinimumSize+len(seg)]
	var src, dst netip.Addr
	if reverse {
		src, dst = s.fake, s.key.src
		if proto == xICMP {
			oseg[0] = 129
			binary.BigEndian.PutUint16(oseg[4:6], s.key.sport)
		} else {
			rewriteDstPort(oseg, s.key.sport)
		}
	} else {
		src, dst = s.ret.src, s.key.real
		if proto == xICMP {
			oseg[0] = 128
			binary.BigEndian.PutUint16(oseg[4:6], s.ret.sport)
		} else {
			rewriteSrcPort(oseg, s.ret.sport)
		}
	}
	switch proto {
	case xTCP:
		clampMSS(header.TCP(oseg))
	case xUDP:
		setUDPLen(oseg)
	}
	if proto == xICMP {
		icmp6Sum(oseg, src, dst)
	} else {
		transportSum(wireProto(proto), tcpip.AddrFrom16(src.As16()), tcpip.AddrFrom16(dst.As16()), oseg)
	}
	n := finishV6(out, src, dst, v6Next(proto), hop, len(seg))
	s.last = t.pktNow
	if pay := payloadLen(proto, seg); pay > 0 {
		if reverse {
			s.from += int64(pay)
		} else {
			s.to += int64(pay)
		}
	}
	if proto == xTCP && header.TCP(oseg).Flags()&header.TCPFlagRst != 0 {
		t.freeFake(s, "rst")
	}
	return n
}

// fakeErr translates an ICMPv6 destination-unreachable or packet-too-big whose
// quote belongs to a session. toWire is a quote of the packet the client saw
// (sent on toward real); otherwise the quote is the packet we sent (sent back
// to the client). The type and the MTU field stay as they are. A quote that
// does not parse is dropped with no counter; a parsed quote with no session
// counts no_session. The session is not refreshed and its byte counters do
// not move.
func (t *Translator) fakeErr(hop uint8, seg, out []byte, toWire bool) int {
	if len(seg) < header.ICMPv6MinimumSize+header.IPv6MinimumSize+8 {
		return 0
	}
	q, ok := parseV6Quote(seg[header.ICMPv6MinimumSize:])
	if !ok {
		return 0
	}
	if q.proto == xICMP {
		want := byte(129)
		if !toWire {
			want = 128
		}
		if q.icmpType != want {
			return 0
		}
	}
	t.lockTable()
	defer t.mu.Unlock()
	var s *fakeSession
	if toWire {
		if q.proto == xICMP {
			s = t.fake.byOut[fakeOutKey{proto: xICMP, src: q.dst, sport: q.id, fake: q.src, dport: 0}]
		} else {
			s = t.fake.byOut[fakeOutKey{proto: q.proto, src: q.dst, sport: q.dport, fake: q.src, dport: q.sport}]
		}
	} else if q.proto == xICMP {
		s = t.fake.byRet[fakeRetKey{proto: xICMP, src: q.src, sport: q.id, real: q.dst, dport: 0}]
	} else {
		s = t.fake.byRet[fakeRetKey{proto: q.proto, src: q.src, sport: q.sport, real: q.dst, dport: q.dport}]
	}
	if s == nil {
		t.fake.noSession.Add(1)
		return 0
	}
	return t.writeFakeErr(out, hop, seg, q, s, toWire)
}

func (t *Translator) writeFakeErr(out []byte, hop uint8, seg []byte, q v6quote, s *fakeSession, toWire bool) int {
	need := header.IPv6MinimumSize + len(seg)
	if len(out) < need {
		return 0
	}
	copy(out[header.IPv6MinimumSize:], seg)
	icmp := out[header.IPv6MinimumSize : header.IPv6MinimumSize+len(seg)]
	qh := icmp[header.ICMPv6MinimumSize:]
	var newSrc, newDst, outerSrc, outerDst netip.Addr
	var port uint16
	srcPort := false
	if toWire {
		newSrc, newDst = s.key.real, s.ret.src
		outerSrc, outerDst = s.ret.src, s.key.real
		port = s.ret.sport
	} else {
		newSrc, newDst = s.key.src, s.fake
		outerSrc, outerDst = s.fake, s.key.src
		port = s.key.sport
		srcPort = true
	}
	finishV6(qh, newSrc, newDst, v6Next(q.proto), q.hop, q.plen)
	rewriteFakeQuote(q.proto, qh[header.IPv6MinimumSize:], q.plen, srcPort, port, q.src, q.dst, newSrc, newDst)
	icmp6Sum(icmp, outerSrc, outerDst)
	return finishV6(out, outerSrc, outerDst, uint8(header.ICMPv6ProtocolNumber), hop, len(seg))
}

func parseV6Quote(b []byte) (v6quote, bool) {
	if len(b) < header.IPv6MinimumSize+8 || header.IPVersion(b) != header.IPv6Version {
		return v6quote{}, false
	}
	ip := header.IPv6(b)
	proto, ok := map6(ip.NextHeader())
	if !ok {
		return v6quote{}, false
	}
	body := b[header.IPv6MinimumSize:]
	plen := len(body)
	if pl := int(ip.PayloadLength()); pl > 0 {
		plen = pl
	}
	sport, dport, ok := tuplePorts(proto, body)
	if !ok {
		return v6quote{}, false
	}
	q := v6quote{
		proto: proto,
		src:   addrOf(ip.SourceAddress()),
		dst:   addrOf(ip.DestinationAddress()),
		sport: sport, dport: dport, id: sport,
		hop:  ip.HopLimit(),
		plen: plen,
	}
	if proto == xICMP {
		q.icmpType = body[0]
	}
	return q, true
}

// rewriteFakeQuote rewrites the quoted transport. A quote that carries the
// whole transport is checksummed again; a quote cut short of that keeps the
// checksum by the incremental update, and a UDP checksum of 0 is left as none.
func rewriteFakeQuote(proto uint8, body []byte, plen int, srcPort bool, port uint16, oldSrc, oldDst, newSrc, newDst netip.Addr) {
	if quoteComplete(proto, body, plen) {
		seg := body[:plen]
		switch proto {
		case xICMP:
			binary.BigEndian.PutUint16(seg[4:6], port)
			icmp6Sum(seg, newSrc, newDst)
		case xTCP, xUDP:
			if srcPort {
				rewriteSrcPort(seg, port)
			} else {
				rewriteDstPort(seg, port)
			}
			transportSum(wireProto(proto), tcpip.AddrFrom16(newSrc.As16()), tcpip.AddrFrom16(newDst.As16()), seg)
		}
		return
	}
	if proto == xICMP {
		if len(body) < 8 {
			return
		}
		oldWords := checksum.Combine(uint16(body[0])<<8|uint16(body[1]), binary.BigEndian.Uint16(body[4:6]))
		oldWords = checksum.Combine(oldWords, pseudo6(oldSrc, oldDst, plen))
		binary.BigEndian.PutUint16(body[4:6], port)
		newWords := checksum.Combine(uint16(body[0])<<8|uint16(body[1]), port)
		newWords = checksum.Combine(newWords, pseudo6(newSrc, newDst, plen))
		binary.BigEndian.PutUint16(body[2:4], csumUpdate(binary.BigEndian.Uint16(body[2:4]), oldWords, newWords))
		return
	}
	requote(proto, body, srcPort, port, addrSum(oldSrc, addrSum(oldDst, 0)), addrSum(newSrc, addrSum(newDst, 0)))
}

func quoteComplete(proto uint8, body []byte, plen int) bool {
	if plen > len(body) || plen < 8 {
		return false
	}
	switch proto {
	case xTCP:
		if plen < header.TCPMinimumSize {
			return false
		}
		off := int(header.TCP(body).DataOffset())
		return off >= header.TCPMinimumSize && off <= plen
	case xUDP:
		return plen >= header.UDPMinimumSize
	default:
		return true
	}
}

func (t *Translator) aliasFake(s *fakeSession, k fakeOutKey) {
	if t.fake.byOut[k] == s {
		return
	}
	t.fake.byOut[k] = s
	s.outs = append(s.outs, k)
}

func (t *Translator) allocFake(key fakeSessKey, out fakeOutKey, prefer uint16, hasPrefer bool) *fakeSession {
	if t.atCap() {
		return nil
	}
	bk := bibKey{proto: key.proto, src: key.src, port: key.sport}
	b := t.fake.bibs[bk]
	if b == nil {
		addr, port, ok := t.fake.allocPort(prefer, hasPrefer)
		if !ok {
			return nil
		}
		b = &fakeBIB{addr: addr, port: port}
		t.fake.bibs[bk] = b
	}
	s := &fakeSession{
		key:     key,
		ret:     fakeRetKey{proto: key.proto, src: b.addr, sport: b.port, real: key.real, dport: key.dport},
		bib:     bk,
		fake:    out.fake,
		outs:    []fakeOutKey{out},
		last:    t.pktNow,
		started: t.pktNow,
		idle:    idleOf(key.proto),
	}
	t.fake.sessions[key] = s
	t.fake.byRet[s.ret] = s
	t.fake.byOut[out] = s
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

func (t *Translator) freeFake(s *fakeSession, result string) {
	if s == nil {
		return
	}
	t.logFakeFlow(s, result)
	delete(t.fake.sessions, s.key)
	delete(t.fake.byRet, s.ret)
	for _, k := range s.outs {
		if t.fake.byOut[k] == s {
			delete(t.fake.byOut, k)
		}
	}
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
	b := t.fake.bibs[s.bib]
	if b == nil {
		return
	}
	b.n--
	if b.n > 0 {
		return
	}
	delete(t.fake.bibs, s.bib)
	delete(t.fake.used, fakePortKey{addr: b.addr, port: b.port})
	t.fake.release(b.addr, b.port)
}

// logFakeFlow writes the proxy `flow` line at debug. Translate mode does not
// honour --log-flows, so the line stays at the off level.
func (t *Translator) logFakeFlow(s *fakeSession, result string) {
	if !t.log.Enabled(context.Background(), slog.LevelDebug) {
		return
	}
	client := netip.AddrPortFrom(s.key.src, s.key.sport).String()
	dst := s.key.real.String()
	if s.key.proto != xICMP {
		dst = netip.AddrPortFrom(s.key.real, s.key.dport).String()
	}
	proto := "tcp"
	switch s.key.proto {
	case xUDP:
		proto = "udp"
	case xICMP:
		proto = "icmp"
	}
	t.log.Log(context.Background(), slog.LevelDebug, "flow",
		"proto", proto,
		"client", client,
		"dst", dst,
		"bytes_up", s.to,
		"bytes_down", s.from,
		"duration", t.pktNow.Sub(s.started).Round(time.Millisecond),
		"result", result,
	)
}

// allocPort is the IPv4 pool's frontier plus free list, over the source
// range. An echo id is preferred only on the first source address, including
// an id below the port window, so a wide range stays O(1).
func (f *fakeState) allocPort(prefer uint16, hasPrefer bool) (netip.Addr, uint16, bool) {
	if hasPrefer {
		k := fakePortKey{addr: f.srcFrom, port: prefer}
		if _, used := f.used[k]; !used {
			f.used[k] = struct{}{}
			return f.srcFrom, prefer, true
		}
	}
	nPort := f.portCount()
	delta, ok := addrDelta(f.srcFrom, f.srcTo)
	if !ok || nPort == 0 || delta == math.MaxUint64 {
		return netip.Addr{}, 0, false
	}
	nAddr := delta + 1
	if nAddr > math.MaxUint64/nPort {
		return netip.Addr{}, 0, false
	}
	total := nAddr * nPort
	for f.frontier < total {
		idx := f.frontier
		f.frontier++
		if addr, port, took := f.takeSlot(idx, nPort); took {
			return addr, port, true
		}
	}
	for len(f.free) > 0 {
		idx := f.free[0]
		f.free = f.free[1:]
		delete(f.queued, idx)
		if idx >= total {
			continue
		}
		if addr, port, took := f.takeSlot(idx, nPort); took {
			return addr, port, true
		}
	}
	f.free = nil
	return netip.Addr{}, 0, false
}

func (f *fakeState) takeSlot(idx, nPort uint64) (netip.Addr, uint16, bool) {
	addr := addAddr(f.srcFrom, idx/nPort)
	port := f.portLo + uint16(idx%nPort)
	k := fakePortKey{addr: addr, port: port}
	if _, used := f.used[k]; used {
		return netip.Addr{}, 0, false
	}
	f.used[k] = struct{}{}
	return addr, port, true
}

func (f *fakeState) release(addr netip.Addr, port uint16) {
	if port < f.portLo || port > f.portHi || addr.Compare(f.srcTo) > 0 {
		return
	}
	delta, ok := addrDelta(f.srcFrom, addr)
	if !ok {
		return
	}
	nPort := f.portCount()
	if nPort == 0 {
		return
	}
	idx := delta*nPort + uint64(port-f.portLo)
	if _, in := f.queued[idx]; in {
		return
	}
	f.queued[idx] = struct{}{}
	f.free = append(f.free, idx)
}

func (f *fakeState) portCount() uint64 {
	if f.portHi < f.portLo {
		return 0
	}
	return uint64(f.portHi-f.portLo) + 1
}

func addrDelta(from, to netip.Addr) (uint64, bool) {
	if !from.Is6() || !to.Is6() {
		return 0, false
	}
	fb, tb := from.As16(), to.As16()
	hiF := binary.BigEndian.Uint64(fb[:8])
	hiT := binary.BigEndian.Uint64(tb[:8])
	loF := binary.BigEndian.Uint64(fb[8:])
	loT := binary.BigEndian.Uint64(tb[8:])
	if hiT < hiF || (hiT == hiF && loT < loF) {
		return 0, false
	}
	if hiT == hiF {
		return loT - loF, true
	}
	if hiT != hiF+1 || loT >= loF {
		return 0, false
	}
	return (math.MaxUint64 - loF + 1) + loT, true
}

func addAddr(base netip.Addr, n uint64) netip.Addr {
	b := base.As16()
	lo := binary.BigEndian.Uint64(b[8:])
	sum := lo + n
	hi := binary.BigEndian.Uint64(b[:8])
	if sum < lo {
		hi++
	}
	var out [16]byte
	binary.BigEndian.PutUint64(out[:8], hi)
	binary.BigEndian.PutUint64(out[8:], sum)
	return netip.AddrFrom16(out)
}

func fakeSpanOK(from, to netip.Addr) bool {
	delta, ok := addrDelta(from, to)
	if !ok || delta == math.MaxUint64 {
		return false
	}
	nAddr := delta + 1
	const nPort = uint64(portLast - portFirst + 1)
	return nAddr <= math.MaxUint64/nPort
}

func fakeSourceOK(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.Zone() == "" && !a.IsMulticast() && !a.IsLoopback() && !a.IsUnspecified()
}

func fakeSourceOverlaps(from, to netip.Addr, p netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	p = p.Masked()
	if p.Contains(from) || p.Contains(to) {
		return true
	}
	a := p.Addr()
	return from.Compare(a) <= 0 && a.Compare(to) <= 0
}
