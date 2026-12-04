// Fake IPv6 answers (#233, #300). With ignore_native and no A to synthesize from, each native
// global AAAA is replaced by an address in a configured prefix. With dual_stack the same
// replacement runs before A synthesis when the name also has an A; a failed push leaves that
// synthesis in place. The real address keeps that fake while the row lives. The row is PUT to
// the nat64 API before the answer is written. The answer cache is below the resolver and is
// not touched here.
package dns64

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	// maxFakesPerAnswer caps how many fake addresses one AAAA answer carries.
	maxFakesPerAnswer = 8
	// fakeEntryCap caps live real<->fake rows. Past it the answer is NODATA.
	fakeEntryCap = 65536
	// fakePushTimeout bounds one PUT to the nat64 API.
	fakePushTimeout = 2 * time.Second
	// fakeWarnGap is how often a full table or a failed push is logged.
	fakeWarnGap = time.Minute
)

// FakeClient PUTs one fake/real pair to {api}/v1/fakeip. roots verifies the server certificate.
// mint returns a bearer token; the caller signs it with api.jwt_key (api.Mint).
type FakeClient struct {
	url  string
	hc   *http.Client
	mint func(time.Time) (string, error)
	now  func() time.Time
}

// NewFakeClient builds a client for apiBase (https://[ipv6]:port, no path). A nil roots uses the
// system pool; verification is never skipped.
func NewFakeClient(apiBase string, roots *x509.CertPool, mint func(time.Time) (string, error)) *FakeClient {
	if mint == nil {
		mint = func(time.Time) (string, error) { return "", errors.New("fakeip: no token") }
	}
	return &FakeClient{
		url:  strings.TrimRight(apiBase, "/") + "/v1/fakeip",
		mint: mint,
		now:  time.Now,
		hc: &http.Client{
			Timeout:       fakePushTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{
				Proxy: func(*http.Request) (*url.URL, error) { return nil, nil },
				TLSClientConfig: &tls.Config{
					RootCAs:    roots,
					MinVersion: tls.VersionTLS13,
				},
			},
		},
	}
}

// Push sends {"fake","real","ttl_s"}. A non-2xx response or a transport error fails the fake.
func (c *FakeClient) Push(ctx context.Context, fake, real netip.Addr, ttlS int64) error {
	ctx, cancel := context.WithTimeout(ctx, fakePushTimeout)
	defer cancel()
	body, err := json.Marshal(putBody{Fake: fake.String(), Real: real.String(), TTLS: ttlS})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	tok, err := c.mint(c.now())
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("nat64 fakeip: %s", resp.Status)
	}
	return nil
}

type putBody struct {
	Fake string `json:"fake"`
	Real string `json:"real"`
	TTLS int64  `json:"ttl_s"`
}

// FakeTable is the in-memory real<->fake map of one process.
type FakeTable struct {
	prefix    netip.Prefix
	base      [16]byte
	hostBits  int
	size      uint64 // 0 means 2^64 (a /64)
	ttl       time.Duration
	ttlS      int64
	half      uint32
	limit     int
	log       *slog.Logger
	now       func() time.Time
	push      func(context.Context, netip.Addr, netip.Addr, int64) error
	dualStack bool // dns64.fakeip.dual_stack (#300). Off: a name with an A stays synthesized.

	mu        sync.Mutex
	byReal    map[netip.Addr]*fakeEntry
	byFake    map[netip.Addr]*fakeEntry
	allocWarn time.Time
	pushWarn  time.Time
}

type fakeEntry struct {
	fake netip.Addr
	real netip.Addr
	exp  time.Time
}

// FakeView is the body of GET /v1/fakeip, sorted by fake address.
type FakeView struct {
	Prefix  string
	Count   int
	Entries []FakeViewEntry
}

// FakeViewEntry is one live row. ExpiresIn is whole seconds until exp, 0 when under a second.
type FakeViewEntry struct {
	Fake      string
	Real      string
	ExpiresIn int64
}

// NewFakeTable builds the table. limit <= 0 uses fakeEntryCap. push is required.
// now nil means time.Now. The prefix is masked; length must be 64..120.
func NewFakeTable(prefix netip.Prefix, ttl time.Duration, limit int, log *slog.Logger, now func() time.Time, push func(context.Context, netip.Addr, netip.Addr, int64) error) (*FakeTable, error) {
	prefix = prefix.Masked()
	hostBits := 128 - prefix.Bits()
	if !prefix.Addr().Is6() || prefix.Addr().Is4In6() || hostBits < 8 || hostBits > 64 {
		return nil, fmt.Errorf("fakeip prefix %s: length must be 64..120", prefix)
	}
	if ttl <= 0 {
		return nil, errors.New("fakeip ttl must be positive")
	}
	if push == nil {
		return nil, errors.New("fakeip: push func is nil")
	}
	if limit <= 0 || limit > fakeEntryCap {
		limit = fakeEntryCap
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if now == nil {
		now = time.Now
	}
	var size uint64
	if hostBits < 64 {
		size = 1 << hostBits
	}
	ttlS := int64((ttl + time.Second - 1) / time.Second)
	if ttlS < 1 {
		ttlS = 1
	}
	return &FakeTable{
		prefix: prefix, base: prefix.Addr().As16(), hostBits: hostBits, size: size,
		ttl: ttl, ttlS: ttlS, half: uint32(ttl / 2 / time.Second), limit: limit,
		log: log, now: now, push: push,
		byReal: map[netip.Addr]*fakeEntry{}, byFake: map[netip.Addr]*fakeEntry{},
	}, nil
}

// SetDualStack is dns64.fakeip.dual_stack (#300). On, aaaaMode fakes a name that has native
// global AAAA even when the A leg returned records. Off is the #233 behaviour.
func (t *FakeTable) SetDualStack(on bool) {
	if t != nil {
		t.dualStack = on
	}
}

// View lists live rows sorted by fake address. Expired rows are omitted.
func (t *FakeTable) View() FakeView {
	now := t.now()
	t.mu.Lock()
	list := make([]fakeEntry, 0, len(t.byReal))
	for _, e := range t.byReal {
		if now.Before(e.exp) {
			list = append(list, *e)
		}
	}
	t.mu.Unlock()
	slices.SortFunc(list, func(a, b fakeEntry) int { return a.fake.Compare(b.fake) })
	out := FakeView{Prefix: t.prefix.String(), Entries: make([]FakeViewEntry, 0, len(list))}
	for _, e := range list {
		sec := int64(e.exp.Sub(now) / time.Second)
		if sec < 0 {
			sec = 0
		}
		out.Entries = append(out.Entries, FakeViewEntry{Fake: e.fake.String(), Real: e.real.String(), ExpiresIn: sec})
	}
	out.Count = len(out.Entries)
	return out
}

type realTTL struct {
	addr netip.Addr
	ttl  uint32
}

type plan struct {
	fake netip.Addr
	real netip.Addr
	ttl  uint32
}

type undo struct {
	e     *fakeEntry
	prev  time.Time
	fresh bool
}

// answer builds the fake AAAA message from the native global AAAA in upstream.
// ok is false when nothing eligible was found, the table or the prefix cannot take a new
// row, or every PUT failed. The IPv6-only caller then sends NODATA. The dual-stack caller
// synthesizes from A instead. A PUT that fails drops that one fake.
func (t *FakeTable) answer(ctx context.Context, q, upstream *dns.Msg, avoid netip.Prefix) (*dns.Msg, bool) {
	if t == nil || q == nil || upstream == nil || len(q.Question) != 1 {
		return nil, false
	}
	reals := t.eligible(upstream, avoid)
	if len(reals) == 0 {
		return nil, false
	}
	name := q.Question[0].Name
	plans, why := t.reserve(reals)
	if why != "" {
		msg := "fakeip table full"
		if why == "prefix" {
			msg = "fakeip prefix full"
		}
		t.warnOnce(&t.allocWarn, msg, "name", name, "limit", t.limit)
		return nil, false
	}
	ok := make([]bool, len(plans))
	var wg sync.WaitGroup
	for i := range plans {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ok[i] = t.push(ctx, plans[i].fake, plans[i].real, t.ttlS) == nil
		}(i)
	}
	wg.Wait()
	out := new(dns.Msg)
	out.SetReply(q)
	out.RecursionAvailable = upstream.RecursionAvailable
	qname := q.Question[0].Name
	for i, p := range plans {
		if !ok[i] {
			continue
		}
		ip := p.fake.AsSlice()
		out.Answer = append(out.Answer, &dns.AAAA{
			Hdr:  rrHdr(qname, dns.TypeAAAA, p.ttl),
			AAAA: append([]byte(nil), ip...),
		})
	}
	if len(out.Answer) == 0 {
		t.warnOnce(&t.pushWarn, "fakeip push failed", "name", name, "tried", len(plans))
		return nil, false
	}
	return out, true
}

// eligible is the first maxFakesPerAnswer distinct global unicast AAAAs outside the fake prefix
// and outside the synthesis prefix. Order is the answer order.
func (t *FakeTable) eligible(upstream *dns.Msg, avoid netip.Prefix) []realTTL {
	var out []realTTL
	seen := map[netip.Addr]bool{}
	for _, rr := range upstream.Answer {
		aaaa, is := rr.(*dns.AAAA)
		if !is {
			continue
		}
		a, ok := netip.AddrFromSlice(aaaa.AAAA)
		if !ok {
			continue
		}
		a = a.Unmap()
		if !a.Is6() || !a.IsGlobalUnicast() || seen[a] {
			continue
		}
		if t.prefix.Contains(a) || (avoid.IsValid() && avoid.Contains(a)) {
			continue
		}
		seen[a] = true
		out = append(out, realTTL{addr: a, ttl: aaaa.Hdr.Ttl})
		if len(out) == maxFakesPerAnswer {
			break
		}
	}
	return out
}

// reserve binds a fake to each real. On failure it rolls the attempt back and returns why
// ("table" or "prefix") with no plans. A real that already has a live row keeps that fake.
func (t *FakeTable) reserve(reals []realTTL) ([]plan, string) {
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepLocked(now)
	var plans []plan
	var undos []undo
	for _, real := range reals {
		if e := t.byReal[real.addr]; e != nil {
			undos = append(undos, undo{e: e, prev: e.exp})
			e.exp = now.Add(t.ttl)
			plans = append(plans, plan{fake: e.fake, real: real.addr, ttl: min(real.ttl, t.half)})
			continue
		}
		if len(t.byReal) >= t.limit {
			t.rollback(undos)
			return nil, "table"
		}
		fake, hit := t.probeLocked(real.addr)
		if !hit {
			t.rollback(undos)
			return nil, "prefix"
		}
		e := &fakeEntry{fake: fake, real: real.addr, exp: now.Add(t.ttl)}
		t.byReal[real.addr] = e
		t.byFake[fake] = e
		undos = append(undos, undo{e: e, fresh: true})
		plans = append(plans, plan{fake: fake, real: real.addr, ttl: min(real.ttl, t.half)})
	}
	return plans, ""
}

func (t *FakeTable) rollback(undos []undo) {
	for i := len(undos) - 1; i >= 0; i-- {
		u := undos[i]
		if u.fresh {
			delete(t.byReal, u.e.real)
			delete(t.byFake, u.e.fake)
			continue
		}
		u.e.exp = u.prev
	}
}

func (t *FakeTable) sweepLocked(now time.Time) {
	for real, e := range t.byReal {
		if !now.Before(e.exp) {
			delete(t.byReal, real)
			delete(t.byFake, e.fake)
		}
	}
}

// probeLocked walks hash(real), hash+1, ... and returns the first fake not held by a live row.
func (t *FakeTable) probeLocked(real netip.Addr) (netip.Addr, bool) {
	start := t.start(real)
	tries := t.limit
	if t.size != 0 && uint64(tries) > t.size {
		tries = int(t.size)
	}
	for i := 0; i < tries; i++ {
		idx := start + uint64(i)
		if t.size != 0 {
			idx %= t.size
		}
		fake := t.addrAt(idx)
		if _, taken := t.byFake[fake]; !taken {
			return fake, true
		}
	}
	return netip.Addr{}, false
}

// start is hash(real) mod the prefix size. A /64 uses the hash itself (mod 2^64).
func (t *FakeTable) start(real netip.Addr) uint64 {
	h := hashReal(real)
	if t.size == 0 {
		return h
	}
	return h % t.size
}

// addrAt adds idx into the host bits of the prefix. Prefix bits are left as they are.
func (t *FakeTable) addrAt(idx uint64) netip.Addr {
	b := t.base
	rest := idx
	left := t.hostBits
	for i := 15; i >= 0 && left > 0; i-- {
		width := 8
		if left < 8 {
			width = left
		}
		mask := byte((1 << width) - 1)
		b[i] = (b[i] &^ mask) | (byte(rest) & mask)
		rest >>= width
		left -= width
	}
	return netip.AddrFrom16(b)
}

// hashReal is FNV-1a of the 16-byte address. It is stable for the life of a row and after expiry,
// so a free slot at the start index is the same fake again.
func hashReal(a netip.Addr) uint64 {
	h := fnv.New64a()
	b := a.As16()
	_, _ = h.Write(b[:])
	return h.Sum64()
}

func (t *FakeTable) warnOnce(last *time.Time, msg string, args ...any) {
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if !last.IsZero() && now.Sub(*last) < fakeWarnGap {
		return
	}
	*last = now
	t.log.Warn(msg, args...)
}
