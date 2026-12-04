package dns64

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func startNAT(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ts := httptest.NewUnstartedServer(h)
	_ = ts.Listener.Close()
	ts.Listener = ln
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

func poolOf(t *testing.T, ts *httptest.Server) *x509.CertPool {
	t.Helper()
	c := ts.Certificate()
	if c == nil {
		t.Fatal("nat stand-in has no certificate")
	}
	p := x509.NewCertPool()
	p.AddCert(c)
	return p
}

type putLog struct {
	mu     sync.Mutex
	bodies [][]byte
	auth   []string
	paths  []string
	method []string
	ctype  []string
	fail   string // substring of the body that makes this PUT answer 500
	code   int    // non-zero replaces 204 for every PUT
}

func (p *putLog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	p.mu.Lock()
	p.bodies = append(p.bodies, append([]byte(nil), b...))
	p.auth = append(p.auth, r.Header.Get("Authorization"))
	p.paths = append(p.paths, r.URL.Path)
	p.method = append(p.method, r.Method)
	p.ctype = append(p.ctype, r.Header.Get("Content-Type"))
	fail, code := p.fail, p.code
	p.mu.Unlock()
	if fail != "" && strings.Contains(string(b), fail) {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if code != 0 {
		w.WriteHeader(code)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (p *putLog) snapshot() (bodies [][]byte, auth []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	bodies = append([][]byte(nil), p.bodies...)
	auth = append([]string(nil), p.auth...)
	return bodies, auth
}

func (p *putLog) n() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.bodies)
}

const testToken = "test-token"

func natTable(t *testing.T, ts *httptest.Server, roots *x509.CertPool, ttl time.Duration, limit int, log *slog.Logger, now func() time.Time, mint func(time.Time) (string, error)) *FakeTable {
	t.Helper()
	if mint == nil {
		mint = func(time.Time) (string, error) { return testToken, nil }
	}
	tab, err := NewFakeTable(netip.MustParsePrefix("2001:db8:f::/64"), ttl, limit, log, now, NewFakeClient(ts.URL, roots, mint).Push)
	if err != nil {
		t.Fatal(err)
	}
	return tab
}

func stubTable(t *testing.T, prefix string, ttl time.Duration, limit int, log *slog.Logger, now func() time.Time, push func(context.Context, netip.Addr, netip.Addr, int64) error) *FakeTable {
	t.Helper()
	if push == nil {
		push = func(context.Context, netip.Addr, netip.Addr, int64) error { return nil }
	}
	tab, err := NewFakeTable(netip.MustParsePrefix(prefix), ttl, limit, log, now, push)
	if err != nil {
		t.Fatal(err)
	}
	return tab
}

func warnLog() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), &buf
}

func realN(n int) netip.Addr {
	var b [16]byte
	b[0], b[1], b[2], b[3], b[5] = 0x20, 0x01, 0x0d, 0xb8, 0x01 // 2001:db8:1::
	b[12] = byte(n >> 24)
	b[13] = byte(n >> 16)
	b[14] = byte(n >> 8)
	b[15] = byte(n)
	return netip.AddrFrom16(b)
}

func aaaaMsg(q *dns.Msg, addrs []netip.Addr, ttl uint32) *dns.Msg {
	rrs := make([]dns.RR, len(addrs))
	for i, a := range addrs {
		rrs[i] = &dns.AAAA{Hdr: hdr("v6.test", dns.TypeAAAA, ttl), AAAA: append(net.IP(nil), a.AsSlice()...)}
	}
	return reply(q, dns.RcodeSuccess, rrs)
}

func attach(r *Resolver, tab *FakeTable) *Resolver {
	r.SetFakeIP(tab)
	return r
}

func TestFakeIPIPv6OnlyPutsFakes(t *testing.T) {
	rec := &putLog{}
	ts := startNAT(t, rec)
	ck := &clock{t: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)}
	tab := natTable(t, ts, poolOf(t, ts), 10*time.Minute, 0, nil, ck.Now, nil)
	real := netip.MustParseAddr("2001:db8:9::1")
	wantFake := tab.addrAt(tab.start(real))
	var kept *dns.Msg
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		if q.Question[0].Qtype == dns.TypeA {
			return nodata(q), nil
		}
		if kept == nil {
			kept = reply(q, 0, []dns.RR{aaaaRR("v6.test", real.String(), 3600)})
			kept.AuthenticatedData = true
			kept.RecursionAvailable = true
		}
		return kept, nil
	}}
	r := attach(NewIgnoringNative(up, wkp), tab)
	resp, synth := resolveWith(t, r, "v6.test", dns.TypeAAAA)
	if !synth || resp.Rcode != dns.RcodeSuccess || resp.AuthenticatedData || !resp.RecursionAvailable {
		t.Fatalf("synth=%v rcode=%d ad=%v ra=%v", synth, resp.Rcode, resp.AuthenticatedData, resp.RecursionAvailable)
	}
	if len(resp.Ns) != 0 || len(resp.Answer) != 1 {
		t.Fatalf("answer=%v ns=%v", resp.Answer, resp.Ns)
	}
	got := aaaaStrings(resp)
	if len(got) != 1 || got[0] != wantFake.String() {
		t.Fatalf("aaaa %v, want %s", got, wantFake)
	}
	if answers(resp, dns.TypeAAAA)[0].Header().Ttl != 300 {
		t.Fatalf("ttl %d, want min(3600, 10m/2)=300", answers(resp, dns.TypeAAAA)[0].Header().Ttl)
	}
	if resp == kept || aaaaStrings(kept)[0] != real.String() || !kept.AuthenticatedData {
		t.Fatalf("upstream message changed: %v ad=%v", aaaaStrings(kept), kept.AuthenticatedData)
	}
	prefix := netip.MustParsePrefix("2001:db8:f::/64")
	if !prefix.Contains(wantFake) {
		t.Fatalf("fake %s outside %s", wantFake, prefix)
	}
	wantBody, err := json.Marshal(putBody{Fake: wantFake.String(), Real: real.String(), TTLS: 600})
	if err != nil {
		t.Fatal(err)
	}
	bodies, auth := rec.snapshot()
	if len(bodies) != 1 || string(bodies[0]) != string(wantBody) {
		t.Fatalf("PUT %q, want %s", bodies, wantBody)
	}
	if auth[0] != "Bearer "+testToken || rec.method[0] != http.MethodPut || rec.paths[0] != "/v1/fakeip" || rec.ctype[0] != "application/json" {
		t.Fatalf("method=%s path=%s type=%s auth=%s", rec.method, rec.paths, rec.ctype, auth)
	}
	if up.count() != 2 {
		t.Fatalf("queries %d, want AAAA then A", up.count())
	}
	resp2, synth2 := resolveWith(t, r, "v6.test", dns.TypeAAAA)
	if !synth2 || aaaaStrings(resp2)[0] != wantFake.String() {
		t.Fatalf("second answer %v synth=%v", aaaaStrings(resp2), synth2)
	}
	bodies, _ = rec.snapshot()
	if len(bodies) != 2 || string(bodies[1]) != string(wantBody) {
		t.Fatalf("refresh PUT %q", bodies)
	}
	view := tab.View()
	if view.Prefix != "2001:db8:f::/64" || view.Count != 1 || len(view.Entries) != 1 {
		t.Fatalf("view %+v", view)
	}
	if view.Entries[0].Fake != wantFake.String() || view.Entries[0].Real != real.String() || view.Entries[0].ExpiresIn != 600 {
		t.Fatalf("entry %+v", view.Entries[0])
	}
}

func TestFakeIPDualStackUnchanged(t *testing.T) {
	rec := &putLog{}
	ts := startNAT(t, rec)
	tab := natTable(t, ts, poolOf(t, ts), 10*time.Minute, 0, nil, nil, nil)
	up := zone{
		"dual.test./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("dual.test", "2001:db8::1", 60)})
		},
		"dual.test./A": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aRR("dual.test", "93.184.216.34", 120)})
		},
	}.up()
	resp, synth := resolveWith(t, attach(NewIgnoringNative(up, wkp), tab), "dual.test", dns.TypeAAAA)
	eq(t, aaaaStrings(resp), []string{"64:ff9b::5db8:d822"})
	if !synth || rec.n() != 0 || tab.View().Count != 0 {
		t.Fatalf("synth=%v puts=%d view=%d", synth, rec.n(), tab.View().Count)
	}
}

func TestFakeIPV4OnlyStaysSynthesized(t *testing.T) {
	rec := &putLog{}
	ts := startNAT(t, rec)
	tab := natTable(t, ts, poolOf(t, ts), time.Minute, 0, nil, nil, nil)
	up := zone{
		"v4.test./AAAA": func(q *dns.Msg) *dns.Msg { return nodata(q) },
		"v4.test./A": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aRR("v4.test", "93.184.216.34", 120)})
		},
	}.up()
	resp, synth := resolveWith(t, attach(NewIgnoringNative(up, wkp), tab), "v4.test", dns.TypeAAAA)
	eq(t, aaaaStrings(resp), []string{"64:ff9b::5db8:d822"})
	if !synth || rec.n() != 0 {
		t.Fatalf("synth=%v puts=%d", synth, rec.n())
	}
}

func TestFakeIPOffIsNODATA(t *testing.T) {
	up := zone{
		"v6.test./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("v6.test", "2001:db8::9", 60)})
		},
		"v6.test./A": func(q *dns.Msg) *dns.Msg { return nodata(q) },
	}.up()
	resp, synth := resolveWith(t, NewIgnoringNative(up, wkp), "v6.test", dns.TypeAAAA)
	if synth || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("synth=%v rcode=%d answer=%v", synth, resp.Rcode, resp.Answer)
	}
	soa, ok := resp.Ns[0].(*dns.SOA)
	if !ok || soa.Hdr.Ttl != 30 {
		t.Fatalf("authority %v", resp.Ns)
	}
}

func TestFakeIPIgnoreNativeOffKeepsNative(t *testing.T) {
	var puts int
	tab := stubTable(t, "2001:db8:f::/64", time.Minute, 0, nil, nil, func(context.Context, netip.Addr, netip.Addr, int64) error {
		puts++
		return nil
	})
	up := zone{"dual.test./AAAA": func(q *dns.Msg) *dns.Msg {
		return reply(q, 0, []dns.RR{aaaaRR("dual.test", "2001:db8::1", 60)})
	}}.up()
	resp, synth := resolveWith(t, attach(New(up, wkp), tab), "dual.test", dns.TypeAAAA)
	eq(t, aaaaStrings(resp), []string{"2001:db8::1"})
	if synth || puts != 0 || up.count() != 1 {
		t.Fatalf("synth=%v puts=%d queries=%d", synth, puts, up.count())
	}
}

func TestFakeIPAQueryUnchanged(t *testing.T) {
	var puts int
	tab := stubTable(t, "2001:db8:f::/64", time.Minute, 0, nil, nil, func(context.Context, netip.Addr, netip.Addr, int64) error {
		puts++
		return nil
	})
	up := zone{"v6.test./A": func(q *dns.Msg) *dns.Msg {
		return reply(q, 0, []dns.RR{aRR("v6.test", "192.0.2.1", 60)})
	}}.up()
	resp, synth := resolveWith(t, attach(NewIgnoringNative(up, wkp), tab), "v6.test", dns.TypeA)
	if synth || puts != 0 || len(answers(resp, dns.TypeA)) != 1 {
		t.Fatalf("synth=%v puts=%d answer=%v", synth, puts, resp.Answer)
	}
}

func TestFakeIPNXDOMAINUnchanged(t *testing.T) {
	var puts int
	tab := stubTable(t, "2001:db8:f::/64", time.Minute, 0, nil, nil, func(context.Context, netip.Addr, netip.Addr, int64) error {
		puts++
		return nil
	})
	up := zone{"no.test./AAAA": func(q *dns.Msg) *dns.Msg {
		return reply(q, dns.RcodeNameError, nil, soaRR("no.test", 30))
	}}.up()
	resp, synth := resolveWith(t, attach(NewIgnoringNative(up, wkp), tab), "no.test", dns.TypeAAAA)
	if synth || resp.Rcode != dns.RcodeNameError || puts != 0 || up.count() != 1 {
		t.Fatalf("synth=%v rcode=%d puts=%d queries=%d", synth, resp.Rcode, puts, up.count())
	}
}

func TestFakeIPDNSSECUnchanged(t *testing.T) {
	var puts int
	tab := stubTable(t, "2001:db8:f::/64", time.Minute, 0, nil, nil, func(context.Context, netip.Addr, netip.Addr, int64) error {
		puts++
		return nil
	})
	up := zone{"v6.test./AAAA": func(q *dns.Msg) *dns.Msg {
		m := reply(q, 0, []dns.RR{aaaaRR("v6.test", "2001:db8::9", 60)})
		m.AuthenticatedData = true
		return m
	}}.up()
	q := withDNSSEC(query("v6.test", dns.TypeAAAA), true, true)
	r := attach(NewIgnoringNative(up, wkp), tab)
	resp, synth, err := r.Resolve(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, aaaaStrings(resp), []string{"2001:db8::9"})
	if synth || puts != 0 || !resp.AuthenticatedData || up.count() != 1 {
		t.Fatalf("synth=%v puts=%d ad=%v queries=%d", synth, puts, resp.AuthenticatedData, up.count())
	}
}

func TestFakeIPPushFailureNODATA(t *testing.T) {
	rec := &putLog{code: http.StatusInternalServerError}
	ts := startNAT(t, rec)
	ck := &clock{t: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)}
	log, buf := warnLog()
	tab := natTable(t, ts, poolOf(t, ts), 10*time.Minute, 0, log, ck.Now, nil)
	up := zone{
		"v6.test./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("v6.test", "2001:db8:9::1", 60)})
		},
		"v6.test./A": func(q *dns.Msg) *dns.Msg { return nodata(q) },
	}.up()
	r := attach(NewIgnoringNative(up, wkp), tab)
	resp, synth := resolveWith(t, r, "v6.test", dns.TypeAAAA)
	if synth || len(resp.Answer) != 0 || len(resp.Ns) != 1 {
		t.Fatalf("synth=%v answer=%v ns=%v", synth, resp.Answer, resp.Ns)
	}
	if strings.Count(buf.String(), "fakeip push failed") != 1 {
		t.Fatalf("warns:\n%s", buf.String())
	}
	if tab.View().Count != 1 {
		t.Fatal("failed push dropped the row, so the retry would mint a new fake")
	}
	resolveWith(t, r, "v6.test", dns.TypeAAAA)
	if strings.Count(buf.String(), "fakeip push failed") != 1 {
		t.Fatalf("second warn inside the minute:\n%s", buf.String())
	}
	ck.advance(time.Minute)
	resolveWith(t, r, "v6.test", dns.TypeAAAA)
	if strings.Count(buf.String(), "fakeip push failed") != 2 {
		t.Fatalf("warns after a minute:\n%s", buf.String())
	}
	bodies, _ := rec.snapshot()
	if len(bodies) != 3 {
		t.Fatalf("puts %d, want one per answer", len(bodies))
	}
	var first, later putBody
	if err := json.Unmarshal(bodies[0], &first); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(bodies[2], &later); err != nil {
		t.Fatal(err)
	}
	if first.Fake == "" || first.Fake != later.Fake {
		t.Fatalf("retry fake %s then %s", first.Fake, later.Fake)
	}
}

func TestFakeIPRedirectIsFailure(t *testing.T) {
	ts := startNAT(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://[2001:db8::9]/v1/fakeip", http.StatusFound)
	}))
	log, buf := warnLog()
	tab := natTable(t, ts, poolOf(t, ts), time.Minute, 0, log, nil, nil)
	up := zone{
		"v6.test./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("v6.test", "2001:db8:9::1", 60)})
		},
		"v6.test./A": func(q *dns.Msg) *dns.Msg { return nodata(q) },
	}.up()
	resp, synth := resolveWith(t, attach(NewIgnoringNative(up, wkp), tab), "v6.test", dns.TypeAAAA)
	if synth || len(resp.Answer) != 0 || !strings.Contains(buf.String(), "fakeip push failed") {
		t.Fatalf("synth=%v answer=%v log=%s", synth, resp.Answer, buf.String())
	}
}

func TestFakeIPRejectsUntrustedCA(t *testing.T) {
	rec := &putLog{}
	ts := startNAT(t, rec)
	log, buf := warnLog()
	empty := x509.NewCertPool()
	bad := natTable(t, ts, empty, time.Minute, 0, log, nil, nil)
	up := zone{
		"v6.test./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("v6.test", "2001:db8:9::1", 60)})
		},
		"v6.test./A": func(q *dns.Msg) *dns.Msg { return nodata(q) },
	}.up()
	resp, synth := resolveWith(t, attach(NewIgnoringNative(up, wkp), bad), "v6.test", dns.TypeAAAA)
	if synth || len(resp.Answer) != 0 || !strings.Contains(buf.String(), "fakeip push failed") {
		t.Fatalf("empty pool: synth=%v answer=%v log=%s", synth, resp.Answer, buf.String())
	}
	nilPool := natTable(t, ts, nil, time.Minute, 0, nil, nil, nil)
	resp, synth = resolveWith(t, attach(NewIgnoringNative(up, wkp), nilPool), "v6.test", dns.TypeAAAA)
	if synth || len(resp.Answer) != 0 {
		t.Fatalf("nil pool skipped verify: synth=%v answer=%v", synth, resp.Answer)
	}
	good := natTable(t, ts, poolOf(t, ts), time.Minute, 0, nil, nil, nil)
	resp, synth = resolveWith(t, attach(NewIgnoringNative(up, wkp), good), "v6.test", dns.TypeAAAA)
	if !synth || len(aaaaStrings(resp)) != 1 || rec.n() == 0 {
		t.Fatalf("trusted pool synth=%v answer=%v puts=%d", synth, aaaaStrings(resp), rec.n())
	}
}

func TestFakeIPMintErrorIsNODATA(t *testing.T) {
	log, buf := warnLog()
	tab := natTable(t, &httptest.Server{URL: "https://[::1]:1"}, nil, time.Minute, 0, log, nil, func(time.Time) (string, error) {
		return "", errors.New("mint")
	})
	up := zone{
		"v6.test./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("v6.test", "2001:db8:9::1", 60)})
		},
		"v6.test./A": func(q *dns.Msg) *dns.Msg { return nodata(q) },
	}.up()
	resp, synth := resolveWith(t, attach(NewIgnoringNative(up, wkp), tab), "v6.test", dns.TypeAAAA)
	if synth || len(resp.Answer) != 0 || !strings.Contains(buf.String(), "fakeip push failed") {
		t.Fatalf("synth=%v answer=%v log=%s", synth, resp.Answer, buf.String())
	}
}

func TestFakeIPPushTimeout(t *testing.T) {
	ts := startNAT(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(8 * time.Second):
		}
	}))
	tab := natTable(t, ts, poolOf(t, ts), time.Minute, 0, nil, nil, nil)
	up := zone{
		"v6.test./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("v6.test", "2001:db8:9::1", 60)})
		},
		"v6.test./A": func(q *dns.Msg) *dns.Msg { return nodata(q) },
	}.up()
	start := time.Now()
	resp, synth := resolveWith(t, attach(NewIgnoringNative(up, wkp), tab), "v6.test", dns.TypeAAAA)
	elapsed := time.Since(start)
	if synth || len(resp.Answer) != 0 {
		t.Fatalf("synth=%v answer=%v", synth, resp.Answer)
	}
	if elapsed < time.Second || elapsed > 5*time.Second {
		t.Fatalf("elapsed %s, want about 2s", elapsed)
	}
}

func TestFakeIPPartialPushOmitsFailed(t *testing.T) {
	second := realN(2)
	rec := &putLog{fail: `"real":"` + second.String() + `"`}
	ts := startNAT(t, rec)
	log, buf := warnLog()
	tab := natTable(t, ts, poolOf(t, ts), 10*time.Minute, 0, log, nil, nil)
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		if q.Question[0].Qtype == dns.TypeA {
			return nodata(q), nil
		}
		return aaaaMsg(q, []netip.Addr{realN(1), second}, 60), nil
	}}
	resp, synth := resolveWith(t, attach(NewIgnoringNative(up, wkp), tab), "v6.test", dns.TypeAAAA)
	got := aaaaStrings(resp)
	if !synth || len(got) != 1 {
		t.Fatalf("synth=%v answer=%v", synth, got)
	}
	if strings.Contains(buf.String(), "fakeip push failed") {
		t.Fatalf("partial success warned:\n%s", buf.String())
	}
	view := tab.View()
	if view.Count != 2 {
		t.Fatalf("view %+v, the failed row must stay for the retry", view)
	}
	rec.mu.Lock()
	rec.fail = ""
	rec.mu.Unlock()
	resp, synth = resolveWith(t, attach(NewIgnoringNative(up, wkp), tab), "v6.test", dns.TypeAAAA)
	got2 := aaaaStrings(resp)
	if !synth || len(got2) != 2 || got2[0] != got[0] {
		t.Fatalf("retry synth=%v answer=%v, first fake was %s", synth, got2, got[0])
	}
}

func TestFakeIPCollisionProbe(t *testing.T) {
	tab := stubTable(t, "2001:db8:f::/120", time.Minute, 0, nil, nil, nil)
	a, b := collidingReals(t, 256)
	if tab.start(a) != tab.start(b) {
		t.Fatal("pair does not collide")
	}
	q := query("v6.test", dns.TypeAAAA)
	out, ok := tab.answer(context.Background(), q, aaaaMsg(q, []netip.Addr{a}, 60), wkp)
	if !ok {
		t.Fatal("first real")
	}
	first := netip.MustParseAddr(aaaaStrings(out)[0])
	wantFirst := tab.addrAt(tab.start(a))
	if first != wantFirst {
		t.Fatalf("first %s, want %s", first, wantFirst)
	}
	out, ok = tab.answer(context.Background(), q, aaaaMsg(q, []netip.Addr{b}, 60), wkp)
	if !ok {
		t.Fatal("second real")
	}
	second := netip.MustParseAddr(aaaaStrings(out)[0])
	wantSecond := tab.addrAt((tab.start(a) + 1) % 256)
	if second != wantSecond || second == first {
		t.Fatalf("probe %s, want %s (first %s)", second, wantSecond, first)
	}
}

func collidingReals(t *testing.T, mod uint64) (netip.Addr, netip.Addr) {
	t.Helper()
	seen := map[uint64]netip.Addr{}
	for n := 1; n < 20000; n++ {
		a := realN(n)
		h := hashReal(a) % mod
		if prev, ok := seen[h]; ok {
			return prev, a
		}
		seen[h] = a
	}
	t.Fatal("no collision")
	return netip.Addr{}, netip.Addr{}
}

func TestFakeIPSameRealSameFake(t *testing.T) {
	var pushes []netip.Addr
	var mu sync.Mutex
	tab := stubTable(t, "2001:db8:f::/64", 10*time.Minute, 0, nil, nil, func(_ context.Context, fake, _ netip.Addr, _ int64) error {
		mu.Lock()
		pushes = append(pushes, fake)
		mu.Unlock()
		return nil
	})
	up := zone{
		"v6.test./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("v6.test", "2001:db8:9::1", 60)})
		},
		"v6.test./A": func(q *dns.Msg) *dns.Msg { return nodata(q) },
	}.up()
	r := attach(NewIgnoringNative(up, wkp), tab)
	a, _ := resolveWith(t, r, "v6.test", dns.TypeAAAA)
	b, _ := resolveWith(t, r, "v6.test", dns.TypeAAAA)
	if aaaaStrings(a)[0] != aaaaStrings(b)[0] || pushes[0] != pushes[1] || tab.View().Count != 1 {
		t.Fatalf("first %v second %v pushes %v count %d", aaaaStrings(a), aaaaStrings(b), pushes, tab.View().Count)
	}
}

func TestFakeIPTableFullNODATA(t *testing.T) {
	ck := &clock{t: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)}
	log, buf := warnLog()
	tab := stubTable(t, "2001:db8:f::/64", 10*time.Minute, 1, log, ck.Now, nil)
	zoneOf := func(ip string) *fakeUp {
		return zone{
			"v6.test./AAAA": func(q *dns.Msg) *dns.Msg {
				return reply(q, 0, []dns.RR{aaaaRR("v6.test", ip, 60)})
			},
			"v6.test./A": func(q *dns.Msg) *dns.Msg { return nodata(q) },
		}.up()
	}
	r := attach(NewIgnoringNative(zoneOf(realN(1).String()), wkp), tab)
	resp, synth := resolveWith(t, r, "v6.test", dns.TypeAAAA)
	if !synth || len(aaaaStrings(resp)) != 1 {
		t.Fatalf("first synth=%v answer=%v", synth, aaaaStrings(resp))
	}
	r2 := attach(NewIgnoringNative(zoneOf(realN(2).String()), wkp), tab)
	resp, synth = resolveWith(t, r2, "v6.test", dns.TypeAAAA)
	if synth || len(resp.Answer) != 0 || len(resp.Ns) != 1 {
		t.Fatalf("full synth=%v answer=%v ns=%v", synth, resp.Answer, resp.Ns)
	}
	if tab.View().Count != 1 || tab.View().Entries[0].Real != realN(1).String() {
		t.Fatalf("view %+v", tab.View())
	}
	if strings.Count(buf.String(), "fakeip table full") != 1 {
		t.Fatalf("warns:\n%s", buf.String())
	}
	resolveWith(t, r2, "v6.test", dns.TypeAAAA)
	if strings.Count(buf.String(), "fakeip table full") != 1 {
		t.Fatalf("second warn inside the minute:\n%s", buf.String())
	}
	ck.advance(time.Minute)
	resolveWith(t, r2, "v6.test", dns.TypeAAAA)
	if strings.Count(buf.String(), "fakeip table full") != 2 {
		t.Fatalf("warns after a minute:\n%s", buf.String())
	}

	// A second real in the same answer must not keep the slot the first real just took.
	fresh := stubTable(t, "2001:db8:f::/64", time.Minute, 1, nil, nil, nil)
	q := query("v6.test", dns.TypeAAAA)
	if _, ok := fresh.answer(context.Background(), q, aaaaMsg(q, []netip.Addr{realN(3), realN(4)}, 60), wkp); ok {
		t.Fatal("answer of two reals fitted in a one-row table")
	}
	if fresh.View().Count != 0 {
		t.Fatalf("rollback left %d rows", fresh.View().Count)
	}
}

func TestFakeIPPrefixFull(t *testing.T) {
	log, buf := warnLog()
	tab := stubTable(t, "2001:db8:f::/120", time.Minute, 0, log, nil, nil)
	var batch []netip.Addr
	for n := 1; n <= 256; n++ {
		batch = append(batch, realN(n))
		if len(batch) == 8 || n == 256 {
			q := query("v6.test", dns.TypeAAAA)
			if _, ok := tab.answer(context.Background(), q, aaaaMsg(q, batch, 60), wkp); !ok {
				t.Fatalf("fill stopped at %d", n)
			}
			batch = nil
		}
	}
	if tab.View().Count != 256 {
		t.Fatalf("count %d", tab.View().Count)
	}
	q := query("v6.test", dns.TypeAAAA)
	if _, ok := tab.answer(context.Background(), q, aaaaMsg(q, []netip.Addr{realN(257)}, 60), wkp); ok {
		t.Fatal("prefix accepted a 257th real")
	}
	if strings.Count(buf.String(), "fakeip prefix full") != 1 || tab.View().Count != 256 {
		t.Fatalf("count %d log %s", tab.View().Count, buf.String())
	}
}

func TestFakeIPExpiryFreesSlot(t *testing.T) {
	ck := &clock{t: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)}
	tab := stubTable(t, "2001:db8:f::/64", time.Minute, 1, nil, ck.Now, nil)
	q := query("v6.test", dns.TypeAAAA)
	if _, ok := tab.answer(context.Background(), q, aaaaMsg(q, []netip.Addr{realN(1)}, 60), wkp); !ok {
		t.Fatal("first")
	}
	ck.advance(time.Minute)
	if tab.View().Count != 0 {
		t.Fatalf("expired row still listed: %+v", tab.View())
	}
	if _, ok := tab.answer(context.Background(), q, aaaaMsg(q, []netip.Addr{realN(2)}, 60), wkp); !ok {
		t.Fatal("slot stayed taken after expiry")
	}
	if _, ok := tab.answer(context.Background(), q, aaaaMsg(q, []netip.Addr{realN(1)}, 60), wkp); ok {
		t.Fatal("limit 1 accepted a third live row")
	}
}

func TestFakeIPTTLClamp(t *testing.T) {
	var got []int64
	var mu sync.Mutex
	tab := stubTable(t, "2001:db8:f::/64", 10*time.Minute, 0, nil, nil, func(_ context.Context, _, _ netip.Addr, ttlS int64) error {
		mu.Lock()
		got = append(got, ttlS)
		mu.Unlock()
		return nil
	})
	q := query("v6.test", dns.TypeAAAA)
	out, ok := tab.answer(context.Background(), q, aaaaMsg(q, []netip.Addr{realN(1)}, 30), wkp)
	if !ok || answers(out, dns.TypeAAAA)[0].Header().Ttl != 30 {
		t.Fatalf("upstream 30: ok=%v ttl=%d", ok, answers(out, dns.TypeAAAA)[0].Header().Ttl)
	}
	out, ok = tab.answer(context.Background(), q, aaaaMsg(q, []netip.Addr{realN(1)}, 3600), wkp)
	if !ok || answers(out, dns.TypeAAAA)[0].Header().Ttl != 300 {
		t.Fatalf("upstream 3600: ok=%v ttl=%d, want 300", ok, answers(out, dns.TypeAAAA)[0].Header().Ttl)
	}
	if len(got) != 2 || got[0] != 600 || got[1] != 600 {
		t.Fatalf("ttl_s %v, want 600", got)
	}
	short := stubTable(t, "2001:db8:f::/64", 1500*time.Millisecond, 0, nil, nil, func(_ context.Context, _, _ netip.Addr, ttlS int64) error {
		if ttlS != 2 {
			t.Errorf("ttl_s %d, want 2", ttlS)
		}
		return nil
	})
	out, ok = short.answer(context.Background(), q, aaaaMsg(q, []netip.Addr{realN(3)}, 60), wkp)
	if !ok || answers(out, dns.TypeAAAA)[0].Header().Ttl != 0 {
		t.Fatalf("ttl/2 under a second: ok=%v ttl=%d", ok, answers(out, dns.TypeAAAA)[0].Header().Ttl)
	}
}

func TestFakeIPCapsAtEight(t *testing.T) {
	var n int
	var mu sync.Mutex
	tab := stubTable(t, "2001:db8:f::/64", time.Minute, 0, nil, nil, func(context.Context, netip.Addr, netip.Addr, int64) error {
		mu.Lock()
		n++
		mu.Unlock()
		return nil
	})
	addrs := make([]netip.Addr, 9)
	for i := range addrs {
		addrs[i] = realN(i + 1)
	}
	q := query("v6.test", dns.TypeAAAA)
	out, ok := tab.answer(context.Background(), q, aaaaMsg(q, addrs, 60), wkp)
	if !ok || len(out.Answer) != 8 || n != 8 || tab.View().Count != 8 {
		t.Fatalf("ok=%v answers=%d puts=%d view=%d", ok, len(out.Answer), n, tab.View().Count)
	}
	for _, e := range tab.View().Entries {
		if e.Real == realN(9).String() {
			t.Fatalf("ninth real was allocated: %+v", e)
		}
	}
}

func TestFakeIPDuplicateRealOnce(t *testing.T) {
	var n int
	tab := stubTable(t, "2001:db8:f::/64", time.Minute, 0, nil, nil, func(context.Context, netip.Addr, netip.Addr, int64) error {
		n++
		return nil
	})
	a := realN(1)
	q := query("v6.test", dns.TypeAAAA)
	out, ok := tab.answer(context.Background(), q, aaaaMsg(q, []netip.Addr{a, a}, 60), wkp)
	if !ok || len(out.Answer) != 1 || n != 1 || tab.View().Count != 1 {
		t.Fatalf("ok=%v answers=%d puts=%d view=%d", ok, len(out.Answer), n, tab.View().Count)
	}
}

func TestFakeIPSkipsIneligible(t *testing.T) {
	log, buf := warnLog()
	var n int
	tab := stubTable(t, "2001:db8:f::/64", time.Minute, 0, log, nil, func(context.Context, netip.Addr, netip.Addr, int64) error {
		n++
		return nil
	})
	q := query("v6.test", dns.TypeAAAA)
	cases := [][]netip.Addr{
		{netip.MustParseAddr("fe80::1")},
		{netip.MustParseAddr("::1")},
		{netip.MustParseAddr("ff02::1")},
		{netip.MustParseAddr("2001:db8:f::5")},
		{netip.MustParseAddr("64:ff9b::1")},
		nil,
	}
	for _, addrs := range cases {
		if _, ok := tab.answer(context.Background(), q, aaaaMsg(q, addrs, 60), wkp); ok {
			t.Fatalf("eligible %v", addrs)
		}
	}
	if n != 0 || buf.Len() != 0 || tab.View().Count != 0 {
		t.Fatalf("puts=%d log=%s view=%d", n, buf.String(), tab.View().Count)
	}
	// Go's IsGlobalUnicast is true for ULA, so a unique-local AAAA is a real address.
	ula := netip.MustParseAddr("fd00::1")
	if _, ok := tab.answer(context.Background(), q, aaaaMsg(q, []netip.Addr{ula}, 60), wkp); !ok || tab.View().Count != 1 || tab.View().Entries[0].Real != ula.String() {
		t.Fatalf("ULA ok view %+v", tab.View())
	}
}

func TestFakeIPViewSorted(t *testing.T) {
	ck := &clock{t: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)}
	tab := stubTable(t, "2001:db8:f::/64", 10*time.Minute, 0, nil, ck.Now, nil)
	q := query("v6.test", dns.TypeAAAA)
	if _, ok := tab.answer(context.Background(), q, aaaaMsg(q, []netip.Addr{realN(1), realN(2)}, 60), wkp); !ok {
		t.Fatal("allocate")
	}
	v := tab.View()
	if v.Count != 2 || len(v.Entries) != 2 {
		t.Fatalf("view %+v", v)
	}
	if netip.MustParseAddr(v.Entries[0].Fake).Compare(netip.MustParseAddr(v.Entries[1].Fake)) >= 0 {
		t.Fatalf("not sorted: %+v", v.Entries)
	}
	if v.Entries[0].ExpiresIn != 600 || v.Entries[1].ExpiresIn != 600 {
		t.Fatalf("expires %+v", v.Entries)
	}
	ck.advance(10*time.Minute - 500*time.Millisecond)
	v = tab.View()
	if v.Count != 2 || v.Entries[0].ExpiresIn != 0 {
		t.Fatalf("sub-second remaining: %+v", v)
	}
	ck.advance(500 * time.Millisecond)
	if tab.View().Count != 0 {
		t.Fatalf("expired rows: %+v", tab.View())
	}
}

func TestFakeIPIndexToAddr(t *testing.T) {
	cases := []struct {
		prefix string
		idx    uint64
		want   string
	}{
		{"2001:db8:f::/120", 1, "2001:db8:f::1"},
		{"2001:db8:f::/120", 255, "2001:db8:f::ff"},
		{"2001:db8:f::/96", 0x01020304, "2001:db8:f::102:304"},
		{"2001:db8:0:0:ff00::/80", 1, "2001:db8:0:0:ff00::1"},
		{"2001:db8:0:0:ff00::/80", 0x010203040506, "2001:db8:0:0:ff00:102:304:506"},
		{"2001:db8:f:0:8000::/65", 1, "2001:db8:f:0:8000::1"},
		{"2001:db8:f:0:8000::/65", 1 << 62, "2001:db8:f:0:c000::"},
	}
	for _, tc := range cases {
		tab := stubTable(t, tc.prefix, time.Minute, 0, nil, nil, nil)
		got := tab.addrAt(tc.idx)
		want := netip.MustParseAddr(tc.want)
		p := netip.MustParsePrefix(tc.prefix)
		if got != want || !p.Contains(got) {
			t.Errorf("addrAt(%s, %d) = %s, want %s", tc.prefix, tc.idx, got, want)
		}
	}
}

func TestFakeIPRejectsBadPrefix(t *testing.T) {
	push := func(context.Context, netip.Addr, netip.Addr, int64) error { return nil }
	for _, p := range []string{"2001:db8::/63", "2001:db8::/121", "192.0.2.0/24"} {
		if _, err := NewFakeTable(netip.MustParsePrefix(p), time.Minute, 0, nil, nil, push); err == nil {
			t.Errorf("%s accepted", p)
		}
	}
	if _, err := NewFakeTable(netip.MustParsePrefix("2001:db8:f::/64"), 0, 0, nil, nil, push); err == nil {
		t.Error("zero ttl accepted")
	}
	if _, err := NewFakeTable(netip.MustParsePrefix("2001:db8:f::/64"), time.Minute, 0, nil, nil, nil); err == nil {
		t.Error("nil push accepted")
	}
	// A limit above the cap is the cap, not an error.
	tab, err := NewFakeTable(netip.MustParsePrefix("2001:db8:f::/64"), time.Minute, fakeEntryCap+10, nil, nil, push)
	if err != nil || tab.limit != fakeEntryCap {
		t.Fatalf("limit err=%v tab=%v", err, tab)
	}
}

func TestFakeIPRouteFallbackKeepsNative(t *testing.T) {
	var puts int
	tab := stubTable(t, "2001:db8:f::/64", time.Minute, 0, nil, nil, func(context.Context, netip.Addr, netip.Addr, int64) error {
		puts++
		return nil
	})
	env := newRouteEnv(t, routeZone(), true, true, nil, exRu, nil)
	env.r.SetFakeIP(tab)
	resp, synth := env.ask(t, "v6only.example.ru")
	eq(t, aaaaStrings(resp), []string{"2001:db8:1::1"})
	if synth || puts != 0 || !env.fr.has(routeTable, "2001:db8:1::1") {
		t.Fatalf("synth=%v puts=%d routed=%v", synth, puts, env.fr.has(routeTable, "2001:db8:1::1"))
	}
}

func TestFakeIPRuleIgnoreNative(t *testing.T) {
	var puts int
	var mu sync.Mutex
	tab := stubTable(t, "2001:db8:f::/64", time.Minute, 0, nil, nil, func(context.Context, netip.Addr, netip.Addr, int64) error {
		mu.Lock()
		puts++
		mu.Unlock()
		return nil
	})
	yes := true
	up := zone{
		"only.example./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("only.example", "2001:db8:9::1", 60)})
		},
		"only.example./A": func(q *dns.Msg) *dns.Msg { return nodata(q) },
		"other.example./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("other.example", "2001:db8::2", 60)})
		},
	}.up()
	r := attach(NewWithRules(up, wkp, false, []Rule{{
		Domains: []string{"only.example."}, Prefix: wkp, IgnoreNative: &yes,
	}}), tab)
	resp, synth := resolveWith(t, r, "only.example", dns.TypeAAAA)
	if !synth || len(aaaaStrings(resp)) != 1 || !netip.MustParsePrefix("2001:db8:f::/64").Contains(netip.MustParseAddr(aaaaStrings(resp)[0])) {
		t.Fatalf("matched synth=%v answer=%v", synth, aaaaStrings(resp))
	}
	resp, synth = resolveWith(t, r, "other.example", dns.TypeAAAA)
	eq(t, aaaaStrings(resp), []string{"2001:db8::2"})
	if synth || puts != 1 {
		t.Fatalf("unmatched synth=%v puts=%d answer=%v", synth, puts, aaaaStrings(resp))
	}
}

// dualStackZone is one name with two native AAAA and one A. synthDual is that A inside 64:ff9b::/96.
func dualStackZone() *fakeUp {
	return zone{
		"dual.test./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{
				aaaaRR("dual.test", "2001:db8:9::1", 100),
				aaaaRR("dual.test", "2001:db8:9::2", 200),
			})
		},
		"dual.test./A": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aRR("dual.test", "93.184.216.34", 120)})
		},
	}.up()
}

const synthDual = "64:ff9b::5db8:d822"

func TestDualStackOnPutsEachNativeAAAA(t *testing.T) {
	rec := &putLog{}
	ts := startNAT(t, rec)
	tab := natTable(t, ts, poolOf(t, ts), 10*time.Minute, 0, nil, nil, nil)
	tab.SetDualStack(true)
	real1 := netip.MustParseAddr("2001:db8:9::1")
	real2 := netip.MustParseAddr("2001:db8:9::2")
	want1 := tab.addrAt(tab.start(real1))
	want2 := tab.addrAt(tab.start(real2))
	var kept *dns.Msg
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		if q.Question[0].Qtype == dns.TypeA {
			am := reply(q, 0, []dns.RR{aRR("dual.test", "93.184.216.34", 120)})
			am.RecursionAvailable = true
			return am, nil
		}
		if kept == nil {
			kept = reply(q, 0, []dns.RR{
				aaaaRR("dual.test", real1.String(), 100),
				aaaaRR("dual.test", real2.String(), 200),
			})
			kept.AuthenticatedData = true
			kept.RecursionAvailable = true
		}
		return kept, nil
	}}
	resp, synth := resolveWith(t, attach(NewIgnoringNative(up, wkp), tab), "dual.test", dns.TypeAAAA)
	if !synth || resp.Rcode != dns.RcodeSuccess || resp.AuthenticatedData || !resp.RecursionAvailable {
		t.Fatalf("synth=%v rcode=%d ad=%v ra=%v", synth, resp.Rcode, resp.AuthenticatedData, resp.RecursionAvailable)
	}
	got := aaaaStrings(resp)
	if len(got) != 2 || got[0] != want1.String() || got[1] != want2.String() {
		t.Fatalf("aaaa %v, want %s %s", got, want1, want2)
	}
	if answers(resp, dns.TypeAAAA)[0].Header().Ttl != 100 || answers(resp, dns.TypeAAAA)[1].Header().Ttl != 200 {
		t.Fatalf("ttls %d %d, want min(upstream, 10m/2)", answers(resp, dns.TypeAAAA)[0].Header().Ttl, answers(resp, dns.TypeAAAA)[1].Header().Ttl)
	}
	fakeP := netip.MustParsePrefix("2001:db8:f::/64")
	natP := netip.MustParsePrefix("64:ff9b::/96")
	for _, s := range got {
		a := netip.MustParseAddr(s)
		if !fakeP.Contains(a) || natP.Contains(a) || s == synthDual {
			t.Fatalf("%s is not a fake outside %s", s, natP)
		}
	}
	if resp == kept || !kept.AuthenticatedData || aaaaStrings(kept)[0] != real1.String() || aaaaStrings(kept)[1] != real2.String() {
		t.Fatalf("upstream message changed: %v ad=%v", aaaaStrings(kept), kept.AuthenticatedData)
	}
	bodies, _ := rec.snapshot()
	if len(bodies) != 2 {
		t.Fatalf("puts %d, want one per native AAAA", len(bodies))
	}
	seen := map[string]string{}
	for _, b := range bodies {
		var p putBody
		if err := json.Unmarshal(b, &p); err != nil {
			t.Fatal(err)
		}
		if p.TTLS != 600 {
			t.Fatalf("ttl_s %d, want 600", p.TTLS)
		}
		seen[p.Real] = p.Fake
	}
	if seen[real1.String()] != want1.String() || seen[real2.String()] != want2.String() {
		t.Fatalf("puts %v", seen)
	}
	if up.count() != 2 {
		t.Fatalf("queries %d, want AAAA then A", up.count())
	}
}

func TestDualStackOffStaysSynthesized(t *testing.T) {
	rec := &putLog{}
	ts := startNAT(t, rec)
	tab := natTable(t, ts, poolOf(t, ts), 10*time.Minute, 0, nil, nil, nil)
	tab.SetDualStack(false)
	resp, synth := resolveWith(t, attach(NewIgnoringNative(dualStackZone(), wkp), tab), "dual.test", dns.TypeAAAA)
	eq(t, aaaaStrings(resp), []string{synthDual})
	if !synth || rec.n() != 0 || tab.View().Count != 0 {
		t.Fatalf("synth=%v puts=%d view=%d answer=%v", synth, rec.n(), tab.View().Count, aaaaStrings(resp))
	}
}

func TestDualStackAOnlyStaysSynthesized(t *testing.T) {
	rec := &putLog{}
	ts := startNAT(t, rec)
	tab := natTable(t, ts, poolOf(t, ts), time.Minute, 0, nil, nil, nil)
	tab.SetDualStack(true)
	up := zone{
		"v4.test./AAAA": func(q *dns.Msg) *dns.Msg { return nodata(q) },
		"v4.test./A": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aRR("v4.test", "93.184.216.34", 120)})
		},
	}.up()
	resp, synth := resolveWith(t, attach(NewIgnoringNative(up, wkp), tab), "v4.test", dns.TypeAAAA)
	eq(t, aaaaStrings(resp), []string{synthDual})
	if !synth || rec.n() != 0 {
		t.Fatalf("synth=%v puts=%d", synth, rec.n())
	}
}

func TestDualStackAAAAOnlyPutsFake(t *testing.T) {
	rec := &putLog{}
	ts := startNAT(t, rec)
	tab := natTable(t, ts, poolOf(t, ts), 10*time.Minute, 0, nil, nil, nil)
	tab.SetDualStack(true)
	real := netip.MustParseAddr("2001:db8:9::1")
	want := tab.addrAt(tab.start(real))
	up := zone{
		"v6.test./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("v6.test", real.String(), 3600)})
		},
		"v6.test./A": func(q *dns.Msg) *dns.Msg { return nodata(q) },
	}.up()
	resp, synth := resolveWith(t, attach(NewIgnoringNative(up, wkp), tab), "v6.test", dns.TypeAAAA)
	got := aaaaStrings(resp)
	if !synth || len(got) != 1 || got[0] != want.String() || !netip.MustParsePrefix("2001:db8:f::/64").Contains(want) {
		t.Fatalf("synth=%v answer=%v want %s", synth, got, want)
	}
	if rec.n() != 1 {
		t.Fatalf("puts %d, want 1", rec.n())
	}
}

func TestDualStackPushFailureSynthesizes(t *testing.T) {
	rec := &putLog{code: http.StatusInternalServerError}
	ts := startNAT(t, rec)
	log, buf := warnLog()
	tab := natTable(t, ts, poolOf(t, ts), 10*time.Minute, 0, log, nil, nil)
	tab.SetDualStack(true)
	resp, synth := resolveWith(t, attach(NewIgnoringNative(dualStackZone(), wkp), tab), "dual.test", dns.TypeAAAA)
	eq(t, aaaaStrings(resp), []string{synthDual})
	if !synth || len(resp.Answer) == 0 {
		t.Fatalf("synth=%v answer=%v", synth, resp.Answer)
	}
	if strings.Count(buf.String(), "fakeip push failed") != 1 {
		t.Fatalf("warns:\n%s", buf.String())
	}
	if rec.n() != 2 {
		t.Fatalf("puts %d, want one per native AAAA", rec.n())
	}
}

func TestDualStackAAAAOnlyPushFailureNODATA(t *testing.T) {
	rec := &putLog{code: http.StatusInternalServerError}
	ts := startNAT(t, rec)
	log, buf := warnLog()
	tab := natTable(t, ts, poolOf(t, ts), 10*time.Minute, 0, log, nil, nil)
	tab.SetDualStack(true)
	up := zone{
		"v6.test./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("v6.test", "2001:db8:9::1", 60)})
		},
		"v6.test./A": func(q *dns.Msg) *dns.Msg { return nodata(q) },
	}.up()
	resp, synth := resolveWith(t, attach(NewIgnoringNative(up, wkp), tab), "v6.test", dns.TypeAAAA)
	if synth || len(resp.Answer) != 0 || resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("synth=%v rcode=%d answer=%v", synth, resp.Rcode, resp.Answer)
	}
	if strings.Count(buf.String(), "fakeip push failed") != 1 || rec.n() != 1 {
		t.Fatalf("warns %d puts %d\n%s", strings.Count(buf.String(), "fakeip push failed"), rec.n(), buf.String())
	}
}

func TestDualStackRouteKeepsNative(t *testing.T) {
	var puts int
	tab := stubTable(t, "2001:db8:f::/64", time.Minute, 0, nil, nil, func(context.Context, netip.Addr, netip.Addr, int64) error {
		puts++
		return nil
	})
	tab.SetDualStack(true)
	env := newRouteEnv(t, routeZone(), true, true, nil, exRu, nil)
	env.r.SetFakeIP(tab)
	resp, synth := env.ask(t, "v6only.example.ru")
	eq(t, aaaaStrings(resp), []string{"2001:db8:1::1"})
	if synth || puts != 0 || !env.fr.has(routeTable, "2001:db8:1::1") {
		t.Fatalf("v6only synth=%v puts=%d routed=%v", synth, puts, env.fr.has(routeTable, "2001:db8:1::1"))
	}
	resp, synth = env.ask(t, "dual.example.ru")
	eq(t, aaaaStrings(resp), []string{synthD})
	if !synth || puts != 0 || env.fr.count() != 1 {
		t.Fatalf("dual synth=%v puts=%d routes=%d answer=%v", synth, puts, env.fr.count(), aaaaStrings(resp))
	}
}

func TestDualStackIgnoreNativeOffKeepsNative(t *testing.T) {
	var puts int
	tab := stubTable(t, "2001:db8:f::/64", time.Minute, 0, nil, nil, func(context.Context, netip.Addr, netip.Addr, int64) error {
		puts++
		return nil
	})
	tab.SetDualStack(true)
	up := dualStackZone()
	resp, synth := resolveWith(t, attach(New(up, wkp), tab), "dual.test", dns.TypeAAAA)
	eq(t, aaaaStrings(resp), []string{"2001:db8:9::1", "2001:db8:9::2"})
	if synth || puts != 0 || up.count() != 1 {
		t.Fatalf("synth=%v puts=%d queries=%d", synth, puts, up.count())
	}
}

func TestDualStackDNSSECUnchanged(t *testing.T) {
	var puts int
	tab := stubTable(t, "2001:db8:f::/64", time.Minute, 0, nil, nil, func(context.Context, netip.Addr, netip.Addr, int64) error {
		puts++
		return nil
	})
	tab.SetDualStack(true)
	up := zone{"v6.test./AAAA": func(q *dns.Msg) *dns.Msg {
		m := reply(q, 0, []dns.RR{aaaaRR("v6.test", "2001:db8::9", 60)})
		m.AuthenticatedData = true
		return m
	}}.up()
	q := withDNSSEC(query("v6.test", dns.TypeAAAA), true, true)
	resp, synth, err := attach(NewIgnoringNative(up, wkp), tab).Resolve(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, aaaaStrings(resp), []string{"2001:db8::9"})
	if synth || puts != 0 || !resp.AuthenticatedData || up.count() != 1 {
		t.Fatalf("synth=%v puts=%d ad=%v queries=%d", synth, puts, resp.AuthenticatedData, up.count())
	}
}
