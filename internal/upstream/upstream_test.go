package upstream

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/config"
	"github.com/venus-8/circle6/internal/testnet"
)

func TestMain(m *testing.M) { testnet.Main(m) }

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func query(name string, qtype uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	q.Id = dns.Id()
	return q
}

func answerA(req *dns.Msg, ip string) *dns.Msg {
	r := new(dns.Msg)
	r.SetReply(req)
	r.Answer = append(r.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP(ip),
	})
	return r
}

func rcodeReply(req *dns.Msg, rcode int) *dns.Msg {
	r := new(dns.Msg)
	r.SetRcode(req, rcode)
	return r
}

func startServer(t *testing.T, srv *dns.Server) {
	t.Helper()
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("fake server did not start")
	}
	t.Cleanup(func() { _ = srv.Shutdown() })
}

// startPair serves UDP and TCP on one [::1] port.
func startPair(t *testing.T, udp, tcp dns.HandlerFunc) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	ln, err := net.Listen("tcp6", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	startServer(t, &dns.Server{PacketConn: pc, Handler: udp})
	startServer(t, &dns.Server{Listener: ln, Handler: tcp})
	return addr
}

func startUDP(t *testing.T, h dns.HandlerFunc) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	startServer(t, &dns.Server{PacketConn: pc, Handler: h})
	return pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

// silentUDP reads and drops every packet.
func silentUDP(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

func firstA(t *testing.T, r *dns.Msg) string {
	t.Helper()
	if r == nil || len(r.Answer) == 0 {
		t.Fatalf("no answer: %v", r)
	}
	a, ok := r.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("answer is %T", r.Answer[0])
	}
	return a.A.String()
}

func TestUDPTruncatedRetriesOverTCP(t *testing.T) {
	var udpQ, tcpQ atomic.Int32
	addr := startPair(t,
		func(w dns.ResponseWriter, req *dns.Msg) {
			udpQ.Add(1)
			r := new(dns.Msg)
			r.SetReply(req)
			r.Truncated = true
			_ = w.WriteMsg(r)
		},
		func(w dns.ResponseWriter, req *dns.Msg) {
			tcpQ.Add(1)
			_ = w.WriteMsg(answerA(req, "192.0.2.7"))
		})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, err := NewUDP(addr).Exchange(ctx, query("example.test", dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if got := firstA(t, r); got != "192.0.2.7" {
		t.Errorf("answer = %s", got)
	}
	if udpQ.Load() != 1 || tcpQ.Load() != 1 {
		t.Errorf("udp=%d tcp=%d queries, want 1 and 1", udpQ.Load(), tcpQ.Load())
	}
}

func TestTCPUpstreamUsesTCPOnly(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	var tcpQ atomic.Int32
	startServer(t, &dns.Server{Listener: ln, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		tcpQ.Add(1)
		_ = w.WriteMsg(answerA(req, "192.0.2.9"))
	})})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ex := NewTCP(addr)
	r, err := ex.Exchange(ctx, query("example.test", dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if got := firstA(t, r); got != "192.0.2.9" || tcpQ.Load() != 1 {
		t.Errorf("answer=%s tcp queries=%d", got, tcpQ.Load())
	}
	if got, want := ex.String(), "tcp://"+addr.String(); got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}

func TestFromConfigBuildsTCP(t *testing.T) {
	rt := &config.Runtime{Timeout: time.Second, Upstreams: []config.RuntimeUpstream{{Addr: netip.MustParseAddrPort("[2001:db8::53]:53"), TCP: true}}}
	c := FromConfig(rt, quiet)
	if got := c.list[0].name; got != "tcp://[2001:db8::53]:53" {
		t.Errorf("exchanger = %s", got)
	}
}

func TestUDPRejectsWrongID(t *testing.T) {
	addr := startUDP(t, func(w dns.ResponseWriter, req *dns.Msg) {
		r := answerA(req, "192.0.2.7")
		r.Id = req.Id + 1
		_ = w.WriteMsg(r)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := NewUDP(addr).Exchange(ctx, query("example.test", dns.TypeA)); err == nil {
		t.Error("a response with a foreign ID was accepted")
	}
}

type countEx struct {
	calls atomic.Int32
	fn    func(ctx context.Context, q *dns.Msg) (*dns.Msg, error)
}

func (c *countEx) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	c.calls.Add(1)
	return c.fn(ctx, q)
}

func TestChainFallsBackOnTimeout(t *testing.T) {
	good := startUDP(t, func(w dns.ResponseWriter, req *dns.Msg) { _ = w.WriteMsg(answerA(req, "192.0.2.8")) })
	chain := NewChain(200*time.Millisecond, quiet, NewUDP(silentUDP(t)), NewUDP(good))
	start := time.Now()
	r, err := chain.Exchange(context.Background(), query("example.test", dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if got := firstA(t, r); got != "192.0.2.8" {
		t.Errorf("answer = %s", got)
	}
	if d := time.Since(start); d < 150*time.Millisecond || d > 3*time.Second {
		t.Errorf("fallback took %v, want about the 200ms attempt timeout", d)
	}
}

func TestChainFallsBackOnServfailAndRefused(t *testing.T) {
	for _, rc := range []int{dns.RcodeServerFailure, dns.RcodeRefused} {
		bad := startUDP(t, func(w dns.ResponseWriter, req *dns.Msg) { _ = w.WriteMsg(rcodeReply(req, rc)) })
		good := startUDP(t, func(w dns.ResponseWriter, req *dns.Msg) { _ = w.WriteMsg(answerA(req, "192.0.2.9")) })
		r, err := NewChain(time.Second, quiet, NewUDP(bad), NewUDP(good)).Exchange(context.Background(), query("example.test", dns.TypeA))
		if err != nil {
			t.Fatal(err)
		}
		if got := firstA(t, r); got != "192.0.2.9" {
			t.Errorf("rcode %s: answer = %s", dns.RcodeToString[rc], got)
		}
	}
}

func TestChainNXDOMAINDoesNotFallBack(t *testing.T) {
	nx := &countEx{fn: func(_ context.Context, q *dns.Msg) (*dns.Msg, error) { return rcodeReply(q, dns.RcodeNameError), nil }}
	next := &countEx{fn: func(_ context.Context, q *dns.Msg) (*dns.Msg, error) { return answerA(q, "192.0.2.1"), nil }}
	r, err := NewChain(time.Second, quiet, nx, next).Exchange(context.Background(), query("example.test", dns.TypeA))
	if err != nil || r.Rcode != dns.RcodeNameError || next.calls.Load() != 0 {
		t.Errorf("rcode=%v err=%v next calls=%d", r, err, next.calls.Load())
	}
}

func TestChainAllFailed(t *testing.T) {
	fail := func(rc int) *countEx {
		return &countEx{fn: func(_ context.Context, q *dns.Msg) (*dns.Msg, error) { return rcodeReply(q, rc), nil }}
	}
	r, err := NewChain(time.Second, quiet, fail(dns.RcodeServerFailure), fail(dns.RcodeRefused)).Exchange(context.Background(), query("example.test", dns.TypeA))
	if err != nil || r == nil || r.Rcode != dns.RcodeRefused {
		t.Errorf("want the last response (REFUSED), got %v err=%v", r, err)
	}

	boom := &countEx{fn: func(context.Context, *dns.Msg) (*dns.Msg, error) { return nil, errors.New("boom") }}
	r, err = NewChain(time.Second, quiet, boom, boom).Exchange(context.Background(), query("example.test", dns.TypeA))
	if err == nil || r != nil {
		t.Errorf("want an error, got %v err=%v", r, err)
	}
}

func TestChainStopsWhenContextIsDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	first := &countEx{fn: func(context.Context, *dns.Msg) (*dns.Msg, error) { cancel(); return nil, errors.New("down") }}
	second := &countEx{fn: func(_ context.Context, q *dns.Msg) (*dns.Msg, error) { return answerA(q, "192.0.2.1"), nil }}
	if _, err := NewChain(time.Second, quiet, first, second).Exchange(ctx, query("example.test", dns.TypeA)); err == nil {
		t.Error("want an error once ctx is cancelled")
	}
	if second.calls.Load() != 0 {
		t.Error("chain went on after ctx was cancelled")
	}
}

// --- DoT ---

type dotServer struct {
	addr    netip.AddrPort
	accepts atomic.Int32
	mu      sync.Mutex
	conns   []net.Conn
	badID   atomic.Bool
	lastLen atomic.Int32 // packed length of the last query received
	padded  atomic.Bool  // the last query carried a padding option
}

func (s *dotServer) closeConns() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		_ = c.Close()
	}
	s.conns = nil
}

func testCert(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// startDoT runs a minimal DoT server that answers every A query with 192.0.2.10.
func startDoT(t *testing.T, cert tls.Certificate) *dotServer {
	t.Helper()
	ln, err := tls.Listen("tcp6", "[::1]:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	s := &dotServer{addr: ln.Addr().(*net.TCPAddr).AddrPort()}
	t.Cleanup(func() { _ = ln.Close(); s.closeConns() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepts.Add(1)
			s.mu.Lock()
			s.conns = append(s.conns, c)
			s.mu.Unlock()
			go func() {
				dc := &dns.Conn{Conn: c}
				for {
					req, err := dc.ReadMsg()
					if err != nil {
						return
					}
					s.lastLen.Store(int32(req.Len()))
					s.padded.Store(false)
					if opt := req.IsEdns0(); opt != nil {
						for _, o := range opt.Option {
							if _, ok := o.(*dns.EDNS0_PADDING); ok {
								s.padded.Store(true)
							}
						}
					}
					r := answerA(req, "192.0.2.10")
					if s.badID.Load() {
						r.Id++
					}
					if dc.WriteMsg(r) != nil {
						return
					}
				}
			}()
		}
	}()
	return s
}

func TestDoTReusesConnection(t *testing.T) {
	cert, pool := testCert(t, "dns.test")
	srv := startDoT(t, cert)
	ex := NewTLS(srv.addr, "dns.test", pool)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := 0; i < 5; i++ {
		r, err := ex.Exchange(ctx, query("example.test", dns.TypeA))
		if err != nil {
			t.Fatalf("query %d: %v", i, err)
		}
		if got := firstA(t, r); got != "192.0.2.10" {
			t.Fatalf("query %d: answer %s", i, got)
		}
	}
	if n := srv.accepts.Load(); n != 1 {
		t.Errorf("%d connections for 5 sequential queries, want 1", n)
	}
}

func TestDoTRedialsAfterServerClosesIdleConnection(t *testing.T) {
	cert, pool := testCert(t, "dns.test")
	srv := startDoT(t, cert)
	ex := NewTLS(srv.addr, "dns.test", pool)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := ex.Exchange(ctx, query("example.test", dns.TypeA)); err != nil {
		t.Fatal(err)
	}
	srv.closeConns()
	r, err := ex.Exchange(ctx, query("example.test", dns.TypeA))
	if err != nil {
		t.Fatalf("query after server close: %v", err)
	}
	if got := firstA(t, r); got != "192.0.2.10" {
		t.Errorf("answer %s", got)
	}
	if n := srv.accepts.Load(); n != 2 {
		t.Errorf("%d connections, want 2 (one redial)", n)
	}
}

func TestDoTWrongNameFails(t *testing.T) {
	cert, pool := testCert(t, "dns.test")
	srv := startDoT(t, cert)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := NewTLS(srv.addr, "other.test", pool).Exchange(ctx, query("example.test", dns.TypeA)); err == nil {
		t.Error("handshake succeeded with a wrong tls_name")
	}
	if _, err := NewTLS(srv.addr, "dns.test", x509.NewCertPool()).Exchange(ctx, query("example.test", dns.TypeA)); err == nil {
		t.Error("handshake succeeded against an unknown CA")
	}
}

func TestDoTChecksResponseID(t *testing.T) {
	cert, pool := testCert(t, "dns.test")
	srv := startDoT(t, cert)
	srv.badID.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := NewTLS(srv.addr, "dns.test", pool).Exchange(ctx, query("example.test", dns.TypeA)); err == nil {
		t.Error("a response with a foreign ID was accepted")
	}
}

func TestDoTPoolIsBounded(t *testing.T) {
	cert, pool := testCert(t, "dns.test")
	srv := startDoT(t, cert)
	ex := NewTLS(srv.addr, "dns.test", pool)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := ex.Exchange(ctx, query("example.test", dns.TypeA)); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	ex.mu.Lock()
	idle := len(ex.idle)
	ex.mu.Unlock()
	if idle > maxIdle {
		t.Errorf("%d idle connections kept, max %d", idle, maxIdle)
	}
}

func packed(t *testing.T, q *dns.Msg) []byte {
	t.Helper()
	b, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPadQueryMultipleOf128AndCallerUnchanged(t *testing.T) {
	withDO := query("do.example.test", dns.TypeA)
	withDO.SetEdns0(4096, true)
	repad := query("again.example.test", dns.TypeAAAA)
	repad.SetEdns0(1232, false)
	repad.IsEdns0().Option = append(repad.IsEdns0().Option, &dns.EDNS0_PADDING{Padding: make([]byte, 7)})
	compressed := query("compressed.example.test", dns.TypeA)
	compressed.Compress = true

	queries := []*dns.Msg{withDO, repad, compressed}
	for n := 1; n <= 200; n += 7 { // names of many lengths, so every remainder mod 128 occurs
		queries = append(queries, query(strings.Repeat("a", n%60+1)+".example.test", dns.TypeA))
	}
	for _, q := range queries {
		before := packed(t, q)
		hadOPT := q.IsEdns0() != nil
		p := padQuery(q)
		if got := len(packed(t, p)); got%128 != 0 {
			t.Errorf("%s: padded length %d is not a multiple of 128", q.Question[0].Name, got)
		}
		if string(packed(t, q)) != string(before) || (q.IsEdns0() != nil) != hadOPT {
			t.Errorf("%s: the caller's query was modified", q.Question[0].Name)
		}
		if p == q {
			t.Errorf("%s: padQuery returned the caller's message", q.Question[0].Name)
		}
		opt := p.IsEdns0()
		if opt == nil {
			t.Fatalf("%s: no OPT after padding", q.Question[0].Name)
		}
		pads := 0
		for _, o := range opt.Option {
			if _, ok := o.(*dns.EDNS0_PADDING); ok {
				pads++
			}
		}
		if pads != 1 {
			t.Errorf("%s: %d padding options, want 1", q.Question[0].Name, pads)
		}
	}

	if opt := padQuery(query("plain.example.test", dns.TypeA)).IsEdns0(); opt.UDPSize() != 1232 || opt.Do() {
		t.Errorf("added OPT: size %d DO %v, want 1232 and DO off", opt.UDPSize(), opt.Do())
	}
	if opt := padQuery(withDO).IsEdns0(); opt.UDPSize() != 4096 || !opt.Do() {
		t.Errorf("existing OPT changed: size %d DO %v", opt.UDPSize(), opt.Do())
	}
}

func TestDoTQueriesArePaddedAndCallerQueryIsNot(t *testing.T) {
	cert, pool := testCert(t, "dns.test")
	srv := startDoT(t, cert)
	ex := NewTLS(srv.addr, "dns.test", pool)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	q := query("example.test", dns.TypeA)
	before := packed(t, q)
	if _, err := ex.Exchange(ctx, q); err != nil {
		t.Fatal(err)
	}
	if n := srv.lastLen.Load(); n%128 != 0 || !srv.padded.Load() {
		t.Errorf("DoT server saw a query of %d bytes, padding option present=%v", n, srv.padded.Load())
	}
	if string(packed(t, q)) != string(before) || q.IsEdns0() != nil {
		t.Error("the caller's query was modified")
	}
}

func TestPlainUpstreamsAreNotPadded(t *testing.T) {
	var sawOPT atomic.Bool
	addr := startUDP(t, func(w dns.ResponseWriter, req *dns.Msg) {
		sawOPT.Store(req.IsEdns0() != nil)
		_ = w.WriteMsg(answerA(req, "192.0.2.7"))
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := NewUDP(addr).Exchange(ctx, query("example.test", dns.TypeA)); err != nil {
		t.Fatal(err)
	}
	if sawOPT.Load() {
		t.Error("a udp upstream got an OPT the caller never sent")
	}
}
