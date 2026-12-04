package server

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/api/apitest"
	"github.com/venus-8/circle6/internal/dns64"
	"github.com/venus-8/circle6/internal/stats"
)

func TestTLSBindServesDoT(t *testing.T) {
	f := apitest.Write(t, t.TempDir())
	pair, err := tls.LoadX509KeyPair(f.TLSCert, f.TLSKey)
	if err != nil {
		t.Fatal(err)
	}
	counters := stats.New()
	counters.EnableClients()
	res := dns64.New(fakeUp(v4OnlyUp), dns64.WellKnownPrefix)
	s, err := Listen([]Bind{{Addr: netip.MustParseAddrPort("[::1]:0"), Res: res, TLS: &tls.Config{Certificates: []tls.Certificate{pair}}}},
		false, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s.SetStats(counters)
	done := make(chan error, 1)
	go func() { done <- s.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
		<-done
	})
	addr := s.Addrs()[0]

	c := &dns.Client{Net: "tcp-tls", Timeout: 3 * time.Second,
		TLSConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"dot"}}} //nolint:gosec // generated in-test cert
	conn, err := c.Dial(addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	r, _, err := c.ExchangeWithConn(question("v4.test.", dns.TypeAAAA), conn)
	if err != nil {
		t.Fatalf("DoT query: %v", err)
	}
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
		t.Errorf("answer = %v", r)
	}
	if got := conn.Conn.(*tls.Conn).ConnectionState().NegotiatedProtocol; got != "dot" {
		t.Errorf("ALPN = %q, want dot", got)
	}
	if v := conn.Conn.(*tls.Conn).ConnectionState().Version; v < tls.VersionTLS12 {
		t.Errorf("tls version %x", v)
	}

	uc := &dns.Client{Net: "udp6", Timeout: 500 * time.Millisecond}
	if _, _, err := uc.Exchange(question("v4.test.", dns.TypeA), addr.String()); err == nil {
		t.Error("a UDP query to the DoT bind was answered: want no UDP socket")
	}
	if pc, err := net.ListenPacket("udp6", addr.String()); err != nil {
		t.Errorf("UDP port of the TLS bind is taken: %v", err)
	} else {
		_ = pc.Close()
	}

	var snap stats.ClientsSnapshot
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if snap = counters.Clients().Snapshot(); len(snap.Clients) == 1 && snap.Clients[0].Total >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(snap.Clients) != 1 || len(snap.Clients[0].Transports) != 1 ||
		snap.Clients[0].Transports[0].Name != stats.TransportDoT || snap.Clients[0].Transports[0].Count != 1 {
		t.Errorf("clients = %+v, want one client with dot=1", snap.Clients)
	}
}

func TestTLSBindErrorNamesTLS(t *testing.T) {
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	taken := l.Addr().(*net.TCPAddr).AddrPort()
	_, err = Listen([]Bind{{Addr: taken, Res: dns64.New(fakeUp(v4OnlyUp), dns64.WellKnownPrefix), TLS: &tls.Config{}}}, false,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || !strings.Contains(err.Error(), "on tls") {
		t.Errorf("err = %v, want it to name tls", err)
	}
}
