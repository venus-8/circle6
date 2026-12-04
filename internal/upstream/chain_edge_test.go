package upstream

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// seqHandler records every finished record in order and can block one message until released.
type seqHandler struct {
	mu      *sync.Mutex
	seq     *[]string
	blockOn string
	entered chan struct{}
	release chan struct{}
}

func (h *seqHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *seqHandler) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *seqHandler) WithGroup(string) slog.Handler            { return h }
func (h *seqHandler) Handle(_ context.Context, r slog.Record) error {
	if h.blockOn != "" && r.Message == h.blockOn {
		close(h.entered)
		<-h.release
	}
	h.mu.Lock()
	*h.seq = append(*h.seq, r.Message)
	h.mu.Unlock()
	return nil
}

func msgIndex(seq []string, msg string) int {
	for i, m := range seq {
		if m == msg {
			return i
		}
	}
	return -1
}

// A handler that blocks inside the upstream-down record must not let all up land before all down.
// The edge lines follow the state transitions.
func TestChainLogOrderAcrossEdges(t *testing.T) {
	var mu sync.Mutex
	var seq []string
	h := &seqHandler{mu: &mu, seq: &seq, blockOn: "upstream down", entered: make(chan struct{}), release: make(chan struct{})}
	down := dialErrno(syscall.ENETUNREACH)
	a := &stubEx{name: "udp://a", err: down}
	c := NewChain(time.Second, slog.New(h), a)
	q := query("example.test", dns.TypeA)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < healthFailures; i++ {
			_, _ = c.Exchange(context.Background(), q)
		}
	}()
	select {
	case <-h.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("never reached the edge")
	}
	a.set(nil, 0)
	if _, err := c.Exchange(context.Background(), q); err != nil {
		t.Fatal(err)
	}
	close(h.release)
	<-done
	mu.Lock()
	defer mu.Unlock()
	di, ui := msgIndex(seq, "all down"), msgIndex(seq, "all up")
	if di < 0 || ui < 0 {
		t.Fatalf("sequence = %v", seq)
	}
	if ui < di {
		t.Fatalf("all up logged before all down: %v", seq)
	}
}

// A real TLS handshake that the server aborts with an alert, or answers with junk, is cause tls.
func TestChainTLSHandshakeCauses(t *testing.T) {
	cases := []struct {
		name string
		srv  func(net.Conn)
	}{
		{"alert", func(conn net.Conn) { _ = tls.Server(conn, &tls.Config{}).Handshake() }},
		{"junk", func(conn net.Conn) { _, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp6", "[::1]:0")
			if err != nil {
				t.Skip(err)
			}
			defer func() { _ = ln.Close() }()
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					go func() { defer func() { _ = conn.Close() }(); tc.srv(conn) }()
				}
			}()
			addr := netip.MustParseAddrPort(ln.Addr().String())
			var out syncBuf
			c := NewChain(2*time.Second, slog.New(slog.NewTextHandler(&out, nil)), NewTLS(addr, "dns.test", nil))
			var last error
			for i := 0; i < healthFailures; i++ {
				_, last = c.Exchange(context.Background(), query("example.test", dns.TypeA))
			}
			t.Logf("last error: %v", last)
			if got := c.Outage().Cause; got != "tls" {
				t.Errorf("cause = %q, want tls; last error %v", got, last)
			}
		})
	}
}
