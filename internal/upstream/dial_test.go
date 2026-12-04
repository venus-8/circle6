package upstream

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/testnet"
)

func TestDialGuardRefusesPublicBeforeSocketAndAllowsLoopback(t *testing.T) {
	pub := netip.MustParseAddrPort("[2606:4700:4700::1111]:53")
	var opened atomic.Bool
	// Trips only if dial reaches plainDialer. This package does not run tests in parallel.
	plainDialer.Control = func(network, address string, _ syscall.RawConn) error {
		if strings.Contains(address, "2606:4700:4700::1111") {
			opened.Store(true)
			return errors.New("socket opened for " + network + " " + address)
		}
		return nil
	}
	testnet.Reset()
	t.Cleanup(func() {
		plainDialer.Control = nil
		testnet.Reset()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	q := query("example.test", dns.TypeA)
	refuse := func(kind string, err error) {
		t.Helper()
		if opened.Load() {
			t.Fatalf("%s opened a socket", kind)
		}
		if err == nil || !strings.Contains(err.Error(), "unmocked network call refused") || !strings.Contains(err.Error(), pub.String()) {
			t.Fatalf("%s: %v", kind, err)
		}
	}

	_, err := NewUDP(pub).Exchange(ctx, q)
	refuse("udp", err)
	_, err = NewTCP(pub).Exchange(ctx, q)
	refuse("tcp", err)
	_, err = NewTLS(pub, "cloudflare-dns.com", nil).Exchange(ctx, q)
	refuse("dot", err)
	NewChain(time.Second, quiet, NewUDP(pub)).ProbeAll(ctx)
	if opened.Load() {
		t.Fatal("probe opened a socket")
	}

	rep := testnet.Report()
	if !strings.Contains(rep, "LIVE-NETWORK-BLOCKED") || !strings.Contains(rep, pub.String()) {
		t.Fatalf("report:\n%s", rep)
	}

	addr := startUDP(t, func(w dns.ResponseWriter, req *dns.Msg) {
		_ = w.WriteMsg(answerA(req, "192.0.2.21"))
	})
	r, err := NewUDP(addr).Exchange(ctx, query("example.test", dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if got := firstA(t, r); got != "192.0.2.21" {
		t.Fatalf("loopback answer %s", got)
	}
}
