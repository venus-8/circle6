package testnet

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/upstream"
)

func TestMain(m *testing.M) { Main(m) }

func get(t *testing.T, client *http.Client, url string) error {
	t.Helper()
	res, err := client.Get(url)
	if err == nil {
		_ = res.Body.Close()
	}
	return err
}

func TestLoopbackIsAllowedAndAnythingElseIsRefusedAndRecorded(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()

	if err := get(t, http.DefaultClient, srv.URL); err != nil {
		t.Fatalf("loopback httptest server: %v", err)
	}
	for _, u := range []string{"http://example.com/a/b?q=1", "http://10.0.0.1:8080/x", "https://api.example.com/v1/y"} {
		err := get(t, http.DefaultClient, u)
		if err == nil || !strings.Contains(err.Error(), "unmocked network call refused") {
			t.Errorf("%s: want a refusal, got %v", u, err)
		}
	}
	got := Report()
	for _, want := range []string{"LIVE-NETWORK-BLOCKED: 3 unmocked", "GET http://example.com/a/b\n", "GET http://10.0.0.1:8080/x", "GET https://api.example.com/v1/y"} {
		if !strings.Contains(got, want) {
			t.Errorf("report lacks %q:\n%s", want, got)
		}
	}
}

func TestRunFailsAPassingBinaryThatMadeARefusedCall(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	var stderr bytes.Buffer
	code := run(func() int {
		_ = get(t, http.DefaultClient, "http://example.org/leak")
		return 0
	}, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), "GET http://example.org/leak") {
		t.Errorf("code %d, stderr %q", code, stderr.String())
	}
	Reset()
	stderr.Reset()
	if code := run(func() int { return 0 }, &stderr); code != 0 {
		t.Errorf("clean run = %d", code)
	}
}

func TestGuardIsRaceSafe(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = get(t, http.DefaultClient, "http://example.net/race")
		}()
	}
	wg.Wait()
	if !strings.Contains(Report(), "20 unmocked") {
		t.Errorf("%s", Report())
	}
}

func TestDNSLoopbackIsLoopbackRange(t *testing.T) {
	allow := []string{"[::1]:53", "127.0.0.1:53", "127.0.0.0:1", "127.255.255.255:53", "[::ffff:127.0.0.1]:53"}
	deny := []string{"[2606:4700:4700::1111]:53", "[2001:db8::1]:53", "8.8.8.8:53", "localhost:53", "::1", ""}
	for _, a := range allow {
		if !dnsLoopback(a) {
			t.Errorf("%s not loopback", a)
		}
	}
	for _, a := range deny {
		if dnsLoopback(a) {
			t.Errorf("%s is loopback", a)
		}
	}
}

func TestDNSGuardRefusesPublicAndAllowsLoopback(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	pub := netip.MustParseAddrPort("[2606:4700:4700::1111]:53")
	q := new(dns.Msg)
	q.SetQuestion("example.test.", dns.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := upstream.NewUDP(pub).Exchange(ctx, q)
	if err == nil || !strings.Contains(err.Error(), "unmocked network call refused") || !strings.Contains(err.Error(), pub.String()) {
		t.Fatalf("public: %v", err)
	}
	got := Report()
	for _, want := range []string{"LIVE-NETWORK-BLOCKED", "udp6 " + pub.String()} {
		if !strings.Contains(got, want) {
			t.Errorf("report lacks %q:\n%s", want, got)
		}
	}

	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		_ = w.WriteMsg(m)
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not start")
	}
	t.Cleanup(func() { _ = srv.Shutdown() })
	r, err := upstream.NewUDP(addr).Exchange(ctx, q)
	if err != nil || r == nil || !r.Response {
		t.Fatalf("loopback: %v r=%v", err, r)
	}
}
