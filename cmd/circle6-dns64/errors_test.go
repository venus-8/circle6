package main

import (
	"bytes"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/api/apitest"
)

// servfailUpstream answers every query SERVFAIL on [::1] and closes probed once ". IN NS" arrives.
func servfailUpstream(t *testing.T) (flag string, probed <-chan struct{}) {
	t.Helper()
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan struct{})
	var once sync.Once
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if len(q.Question) == 1 && q.Question[0].Name == "." {
			once.Do(func() { close(seen) })
		}
		r := new(dns.Msg)
		r.SetRcode(q, dns.RcodeServerFailure)
		_ = w.WriteMsg(r)
	})
	srv := &dns.Server{PacketConn: pc, Handler: h}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return fmt.Sprintf("udp://%s", pc.LocalAddr()), seen
}

func TestErrorsShowsFailedAttempt(t *testing.T) {
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files, "")
	token := issueToken(t, "--config", cfg)
	up, probed := servfailUpstream(t)
	r := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0", "--listen", "[::1]:0", "--upstream", up, "--cache-mb=0")
	select {
	case <-probed:
	case <-time.After(5 * time.Second):
		t.Fatal("startup probe did not reach the upstream")
	}
	code, body := r.get(t, "/v1/errors", token)
	if code != 200 || !bytes.Contains(body, []byte(`"upstreams":[]`)) || bytes.Contains(body, []byte("null")) {
		t.Fatalf("before any client query (probe must not count): %d %s", code, body)
	}

	st := getJSON(t, r, "/v1/status", token)
	dnsAddr := st["listeners"].([]any)[0].(map[string]any)["address"].(string)
	c := &dns.Client{Net: "udp6", Timeout: 3 * time.Second}
	q := new(dns.Msg)
	q.SetQuestion("broken.test.", dns.TypeA)
	q.RecursionDesired = true
	resp, _, err := c.Exchange(q, dnsAddr)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("client rcode = %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
	}

	got := getJSON(t, r, "/v1/errors", token)
	if got["minutes"] != float64(5) || got["upstreams_other"] != float64(0) {
		t.Fatalf("minutes/upstreams_other = %v/%v", got["minutes"], got["upstreams_other"])
	}
	ups, _ := got["upstreams"].([]any)
	if len(ups) != 1 {
		t.Fatalf("upstreams = %v, want one", got["upstreams"])
	}
	u := ups[0].(map[string]any)
	if u["upstream"] != up || u["errors"] != float64(1) {
		t.Errorf("upstream = %v, want %s errors 1", u, up)
	}
	types, _ := got["types"].([]any)
	if len(types) != 1 || types[0].(map[string]any)["type"] != "servfail" || types[0].(map[string]any)["count"] != float64(1) {
		t.Errorf("types = %v, want servfail 1", got["types"])
	}
	domains, _ := got["domains"].(map[string]any)
	items, _ := domains["items"].([]any)
	if domains["total"] != float64(1) || domains["other"] != float64(0) || len(items) != 1 {
		t.Fatalf("domains = %v", domains)
	}
	if items[0].(map[string]any)["key"] != "broken.test." || items[0].(map[string]any)["count"] != float64(1) {
		t.Errorf("domain item = %v", items[0])
	}
}
