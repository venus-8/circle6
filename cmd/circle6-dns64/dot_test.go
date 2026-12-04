package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/api/apitest"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

func TestDoTListenerDDREndToEnd(t *testing.T) {
	files := apitest.Write(t, t.TempDir())
	dotPort := freeTCPPort(t)
	src := fmt.Sprintf(`listen: ["[::1]:0", {address: "::1", port: %d, tls: {cert: %q, key: %q, name: "dns.example"}}]
upstreams: [{address: "::1", port: 9}]
api: {tls_cert: %q, tls_key: %q, jwt_key: %q}
`, dotPort, files.TLSCert, files.TLSKey, files.TLSCert, files.TLSKey, files.JWTKey)
	cfg := filepath.Join(t.TempDir(), "dot.cue")
	if err := os.WriteFile(cfg, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	token := issueToken(t, "--config", cfg)
	r := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0")
	if want := fmt.Sprintf("[::1]:%d dns64=64:ff9b::/96 tls=dns.example.", dotPort); !strings.Contains(r.started, want) {
		t.Errorf("started line lacks %q: %s", want, r.started)
	}
	st := getJSON(t, r, "/v1/status", token)
	plain := st["listeners"].([]any)[0].(map[string]any)["address"].(string)

	c := &dns.Client{Net: "udp6", Timeout: 3 * time.Second}
	resp, _, err := c.Exchange(question("_dns.resolver.arpa.", dns.TypeSVCB), plain)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answers = %v", resp.Answer)
	}
	svcb := resp.Answer[0].(*dns.SVCB)
	var gotPort uint16
	for _, kv := range svcb.Value {
		if p, ok := kv.(*dns.SVCBPort); ok {
			gotPort = p.Port
		}
	}
	if svcb.Target != "dns.example." || int(gotPort) != dotPort {
		t.Errorf("svcb = %v, want target dns.example. and port %d", svcb, dotPort)
	}

	dc := &dns.Client{Net: "tcp-tls", Timeout: 3 * time.Second,
		TLSConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"dot"}}} //nolint:gosec // generated in-test cert
	resp, _, err = dc.Exchange(question("dns.example.", dns.TypeAAAA), fmt.Sprintf("[::1]:%d", dotPort))
	if err != nil {
		t.Fatalf("DoT query: %v", err)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.AAAA).AAAA.String() != "::1" {
		t.Errorf("DoT answer = %v", resp.Answer)
	}

	deadline := time.Now().Add(3 * time.Second)
	var tr map[string]any
	for time.Now().Before(deadline) {
		body := getJSON(t, r, "/v1/clients", token)
		if list, _ := body["clients"].([]any); len(list) == 1 {
			tr, _ = list[0].(map[string]any)["transports"].(map[string]any)
			if tr["dot"] == float64(1) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if tr["dot"] != float64(1) || tr["udp"] != float64(1) {
		t.Errorf("transports = %v, want dot 1 udp 1", tr)
	}
	conf := getJSON(t, r, "/v1/config", token)
	l := conf["listen"].([]any)[1].(map[string]any)
	if tlsObj, _ := l["tls"].(map[string]any); tlsObj["name"] != "dns.example" || tlsObj["cert"] != files.TLSCert || tlsObj["ddr"] != true {
		t.Errorf("config listen[1] = %v", l)
	}
}

func question(name string, qtype uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	q.RecursionDesired = true
	return q
}
