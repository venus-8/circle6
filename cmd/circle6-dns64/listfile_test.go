package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/api/apitest"
	"github.com/venus-8/circle6/internal/dns64"
)

const (
	listFileGlobal = "2001:db8:64::/96"
	listFileDirect = "2001:db8:a::/96"
	listFileOpen   = "2001:db8:b::/96"
)

// v4AnyUpstream answers every A with 93.184.216.34 and every other type with NODATA, on [::1].
func v4AnyUpstream(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg)
		r.SetReply(q)
		name, qtype := q.Question[0].Name, q.Question[0].Qtype
		hdr := dns.RR_Header{Name: name, Class: dns.ClassINET, Ttl: 300}
		if qtype == dns.TypeA {
			hdr.Rrtype = dns.TypeA
			r.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4(93, 184, 216, 34)}}
		} else {
			r.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60}, Ns: "ns.example.test.", Mbox: "h.example.test.", Minttl: 5}}
		}
		_ = w.WriteMsg(r)
	})
	srv := &dns.Server{PacketConn: pc, Handler: h}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return fmt.Sprintf("udp://%s", pc.LocalAddr())
}

func writeListCue(t *testing.T, dir, file string) string {
	t.Helper()
	src := fmt.Sprintf(`listen: ["[::1]:0"]
dns64: {
	lists: {"direct": {file: %q}}
	rules: [{lists: ["direct"], prefix: "2001:db8:a::/96"}]
}
`, file)
	path := filepath.Join(dir, "dns64.cue")
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// runListFile starts dns64 and returns as soon as startup fails. A start that reaches
// the listeners is cancelled so a missed refusal cannot hang the test.
func runListFile(t *testing.T, cfg string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var stdout, stderr bytes.Buffer
	code := run(ctx, []string{"--config", cfg, "--upstream", "udp://[::1]:9"}, &stdout, &stderr)
	return code, stderr.String() + stdout.String()
}

func TestListFileStartupErrors(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		dir := t.TempDir()
		cfg := writeListCue(t, dir, "missing.txt")
		code, out := runListFile(t, cfg)
		want := filepath.Join(dir, "missing.txt")
		if code == 0 || strings.Contains(out, "msg=started") || !strings.Contains(out, "dns64.lists.direct") || !strings.Contains(out, want) {
			t.Fatalf("code=%d out=%s", code, out)
		}
	})
	t.Run("bad line", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "bad.txt"), []byte("example.test\nnot-a-domain\n!!!\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg := writeListCue(t, dir, "bad.txt")
		code, out := runListFile(t, cfg)
		if code == 0 || strings.Contains(out, "msg=started") || !strings.Contains(out, "dns64.lists.direct") || !strings.Contains(out, filepath.Join(dir, "bad.txt")) || !strings.Contains(out, "not domains") {
			t.Fatalf("code=%d out=%s", code, out)
		}
	})
	t.Run("over cap", func(t *testing.T) {
		dir := t.TempDir()
		big := filepath.Join(dir, "big.txt")
		f, err := os.Create(big)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(int64(dns64.MaxListBody) + 1); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		cfg := writeListCue(t, dir, "big.txt")
		code, out := runListFile(t, cfg)
		if code == 0 || strings.Contains(out, "msg=started") || !strings.Contains(out, "dns64.lists.direct") || !strings.Contains(out, big) || !strings.Contains(out, "exceeds") {
			t.Fatalf("code=%d out=%s", code, out)
		}
	})
}

func wantListPrefix(t *testing.T, r *apiRun, token, name, prefix string) {
	t.Helper()
	got := aaaaOf(t, r, token, name+".")
	if !netip.MustParsePrefix(prefix).Contains(got) {
		t.Errorf("%s AAAA = %s, want inside %s", name, got, prefix)
	}
}

func listEntries(t *testing.T, r *apiRun, token, name string) string {
	t.Helper()
	code, body := r.getBody(t, "/v1/lists/"+name, token)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/lists/%s: %d %s", name, code, body)
	}
	return body
}

func TestListFileSeedsAnswersAndReloads(t *testing.T) {
	dir := t.TempDir()
	files := apitest.Write(t, dir)
	seedBody := "example.test\nfull:exact.example.test\n"
	if err := os.WriteFile(filepath.Join(dir, "seed.txt"), []byte(seedBody), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "dns64.cue")
	src := fmt.Sprintf(`listen: ["[::1]:0"]
upstreams: [{address: "::1", port: 9}]
dns64: {
	prefix: "2001:db8:64::/96"
	lists: {"direct": {file: "seed.txt"}}
	rules: [
		{lists: ["direct"], prefix: "2001:db8:a::/96"},
		{lists: ["open"], prefix: "2001:db8:b::/96"},
	]
}
api: {tls_cert: %q, tls_key: %q, jwt_key: %q}
`, files.TLSCert, files.TLSKey, files.JWTKey)
	if err := os.WriteFile(cfg, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	up := v4AnyUpstream(t)
	token := issueToken(t, "--config", cfg)

	r := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0", "--upstream", up, "--cache-mb", "0")
	if !strings.Contains(r.started, `msg="list seeded"`) || !strings.Contains(r.started, "name=direct") || !strings.Contains(r.started, "domains=1") || !strings.Contains(r.started, "exact=1") {
		t.Errorf("log lacks the seed line: %s", r.started)
	}
	wantListPrefix(t, r, token, "example.test", listFileDirect)
	wantListPrefix(t, r, token, "sub.example.test", listFileDirect)
	wantListPrefix(t, r, token, "outside.test", listFileGlobal)
	if body := listEntries(t, r, token, "direct"); !strings.Contains(body, `"entries":["example.test","full:exact.example.test"]`) {
		t.Fatalf("seeded entries: %s", body)
	}
	if body := listEntries(t, r, token, "open"); !strings.Contains(body, `"domains":0`) || !strings.Contains(body, `"loaded_at":null`) || !strings.Contains(body, `"entries":[]`) {
		t.Fatalf("list with no file: %s", body)
	}

	code, body := r.put(t, "/v1/lists/direct", token, "outside.test\n")
	if code != http.StatusOK {
		t.Fatalf("PUT: %d %s", code, body)
	}
	wantListPrefix(t, r, token, "example.test", listFileGlobal)
	wantListPrefix(t, r, token, "outside.test", listFileDirect)
	if body = listEntries(t, r, token, "direct"); !strings.Contains(body, `"entries":["outside.test"]`) {
		t.Fatalf("after PUT: %s", body)
	}

	code, body = r.post(t, "/v1/lists/direct/domains", token, "extra.test\n")
	if code != http.StatusOK || !strings.Contains(body, `"added":1`) {
		t.Fatalf("POST: %d %s", code, body)
	}
	wantListPrefix(t, r, token, "extra.test", listFileDirect)
	code, body = r.del(t, "/v1/lists/direct/domains/outside.test", token)
	if code != http.StatusOK {
		t.Fatalf("DELETE entry: %d %s", code, body)
	}
	wantListPrefix(t, r, token, "outside.test", listFileGlobal)
	wantListPrefix(t, r, token, "extra.test", listFileDirect)

	code, body = r.del(t, "/v1/lists/direct", token)
	if code != http.StatusOK || !strings.Contains(body, `"domains":0`) {
		t.Fatalf("DELETE list: %d %s", code, body)
	}
	wantListPrefix(t, r, token, "extra.test", listFileGlobal)

	code, body = r.post(t, "/v1/lists/open/domains", token, "open.test\n")
	if code != http.StatusOK || !strings.Contains(body, `"added":1`) {
		t.Fatalf("POST open: %d %s", code, body)
	}
	wantListPrefix(t, r, token, "open.test", listFileOpen)
	r.stop()

	r2 := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0", "--upstream", up, "--cache-mb", "0")
	wantListPrefix(t, r2, token, "example.test", listFileDirect)
	wantListPrefix(t, r2, token, "extra.test", listFileGlobal)
	wantListPrefix(t, r2, token, "open.test", listFileGlobal)
	if body = listEntries(t, r2, token, "direct"); !strings.Contains(body, `"entries":["example.test","full:exact.example.test"]`) {
		t.Fatalf("after restart direct: %s", body)
	}
	if body = listEntries(t, r2, token, "open"); !strings.Contains(body, `"loaded_at":null`) {
		t.Fatalf("after restart open: %s", body)
	}
	got, err := os.ReadFile(filepath.Join(dir, "seed.txt"))
	if err != nil || string(got) != seedBody {
		t.Fatalf("seed file = %q, err %v", got, err)
	}
}
