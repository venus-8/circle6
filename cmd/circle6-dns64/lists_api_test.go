package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/api/apitest"
)

func (r *apiRun) del(t *testing.T, path, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodDelete, r.base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := apitest.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, strings.TrimSpace(string(b))
}

// aaaaOf asks the first listener for name AAAA and returns the answer address.
func aaaaOf(t *testing.T, r *apiRun, token, name string) netip.Addr {
	t.Helper()
	st := getJSON(t, r, "/v1/status", token)
	addr := st["listeners"].([]any)[0].(map[string]any)["address"].(string)
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypeAAAA)
	m.RecursionDesired = true
	resp, _, err := (&dns.Client{Net: "udp6", Timeout: 3 * time.Second}).Exchange(m, addr)
	if err != nil {
		t.Fatal(err)
	}
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.AAAA); ok {
			ip, _ := netip.AddrFromSlice(a.AAAA)
			return ip
		}
	}
	t.Fatalf("no AAAA for %s: %v", name, resp)
	return netip.Addr{}
}

// The lists route goes through the real wiring of serve: --api-listen on, a rule that names a list.
func TestListsRouteIsServed(t *testing.T) {
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files, `dns64: {prefix: "2001:db8:64::/96", rules: [{lists: ["ru-direct"], prefix: "2001:db8:a::/96", ignore_native: true}]}`)
	token := issueToken(t, "--config", cfg)
	r := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0", "--upstream", fakeUpstream(t))

	info := getJSON(t, r, "/v1/info", token)
	var names []string
	for _, e := range info["endpoints"].([]any) {
		names = append(names, e.(string))
	}
	if !strings.Contains(","+strings.Join(names, ",")+",", ",lists,") {
		t.Fatalf("endpoints %v lack lists", names)
	}

	if got := aaaaOf(t, r, token, "yandex.ru."); !netip.MustParsePrefix("2001:db8:64::/96").Contains(got) {
		t.Errorf("before the load yandex.ru AAAA = %s, want the global prefix", got)
	}

	code, body := r.put(t, "/v1/lists/ru-direct", token, "yandex.ru\nfull:exact.example.ru\n1.2.3.4\n")
	if code != http.StatusOK {
		t.Fatalf("PUT: %d %s", code, body)
	}
	var loaded struct {
		Domains int            `json:"domains"`
		Exact   int            `json:"exact"`
		Skipped map[string]int `json:"skipped"`
	}
	if err := json.Unmarshal([]byte(body), &loaded); err != nil {
		t.Fatal(err)
	}
	if loaded.Domains != 1 || loaded.Exact != 1 || loaded.Skipped["ip"] != 1 {
		t.Errorf("PUT body = %s", body)
	}

	list := getJSON(t, r, "/v1/lists", token)["lists"].([]any)
	if len(list) != 1 {
		t.Fatalf("GET /v1/lists = %v", list)
	}
	if it := list[0].(map[string]any); it["name"] != "ru-direct" || it["domains"] != float64(1) || it["loaded_at"] == nil {
		t.Errorf("GET /v1/lists item = %v", it)
	}

	if got := aaaaOf(t, r, token, "yandex.ru."); !netip.MustParsePrefix("2001:db8:a::/96").Contains(got) {
		t.Errorf("after the load yandex.ru AAAA = %s, want the rule prefix", got)
	}

	code, body = r.del(t, "/v1/lists/ru-direct", token)
	if code != http.StatusOK {
		t.Fatalf("DELETE: %d %s", code, body)
	}
	var cleared struct {
		Domains int `json:"domains"`
	}
	if err := json.Unmarshal([]byte(body), &cleared); err != nil || cleared.Domains != 0 {
		t.Errorf("DELETE body = %s (%v)", body, err)
	}
}
