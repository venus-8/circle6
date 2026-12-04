package main

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/venus-8/circle6/internal/api/apitest"
	"github.com/venus-8/circle6/internal/dns64"
)

func (r *apiRun) post(t *testing.T, path, token, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, r.base+path, strings.NewReader(body))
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

func TestListControlDomains(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	lists := dns64.NewLists([]string{"ru-direct"})
	c := listControl(lists, log)

	if e := c.Entries("ru-direct"); e.LoadedAt != nil || e.Entries == nil || len(e.Entries) != 0 {
		t.Errorf("unloaded Entries = %+v", e)
	}
	added, lerr := c.Add("ru-direct", []byte("yandex.ru\nfull:Mail.ru\n1.1.1.1\n"))
	if lerr != nil || added.Added != 2 || added.Domains != 1 || added.Exact != 1 || added.Skipped["ip"] != 1 || added.LoadedAt.IsZero() {
		t.Fatalf("Add = %+v %v", added, lerr)
	}
	if !strings.Contains(logs.String(), `msg="list domains added" name=ru-direct added=2 skipped=1`) {
		t.Errorf("log lacks the added line: %s", logs.String())
	}
	if e := c.Entries("ru-direct"); e.LoadedAt == nil || strings.Join(e.Entries, ",") != "full:mail.ru,yandex.ru" {
		t.Errorf("Entries = %+v", e)
	}
	if _, lerr = c.Add("ru-direct", []byte("# nothing\n1.1.1.1\n")); lerr == nil || lerr.Status != http.StatusUnprocessableEntity || lerr.Skipped["ip"] != 1 {
		t.Errorf("Add without a domain = %+v", lerr)
	}
	if _, lerr = c.Add("nope", []byte("a.ru\n")); lerr == nil || lerr.Status != http.StatusNotFound {
		t.Errorf("Add unknown = %+v", lerr)
	}
	for _, bad := range []string{"", "1.1.1.1", "a.ru\nb.ru", "com"} {
		if _, lerr = c.Remove("ru-direct", bad); lerr == nil || lerr.Status != http.StatusBadRequest || lerr.Msg != "bad entry" {
			t.Errorf("Remove(%q) = %+v", bad, lerr)
		}
	}
	if _, lerr = c.Remove("ru-direct", "other.ru"); lerr == nil || lerr.Status != http.StatusNotFound || lerr.Msg != "not in list" {
		t.Errorf("Remove missing = %+v", lerr)
	}
	it, lerr := c.Remove("ru-direct", "FULL:mail.ru")
	if lerr != nil || it.Exact != 0 || it.Domains != 1 || it.LoadedAt == nil {
		t.Fatalf("Remove = %+v %v", it, lerr)
	}
	if !strings.Contains(logs.String(), `msg="list domain removed" name=ru-direct entry=FULL:mail.ru`) {
		t.Errorf("log lacks the removed line: %s", logs.String())
	}
	if _, lerr = c.Remove("ru-direct", "yandex.ru"); lerr != nil {
		t.Fatal(lerr)
	}
	if _, lerr = c.Remove("ru-direct", "yandex.ru"); lerr == nil || lerr.Status != http.StatusNotFound {
		t.Errorf("Remove again = %+v", lerr)
	}
	if e := c.Entries("ru-direct"); e.LoadedAt == nil || len(e.Entries) != 0 {
		t.Errorf("emptied list = %+v", e)
	}
}

// GET, POST .../domains and DELETE .../domains/<entry> go through the real wiring of serve and change what
// the resolver answers.
func TestListsDomainsRoutesAreServed(t *testing.T) {
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files, `dns64: {prefix: "2001:db8:64::/96", rules: [{lists: ["ru-direct"], prefix: "2001:db8:a::/96", ignore_native: true}]}`)
	token := issueToken(t, "--config", cfg)
	r := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0", "--upstream", fakeUpstream(t))

	code, body := r.getBody(t, "/v1/lists/ru-direct", token)
	if code != http.StatusOK || !strings.Contains(body, `"entries":[]`) {
		t.Fatalf("GET unloaded: %d %s", code, body)
	}
	code, body = r.post(t, "/v1/lists/ru-direct/domains", token, "YANDEX.ru\nfull:Exact.Example.ru\nyandex.ru\n1.2.3.4\n")
	if code != http.StatusOK || !strings.Contains(body, `"added":2`) {
		t.Fatalf("POST: %d %s", code, body)
	}
	if got := aaaaOf(t, r, token, "yandex.ru."); !netip.MustParsePrefix("2001:db8:a::/96").Contains(got) {
		t.Errorf("after POST yandex.ru AAAA = %s, want the rule prefix", got)
	}
	code, body = r.getBody(t, "/v1/lists/ru-direct", token)
	if code != http.StatusOK || !strings.Contains(body, `"entries":["full:exact.example.ru","yandex.ru"]`) {
		t.Fatalf("GET: %d %s", code, body)
	}
	code, body = r.del(t, "/v1/lists/ru-direct/domains/yandex.ru", token)
	if code != http.StatusOK || !strings.Contains(body, `"domains":0`) || !strings.Contains(body, `"exact":1`) {
		t.Fatalf("DELETE entry: %d %s", code, body)
	}
	if got := aaaaOf(t, r, token, "yandex.ru."); !netip.MustParsePrefix("2001:db8:64::/96").Contains(got) {
		t.Errorf("after DELETE yandex.ru AAAA = %s, want the global prefix", got)
	}
	if code, body = r.del(t, "/v1/lists/ru-direct/domains/full:exact.example.ru", token); code != http.StatusOK {
		t.Fatalf("DELETE last entry: %d %s", code, body)
	}
	if code, body = r.del(t, "/v1/lists/ru-direct/domains/full:exact.example.ru", token); code != http.StatusNotFound {
		t.Fatalf("DELETE again: %d %s", code, body)
	}
	code, body = r.getBody(t, "/v1/lists/ru-direct", token)
	if code != http.StatusOK || !strings.Contains(body, `"entries":[]`) || strings.Contains(body, `"loaded_at":null`) {
		t.Fatalf("GET after emptying: %d %s", code, body)
	}
}
