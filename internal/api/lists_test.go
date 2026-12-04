package api

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

var listsT0 = time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)

// listsFake holds one list named "ru-direct" behind a ListControl.
type listsFake struct {
	loaded  bool
	domains int
	body    string
}

func (l *listsFake) item() ListItem {
	it := ListItem{Name: "ru-direct", Rules: []ListRule{{Listener: "[::1]:5300", Prefix: "2001:db8:a::/96"}}}
	if l.loaded {
		t := listsT0
		it.Domains, it.LoadedAt = l.domains, &t
	}
	return it
}

func (l *listsFake) control(max int64) ListControl {
	return ListControl{
		MaxBody: max,
		Has:     func(n string) bool { return n == "ru-direct" },
		List:    func() []ListItem { return []ListItem{l.item()} },
		Load: func(_ string, body []byte) (ListLoaded, *ListError) {
			switch string(body) {
			case "zero":
				return ListLoaded{}, &ListError{Status: 422, Msg: "no domains in the list", Skipped: map[string]int{"ip": 2}}
			case "many":
				return ListLoaded{}, &ListError{Status: 413, Msg: "too many domains"}
			}
			l.loaded, l.domains, l.body = true, strings.Count(string(body), "\n"), string(body)
			return ListLoaded{Name: "ru-direct", Domains: l.domains, Skipped: map[string]int{"tld": 1}, LoadedAt: listsT0}, nil
		},
		Clear: func(string) ListItem {
			l.loaded = false
			return l.item()
		},
		Entries: func(string) ListEntries {
			e := ListEntries{Name: "ru-direct", Entries: []string{"full:a.ru", "b.ru"}}
			if l.loaded {
				t := listsT0
				e.LoadedAt = &t
			}
			return e
		},
		Add: func(_ string, body []byte) (ListAdded, *ListError) {
			switch string(body) {
			case "zero":
				return ListAdded{}, &ListError{Status: 422, Msg: "no domains in the body", Skipped: map[string]int{"ip": 2}}
			case "many":
				return ListAdded{}, &ListError{Status: 413, Msg: "too many domains"}
			}
			l.loaded, l.body = true, string(body)
			return ListAdded{Name: "ru-direct", Domains: 1, Added: 1, Skipped: map[string]int{}, LoadedAt: listsT0}, nil
		},
		Remove: func(_, entry string) (ListItem, *ListError) {
			switch entry {
			case "bad":
				return ListItem{}, &ListError{Status: 400, Msg: "bad entry"}
			case "gone.ru":
				return ListItem{}, &ListError{Status: 404, Msg: "not in list"}
			}
			l.body = entry
			return l.item(), nil
		},
	}
}

func TestListsRouteShapes(t *testing.T) {
	f := newFixture(t)
	fake := &listsFake{}
	f.srv.Handle(ListsName, Lists(fake.control(1<<10)))

	resp, body := f.do(t, http.MethodGet, "/v1/lists", "")
	if resp.StatusCode != 200 || body != `{"lists":[{"name":"ru-direct","domains":0,"exact":0,"loaded_at":null,"rules":[{"listener":"[::1]:5300","prefix":"2001:db8:a::/96"}]}]}` {
		t.Fatalf("GET unloaded: %d %s", resp.StatusCode, body)
	}
	resp, body = f.do(t, http.MethodPut, "/v1/lists/ru-direct", "yandex.ru\nmail.ru\n")
	if resp.StatusCode != 200 || body != `{"name":"ru-direct","domains":2,"exact":0,"skipped":{"tld":1},"loaded_at":"2026-11-25T10:00:00Z"}` {
		t.Fatalf("PUT: %d %s", resp.StatusCode, body)
	}
	if fake.body != "yandex.ru\nmail.ru\n" {
		t.Errorf("body reached Load as %q", fake.body)
	}
	resp, body = f.do(t, http.MethodGet, "/v1/lists", "")
	if resp.StatusCode != 200 || !strings.Contains(body, `"domains":2,"exact":0,"loaded_at":"2026-11-25T10:00:00Z"`) {
		t.Fatalf("GET loaded: %d %s", resp.StatusCode, body)
	}
	resp, body = f.do(t, http.MethodDelete, "/v1/lists/ru-direct", "")
	if resp.StatusCode != 200 || body != `{"name":"ru-direct","domains":0,"exact":0,"loaded_at":null,"rules":[{"listener":"[::1]:5300","prefix":"2001:db8:a::/96"}]}` {
		t.Fatalf("DELETE: %d %s", resp.StatusCode, body)
	}
	if _, body = f.do(t, http.MethodGet, "/v1/info", ""); !strings.Contains(body, `"lists"`) {
		t.Errorf("info.endpoints lacks lists: %s", body)
	}
}

func TestListsRouteEmptyRegistry(t *testing.T) {
	f := newFixture(t)
	c := (&listsFake{}).control(1 << 10)
	c.List = func() []ListItem { return nil }
	f.srv.Handle(ListsName, Lists(c))
	if resp, body := f.do(t, http.MethodGet, "/v1/lists", ""); resp.StatusCode != 200 || body != `{"lists":[]}` {
		t.Errorf("GET: %d %s", resp.StatusCode, body)
	}
}

func TestListsRouteErrors(t *testing.T) {
	f := newFixture(t)
	f.srv.Handle(ListsName, Lists((&listsFake{}).control(16)))

	for _, tc := range []struct {
		method, path, body string
		code               int
		want               string
	}{
		{http.MethodPut, "/v1/lists/nope", "a.ru\n", 404, `{"error":"unknown list"}`},
		{http.MethodDelete, "/v1/lists/nope", "", 404, `{"error":"unknown list"}`},
		{http.MethodPut, "/v1/lists/ru-direct", strings.Repeat("a", 17), 413, `{"error":"body too large"}`},
		{http.MethodPut, "/v1/lists/ru-direct", "many", 413, `{"error":"too many domains"}`},
		{http.MethodPut, "/v1/lists/ru-direct", "zero", 422, `{"error":"no domains in the list","skipped":{"ip":2}}`},
		{http.MethodGet, "/v1/lists/a/b", "", 404, `{"error":"not found"}`},
		{http.MethodPut, "/v1/lists/", "x", 404, `{"error":"not found"}`},
		{http.MethodPut, "/v1/lists/a%2Fb", "x", 404, `{"error":"not found"}`},
		{http.MethodPost, "/v1/lists/ru-direct/other", "x", 404, `{"error":"not found"}`},
		{http.MethodDelete, "/v1/lists/ru-direct/domains/", "", 404, `{"error":"not found"}`},
		{http.MethodDelete, "/v1/lists/ru-direct/domains/a/b", "", 404, `{"error":"not found"}`},
		{http.MethodGet, "/v1/lists/nope", "", 404, `{"error":"unknown list"}`},
		{http.MethodPost, "/v1/lists/nope/domains", "a.ru\n", 404, `{"error":"unknown list"}`},
		{http.MethodDelete, "/v1/lists/nope/domains/a.ru", "", 404, `{"error":"unknown list"}`},
		{http.MethodPost, "/v1/lists/ru-direct/domains", strings.Repeat("a", 17), 413, `{"error":"body too large"}`},
		{http.MethodPost, "/v1/lists/ru-direct/domains", "many", 413, `{"error":"too many domains"}`},
		{http.MethodPost, "/v1/lists/ru-direct/domains", "zero", 422, `{"error":"no domains in the body","skipped":{"ip":2}}`},
		{http.MethodDelete, "/v1/lists/ru-direct/domains/bad", "", 400, `{"error":"bad entry"}`},
		{http.MethodDelete, "/v1/lists/ru-direct/domains/gone.ru", "", 404, `{"error":"not in list"}`},
	} {
		resp, body := f.do(t, tc.method, tc.path, tc.body)
		if resp.StatusCode != tc.code || body != tc.want {
			t.Errorf("%s %s: %d %s, want %d %s", tc.method, tc.path, resp.StatusCode, body, tc.code, tc.want)
		}
	}
	// A body exactly at the cap is read.
	if resp, body := f.do(t, http.MethodPut, "/v1/lists/ru-direct", strings.Repeat("a", 16)); resp.StatusCode != 200 {
		t.Errorf("body at the cap: %d %s", resp.StatusCode, body)
	}
}

func TestListsRouteMethodsAndAuth(t *testing.T) {
	f := newFixture(t)
	f.srv.Handle(ListsName, Lists((&listsFake{}).control(1<<10)))

	for _, tc := range []struct{ method, path, allow string }{
		{http.MethodPut, "/v1/lists", "GET"},
		{http.MethodDelete, "/v1/lists", "GET"},
		{http.MethodPost, "/v1/lists", "GET"},
		{http.MethodPost, "/v1/lists/ru-direct", "GET, PUT, DELETE"},
		{http.MethodPatch, "/v1/lists/ru-direct", "GET, PUT, DELETE"},
		{"GE", "/v1/lists/ru-direct", "GET, PUT, DELETE"},
		{http.MethodGet, "/v1/lists/ru-direct/domains", "POST"},
		{http.MethodPut, "/v1/lists/ru-direct/domains", "POST"},
		{http.MethodDelete, "/v1/lists/ru-direct/domains", "POST"},
		{http.MethodGet, "/v1/lists/ru-direct/domains/a.ru", "DELETE"},
		{http.MethodPost, "/v1/lists/ru-direct/domains/a.ru", "DELETE"},
		{http.MethodPut, "/v1/lists/ru-direct/domains/a.ru", "DELETE"},
	} {
		resp, body := f.do(t, tc.method, tc.path, "")
		if resp.StatusCode != 405 || resp.Header.Get("Allow") != tc.allow || body != `{"error":"method not allowed"}` {
			t.Errorf("%s %s: %d Allow=%q %s, want 405 Allow=%q", tc.method, tc.path, resp.StatusCode, resp.Header.Get("Allow"), body, tc.allow)
		}
	}
	// Other routes keep their methods: PUT on config is still 405 with Allow: GET.
	if resp, _ := f.do(t, http.MethodPut, "/v1/config", ""); resp.StatusCode != 405 || resp.Header.Get("Allow") != "GET" {
		t.Errorf("PUT /v1/config: %d Allow=%q", resp.StatusCode, resp.Header.Get("Allow"))
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/v1/lists"},
		{http.MethodPut, "/v1/lists/ru-direct"},
		{http.MethodDelete, "/v1/lists/ru-direct"},
		{http.MethodGet, "/v1/lists/ru-direct"},
		{http.MethodPost, "/v1/lists/ru-direct/domains"},
		{http.MethodDelete, "/v1/lists/ru-direct/domains/a.ru"},
	} {
		for _, authz := range []string{"", "Bearer nope"} {
			resp, _ := f.get(t, tc.method, tc.path, authz)
			if resp.StatusCode != 401 {
				t.Errorf("%s %s with %q: %d, want 401", tc.method, tc.path, authz, resp.StatusCode)
			}
		}
	}
}

func TestListsDomainsRouteShapes(t *testing.T) {
	f := newFixture(t)
	fake := &listsFake{}
	f.srv.Handle(ListsName, Lists(fake.control(1<<10)))

	resp, body := f.do(t, http.MethodGet, "/v1/lists/ru-direct", "")
	if resp.StatusCode != 200 || body != `{"name":"ru-direct","domains":0,"exact":0,"loaded_at":null,"entries":["full:a.ru","b.ru"]}` {
		t.Fatalf("GET: %d %s", resp.StatusCode, body)
	}
	resp, body = f.do(t, http.MethodPost, "/v1/lists/ru-direct/domains", "x.ru\n")
	if resp.StatusCode != 200 || body != `{"name":"ru-direct","domains":1,"exact":0,"added":1,"skipped":{},"loaded_at":"2026-11-25T10:00:00Z"}` {
		t.Fatalf("POST: %d %s", resp.StatusCode, body)
	}
	if fake.body != "x.ru\n" {
		t.Errorf("body reached Add as %q", fake.body)
	}
	resp, body = f.do(t, http.MethodDelete, "/v1/lists/ru-direct/domains/full:x.ru", "")
	if resp.StatusCode != 200 || !strings.HasPrefix(body, `{"name":"ru-direct","domains":0,"exact":0,"loaded_at":"2026-11-25T10:00:00Z","rules":[`) {
		t.Fatalf("DELETE entry: %d %s", resp.StatusCode, body)
	}
	if fake.body != "full:x.ru" {
		t.Errorf("entry reached Remove as %q", fake.body)
	}
	// An escaped colon reaches Remove decoded.
	if resp, _ = f.do(t, http.MethodDelete, "/v1/lists/ru-direct/domains/full%3Ay.ru", ""); resp.StatusCode != 200 || fake.body != "full:y.ru" {
		t.Errorf("escaped entry: %d %q", resp.StatusCode, fake.body)
	}
}
