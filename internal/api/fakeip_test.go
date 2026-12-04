package api

import (
	"net/http"
	"strings"
	"testing"
)

func TestFakeIPGet(t *testing.T) {
	f := newFixture(t)
	rep := FakeIPReport{Prefix: "2001:db8:f::/64", Count: 0}
	f.srv.Handle(FakeIPName, FakeIP(func() FakeIPReport { return rep }))

	resp, body := f.do(t, http.MethodGet, "/v1/fakeip", "")
	if resp.StatusCode != 200 || body != `{"prefix":"2001:db8:f::/64","count":0,"entries":[]}` {
		t.Fatalf("empty: %d %s", resp.StatusCode, body)
	}
	rep.Count = 1
	rep.Entries = []FakeIPEntry{{Fake: "2001:db8:f::1", Real: "2001:db8:1::1", ExpiresInS: 600}}
	resp, body = f.do(t, http.MethodGet, "/v1/fakeip", "")
	want := `{"prefix":"2001:db8:f::/64","count":1,"entries":[{"fake":"2001:db8:f::1","real":"2001:db8:1::1","expires_in_s":600}]}`
	if resp.StatusCode != 200 || body != want {
		t.Fatalf("GET: %d %s", resp.StatusCode, body)
	}
	resp, body = f.do(t, http.MethodPost, "/v1/fakeip", "")
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodGet {
		t.Fatalf("POST: %d Allow=%q body=%s", resp.StatusCode, resp.Header.Get("Allow"), body)
	}
	resp, info := f.do(t, http.MethodGet, "/v1/info", "")
	if resp.StatusCode != 200 || !strings.Contains(info, `"fakeip"`) {
		t.Fatalf("info: %d %s", resp.StatusCode, info)
	}
}

func TestFakeIPOffIs404(t *testing.T) {
	f := newFixture(t)
	resp, body := f.do(t, http.MethodGet, "/v1/fakeip", "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET: %d %s", resp.StatusCode, body)
	}
	_, info := f.do(t, http.MethodGet, "/v1/info", "")
	if strings.Contains(info, `"fakeip"`) {
		t.Fatalf("info lists fakeip while the route is off: %s", info)
	}
}
