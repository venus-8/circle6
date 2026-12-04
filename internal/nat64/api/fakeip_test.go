package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeIPStub is the mapping table the handler talks to. The nat64 package
// tests the real table; this one only records what the handler forwarded.
type fakeIPStub struct {
	getCode int
	getBody any
	getErr  string
	putCode int
	putBody any
	putErr  string
	delCode int
	delErr  string

	puts    int
	lastTTL int
	dels    []string
}

func (s *fakeIPStub) FakeIPGet() (int, any, string) {
	if s.getCode == 0 {
		s.getCode = http.StatusOK
	}
	return s.getCode, s.getBody, s.getErr
}

func (s *fakeIPStub) FakeIPPut(fake, real string, ttlS int) (int, any, string) {
	s.puts++
	s.lastTTL = ttlS
	s.dels = append(s.dels, "put "+fake+" "+real)
	if s.putCode == 0 {
		s.putCode = http.StatusOK
	}
	body := s.putBody
	if body == nil && s.putCode < 400 {
		body = map[string]any{"fake": fake, "real": real, "expires_in_s": ttlS}
	}
	return s.putCode, body, s.putErr
}

func (s *fakeIPStub) FakeIPDelete(fake string) (int, any, string) {
	s.dels = append(s.dels, fake)
	if s.delCode == 0 {
		s.delCode = http.StatusNoContent
	}
	return s.delCode, nil, s.delErr
}

func callFake(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestFakeIPMethods(t *testing.T) {
	stub := &fakeIPStub{}
	f := newFixture(t)
	f.srv.Handle(FakeIPName, FakeIP(stub))
	auth := "Bearer " + f.token(t)

	for _, m := range []string{http.MethodPost, http.MethodPatch} {
		resp, body := f.get(t, m, "/v1/fakeip", auth)
		if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET, PUT, DELETE" {
			t.Errorf("%s /v1/fakeip: %d allow=%q body=%q", m, resp.StatusCode, resp.Header.Get("Allow"), body)
		}
	}
	for _, p := range []string{"/v1/fakeip/2001:db8:f::1", "/v1/fakeip/"} {
		resp, body := f.get(t, http.MethodGet, p, auth)
		if p == "/v1/fakeip/" {
			if resp.StatusCode != http.StatusOK {
				t.Errorf("GET %s: %d %q", p, resp.StatusCode, body)
			}
			continue
		}
		if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET, PUT, DELETE" {
			t.Errorf("GET %s: %d allow=%q body=%q", p, resp.StatusCode, resp.Header.Get("Allow"), body)
		}
	}
	resp, body := f.get(t, http.MethodPut, "/v1/fakeip/2001:db8:f::1", auth)
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET, PUT, DELETE" {
		t.Errorf("PUT subpath: %d allow=%q body=%q", resp.StatusCode, resp.Header.Get("Allow"), body)
	}
	resp, body = f.get(t, http.MethodDelete, "/v1/fakeip", auth)
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET, PUT, DELETE" {
		t.Errorf("DELETE collection: %d allow=%q body=%q", resp.StatusCode, resp.Header.Get("Allow"), body)
	}
	resp, body = f.get(t, http.MethodDelete, "/v1/fakeip/%5B2001:db8:f::1%5D", auth)
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("DELETE brackets: %d %q", resp.StatusCode, body)
	}
	if len(stub.dels) != 1 || stub.dels[0] != "2001:db8:f::1" {
		t.Fatalf("deleted %#v", stub.dels)
	}

	// Unregistered route is 404, including DELETE, and a longer info path stays 404.
	bare := newFixture(t)
	auth = "Bearer " + bare.token(t)
	for _, c := range []struct{ m, p string }{
		{http.MethodGet, "/v1/fakeip"},
		{http.MethodPut, "/v1/fakeip"},
		{http.MethodDelete, "/v1/fakeip"},
		{http.MethodDelete, "/v1/fakeip/2001:db8:f::1"},
		{http.MethodGet, "/v1/info/x"},
	} {
		resp, body = bare.get(t, c.m, c.p, auth)
		if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), `"not found"`) {
			t.Errorf("%s %s: %d %q", c.m, c.p, resp.StatusCode, body)
		}
	}
	if resp, _ := f.get(t, http.MethodGet, "/v1/fakeip", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no token: %d", resp.StatusCode)
	}
}

func TestFakeIPBody(t *testing.T) {
	stub := &fakeIPStub{}
	h := FakeIP(stub)
	valid := `{"fake":"2001:db8:f::1","real":"2001:db8:2::1","ttl_s":30}`
	for _, tc := range []struct {
		name, body, msg string
		calls           int
	}{
		{"array", `[1]`, "body must be one JSON object", 0},
		{"two objects", valid + valid, "body must be one JSON object", 0},
		{"empty", ``, "body must be one JSON object", 0},
		{"null", `null`, "body must be one JSON object", 0},
		{"too big", strings.Repeat("x", maxFakeIPBody+1), "body is larger than 4 KiB", 0},
		{"fake type", `{"fake":1,"real":"2001:db8:2::1","ttl_s":1}`, "fake is not an IPv6 address", 0},
		{"real type", `{"fake":"2001:db8:f::1","real":1,"ttl_s":1}`, "real is not a global unicast IPv6 address", 0},
		{"ttl type", `{"fake":"2001:db8:f::1","real":"2001:db8:2::1","ttl_s":"1"}`, "ttl_s must be positive", 0},
		{"ttl fraction", `{"fake":"2001:db8:f::1","real":"2001:db8:2::1","ttl_s":1.5}`, "ttl_s must be positive", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := stub.puts
			rec := callFake(h, http.MethodPut, "/v1/fakeip", tc.body)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.msg) {
				t.Fatalf("%d %q, want 400 %q", rec.Code, rec.Body.String(), tc.msg)
			}
			if stub.puts-before != tc.calls {
				t.Fatalf("backend calls %d, want %d", stub.puts-before, tc.calls)
			}
		})
	}
	rec := callFake(h, http.MethodPut, "/v1/fakeip", `{"fake":"2001:db8:f::1","real":"2001:db8:2::1"}`)
	if rec.Code != http.StatusOK || stub.lastTTL != 0 {
		t.Fatalf("missing ttl_s: %d ttl=%d %s", rec.Code, stub.lastTTL, rec.Body.String())
	}
	rec = callFake(h, http.MethodPut, "/v1/fakeip", `{"fake":"2001:db8:f::1","real":"2001:db8:2::1","ttl_s":30,"extra":true}`)
	if rec.Code != http.StatusOK || stub.lastTTL != 30 {
		t.Fatalf("unknown field: %d ttl=%d %s", rec.Code, stub.lastTTL, rec.Body.String())
	}
	if rec.Header().Get("Content-Type") != "application/json" || !strings.HasSuffix(rec.Body.String(), "\n") {
		t.Fatalf("response %q type %q", rec.Body.String(), rec.Header().Get("Content-Type"))
	}
}

func TestFakeIPHandlerCodes(t *testing.T) {
	off := &fakeIPStub{getCode: http.StatusNotFound, getErr: "not found", putCode: http.StatusNotFound, putErr: "not found", delCode: http.StatusNotFound, delErr: "not found"}
	for _, c := range []struct {
		m, p string
	}{
		{http.MethodGet, "/v1/fakeip"},
		{http.MethodPut, "/v1/fakeip"},
		{http.MethodDelete, "/v1/fakeip/2001:db8:f::1"},
	} {
		body := ""
		if c.m == http.MethodPut {
			body = `{"fake":"2001:db8:f::1","real":"2001:db8:2::1","ttl_s":30}`
		}
		rec := callFake(FakeIP(off), c.m, c.p, body)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"not found"`) {
			t.Errorf("off %s: %d %q", c.m, rec.Code, rec.Body.String())
		}
	}
	if rec := callFake(FakeIP(nil), http.MethodGet, "/v1/fakeip", ""); rec.Code != http.StatusNotFound {
		t.Errorf("nil backend: %d", rec.Code)
	}

	full := &fakeIPStub{putCode: http.StatusConflict, putErr: "fakeip table full"}
	rec := callFake(FakeIP(full), http.MethodPut, "/v1/fakeip", `{"fake":"2001:db8:f::2","real":"2001:db8:2::1","ttl_s":30}`)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "fakeip table full") {
		t.Fatalf("full: %d %q", rec.Code, rec.Body.String())
	}

	ok := &fakeIPStub{}
	rec = callFake(FakeIP(ok), http.MethodPut, "/v1/fakeip", `{"fake":"2001:db8:f::1","real":"2001:db8:2::1","ttl_s":30}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"fake":"2001:db8:f::1"`) {
		t.Fatalf("put: %d %q", rec.Code, rec.Body.String())
	}
	ok.delCode = http.StatusNoContent
	rec = callFake(FakeIP(ok), http.MethodDelete, "/v1/fakeip/2001:db8:f::1", "")
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("delete: %d %q", rec.Code, rec.Body.String())
	}
	ok.delCode = http.StatusNotFound
	ok.delErr = "not found"
	rec = callFake(FakeIP(ok), http.MethodDelete, "/v1/fakeip/2001:db8:f::1", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("delete again: %d %q", rec.Code, rec.Body.String())
	}
}
