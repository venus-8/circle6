package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
)

const (
	// FakeIPName is the translate-mode route /v1/fakeip. Registered only while
	// nat64.fakeip is set; otherwise ServeHTTP answers 404.
	FakeIPName = "fakeip"

	maxFakeIPBody = 4 << 10
)

// FakeIPBackend is the mapping table. Codes are 200, 204, 400, 404 and 409.
// The datapath package implements it; this package does not import that package.
type FakeIPBackend interface {
	FakeIPGet() (code int, body any, errMsg string)
	FakeIPPut(fake, real string, ttlS int) (code int, body any, errMsg string)
	FakeIPDelete(fake string) (code int, body any, errMsg string)
}

// FakeIP serves GET and PUT /v1/fakeip and DELETE /v1/fakeip/<fake>. A nil
// backend is 404. GET and PUT on a subpath, and DELETE on the collection, are
// 405 with Allow GET, PUT, DELETE.
func FakeIP(b FakeIPBackend) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b == nil {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, prefix+FakeIPName)
		switch {
		case r.Method == http.MethodGet && (rest == "" || rest == "/"):
			code, payload, msg := b.FakeIPGet()
			writeFakeResult(w, code, payload, msg)
		case r.Method == http.MethodPut && (rest == "" || rest == "/"):
			fake, real, ttl, err := decodeFakeIPPut(r.Body)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			code, payload, msg := b.FakeIPPut(fake, real, ttl)
			writeFakeResult(w, code, payload, msg)
		case r.Method == http.MethodDelete && strings.HasPrefix(rest, "/") && rest != "/":
			addr := strings.TrimPrefix(rest, "/")
			if un, err := url.PathUnescape(addr); err == nil {
				addr = un
			}
			if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") && len(addr) >= 2 {
				addr = addr[1 : len(addr)-1]
			}
			if addr == "" || strings.Contains(addr, "/") {
				writeError(w, http.StatusNotFound, "not found")
				return
			}
			code, payload, msg := b.FakeIPDelete(addr)
			writeFakeResult(w, code, payload, msg)
		default:
			w.Header().Set("Allow", "GET, PUT, DELETE")
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	})
}

func writeFakeResult(w http.ResponseWriter, code int, body any, errMsg string) {
	if code == http.StatusNoContent {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if code >= 400 {
		writeError(w, code, errMsg)
		return
	}
	writeJSON(w, code, body)
}

func decodeFakeIPPut(body io.Reader) (fake, real string, ttl int, err error) {
	b, err := io.ReadAll(io.LimitReader(body, maxFakeIPBody+1))
	if err != nil {
		return "", "", 0, errors.New("body must be one JSON object")
	}
	if len(b) > maxFakeIPBody {
		return "", "", 0, errors.New("body is larger than 4 KiB")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var raw map[string]any
	if err := dec.Decode(&raw); err != nil || raw == nil {
		return "", "", 0, errors.New("body must be one JSON object")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return "", "", 0, errors.New("body must be one JSON object")
	}
	fake, ok := raw["fake"].(string)
	if !ok {
		return "", "", 0, errors.New("fake is not an IPv6 address")
	}
	real, ok = raw["real"].(string)
	if !ok {
		return "", "", 0, errors.New("real is not a global unicast IPv6 address")
	}
	if v, exists := raw["ttl_s"]; exists {
		n, ok := v.(json.Number)
		if !ok {
			return "", "", 0, errors.New("ttl_s must be positive")
		}
		i, err := n.Int64()
		if err != nil || i > int64(math.MaxInt) || i < int64(math.MinInt) {
			return "", "", 0, errors.New("ttl_s must be positive")
		}
		ttl = int(i)
	}
	return fake, real, ttl, nil
}
