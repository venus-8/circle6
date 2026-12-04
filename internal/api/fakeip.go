package api

import "net/http"

// FakeIPName is GET /v1/fakeip (#233). The route is registered only while dns64.fakeip is configured;
// while it is off the path is 404.
const FakeIPName = "fakeip"

// FakeIPEntry is one live fake/real row. ExpiresInS is whole seconds until the row expires.
type FakeIPEntry struct {
	Fake       string `json:"fake"`
	Real       string `json:"real"`
	ExpiresInS int64  `json:"expires_in_s"`
}

// FakeIPReport is the body of GET /v1/fakeip. Entries is sorted by fake address and is never null.
type FakeIPReport struct {
	Prefix  string        `json:"prefix"`
	Count   int           `json:"count"`
	Entries []FakeIPEntry `json:"entries"`
}

// FakeIP serves GET /v1/fakeip. Register it with Server.Handle(FakeIPName, ...) only while the
// feature is on.
func FakeIP(report func() FakeIPReport) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		rep := report()
		if rep.Entries == nil {
			rep.Entries = []FakeIPEntry{}
		}
		writeJSON(w, http.StatusOK, rep)
	})
}
