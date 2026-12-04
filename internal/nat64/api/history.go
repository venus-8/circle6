package api

import (
	"net/http"
	"strconv"
)

// Bounds of the /v1/history minutes query. The same window length as /v1/top
// (TopMinutes in internal/nat64/stats). This package does not import that ring, so the
// number is repeated here.
const (
	DefaultHistoryMinutes = 60
	MaxHistoryMinutes     = 60
)

// History serves fn(minutes) as the body of GET /v1/history. minutes is 1..60, default 60;
// anything else is 400. Register it behind WhenMetrics: metrics off answers 409 before this
// handler sees the query, including an illegal minutes value. Only nat64 does.
func History(fn func(minutes int) any) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		minutes, ok := intParam(q.Get("minutes"), q.Has("minutes"), DefaultHistoryMinutes, MaxHistoryMinutes)
		if !ok {
			writeError(w, http.StatusBadRequest, "minutes must be an integer in 1.."+strconv.Itoa(MaxHistoryMinutes))
			return
		}
		writeJSON(w, http.StatusOK, fn(minutes))
	})
}
