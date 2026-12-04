package api

import (
	"net/http"
	"strconv"
)

// Bounds of the /v1/top query parameters.
const (
	DefaultTopMinutes = 10
	MaxTopMinutes     = 60
	DefaultTopN       = 10
	MaxTopN           = 100
)

// TopItem is one key of a top.
type TopItem struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
}

// TopList is one top of /v1/top.
type TopList struct {
	Name  string    `json:"name"`
	Items []TopItem `json:"items"`
	Other int64     `json:"other"`
	Total int64     `json:"total"`
}

// Top serves {"minutes":M,"tops":[...]} from fn(minutes, n), tops in the order fn returns. Query
// parameters minutes (1..60, default 10) and n (1..100, default 10); anything else is a 400. Register
// it with Server.Handle("top", ...); circle6-nat64 does.
func Top(fn func(minutes, n int) []TopList) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		minutes, ok := intParam(q.Get("minutes"), q.Has("minutes"), DefaultTopMinutes, MaxTopMinutes)
		if !ok {
			writeError(w, http.StatusBadRequest, "minutes must be an integer in 1.."+strconv.Itoa(MaxTopMinutes))
			return
		}
		n, ok := intParam(q.Get("n"), q.Has("n"), DefaultTopN, MaxTopN)
		if !ok {
			writeError(w, http.StatusBadRequest, "n must be an integer in 1.."+strconv.Itoa(MaxTopN))
			return
		}
		tops := fn(minutes, n)
		for i := range tops {
			if tops[i].Items == nil {
				tops[i].Items = []TopItem{}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"minutes": minutes, "tops": tops})
	})
}

// intParam parses an integer in 1..maxV; an absent parameter is def, anything else is !ok.
func intParam(v string, present bool, def, maxV int) (int, bool) {
	if !present {
		return def, true
	}
	i, err := strconv.Atoi(v)
	if err != nil || i < 1 || i > maxV {
		return 0, false
	}
	return i, true
}
