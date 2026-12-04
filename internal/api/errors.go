package api

import "net/http"

// ErrorsMinutes is the window GET /v1/errors always reports. stats.ErrorMinutes is the same value.
const ErrorsMinutes = 5

// UpstreamError is one upstream in /v1/errors.
type UpstreamError struct {
	Upstream string `json:"upstream"`
	Errors   int64  `json:"errors"`
}

// ErrorType is one failure kind in /v1/errors.
type ErrorType struct {
	Type  string `json:"type"`
	Count int64  `json:"count"`
}

// ErrorDomains is the client-outcome top of /v1/errors.
type ErrorDomains struct {
	Items []TopItem `json:"items"`
	Other int64     `json:"other"`
	Total int64     `json:"total"`
}

// ErrorsReport is the body of /v1/errors. Arrays are never null.
// AttemptsTotal is failed attempts since start, always present (including 0).
// Upstreams, Types and Domains stay the ErrorsMinutes window.
type ErrorsReport struct {
	Minutes        int             `json:"minutes"`
	Upstreams      []UpstreamError `json:"upstreams"`
	Types          []ErrorType     `json:"types"`
	Domains        ErrorDomains    `json:"domains"`
	UpstreamsOther int64           `json:"upstreams_other"`
	AttemptsTotal  int64           `json:"attempts_total"`
}

// Errors serves fn() as /v1/errors. minutes is always ErrorsMinutes; query parameters are ignored.
// Register it with Server.Handle("errors", ...); dns64 does.
func Errors(fn func() ErrorsReport) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body := fn()
		body.Minutes = ErrorsMinutes
		if body.Upstreams == nil {
			body.Upstreams = []UpstreamError{}
		}
		if body.Types == nil {
			body.Types = []ErrorType{}
		}
		if body.Domains.Items == nil {
			body.Domains.Items = []TopItem{}
		}
		writeJSON(w, http.StatusOK, body)
	})
}
