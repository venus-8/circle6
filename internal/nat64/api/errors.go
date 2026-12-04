package api

import "net/http"

// ErrorsMinutes is the window GET /v1/errors always reports. The failure ring's ErrorMinutes
// (internal/nat64/stats) is the same value. This package does not import that ring.
const ErrorsMinutes = 5

// ErrorType is one failure kind in /v1/errors.
type ErrorType struct {
	Type  string `json:"type"`
	Count int64  `json:"count"`
}

// ErrorDomains is a destination or client top of /v1/errors.
type ErrorDomains struct {
	Items []TopItem `json:"items"`
	Other int64     `json:"other"`
	Total int64     `json:"total"`
}

// FlowErrorsReport is the body of /v1/errors. Arrays are never null. FailedTotal is every
// failure since metrics were turned on, always present (including 0).
type FlowErrorsReport struct {
	Minutes      int          `json:"minutes"`
	Types        []ErrorType  `json:"types"`
	Destinations ErrorDomains `json:"destinations"`
	Clients      ErrorDomains `json:"clients"`
	FailedTotal  int64        `json:"failed_total"`
}

// FlowErrors serves fn() as /v1/errors. minutes is always ErrorsMinutes. Register it with
// Server.Handle("errors", ...) behind WhenMetrics.
func FlowErrors(fn func() FlowErrorsReport) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body := fn()
		body.Minutes = ErrorsMinutes
		if body.Types == nil {
			body.Types = []ErrorType{}
		}
		if body.Destinations.Items == nil {
			body.Destinations.Items = []TopItem{}
		}
		if body.Clients.Items == nil {
			body.Clients.Items = []TopItem{}
		}
		writeJSON(w, http.StatusOK, body)
	})
}
