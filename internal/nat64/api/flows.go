package api

import "net/http"

// Flows serves fn() as the body of GET /v1/flows. Registered on nat64 whenever the API is on,
// not behind the metrics switch. fn's body has a non-nil flows array.
func Flows(fn func() any) http.Handler {
	return provider(fn)
}
