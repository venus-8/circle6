package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/venus-8/circle6/internal/nat64/config"
)

const (
	// RuntimeName is the one route that also accepts PUT.
	RuntimeName = "runtime"

	maxRuntimeBody = 4 << 10
	metricsOffMsg  = "metrics disabled"
)

// RuntimeState is the body of GET and PUT /v1/runtime. LogQueries is nil (omitted) for a binary
// without a query log. LogFlows is nil (omitted) for a binary without a flow log.
type RuntimeState struct {
	LogLevel   string `json:"log_level"`
	LogQueries *bool  `json:"log_queries,omitempty"`
	LogFlows   *bool  `json:"log_flows,omitempty"`
	Metrics    bool   `json:"metrics"`
}

// RuntimeChange is a validated PUT body: a nil field is not in the body.
type RuntimeChange struct {
	LogLevel   *string // debug, info, warn or error
	LogQueries *bool
	LogFlows   *bool
	Metrics    *bool
}

// RuntimeControl wires the runtime route to a binary. Set applies the whole change and returns the
// state after it; it must serialize against other callers itself, and it logs the change.
type RuntimeControl struct {
	State      func() RuntimeState
	Set        func(RuntimeChange) RuntimeState
	HasQueries bool // false: log_queries in a body is a 400
	HasFlows   bool // false: log_flows in a body is a 400
}

// Runtime serves GET (state) and PUT (change, then the state) of /v1/runtime. Register it with
// Server.Handle(RuntimeName, ...); it is the only route that lets PUT through.
func Runtime(c RuntimeControl) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, c.State())
			return
		}
		ch, err := decodeRuntimeChange(http.MaxBytesReader(w, r.Body, maxRuntimeBody), c.HasQueries, c.HasFlows)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, c.Set(ch))
	})
}

// decodeRuntimeChange rejects an unknown key, a null or wrong-typed value, an unknown level and
// trailing data, before anything is applied.
func decodeRuntimeChange(body io.Reader, hasQueries, hasFlows bool) (RuntimeChange, error) {
	var ch RuntimeChange
	dec := json.NewDecoder(body)
	var raw map[string]json.RawMessage
	if err := dec.Decode(&raw); err != nil || raw == nil {
		return ch, errors.New("body must be a JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return ch, errors.New("body must be one JSON object")
	}
	var err error
	for k, v := range raw {
		switch k {
		case "log_level":
			var s string
			if err = decodeValue(v, &s); err != nil {
				return ch, fmt.Errorf("log_level must be a string: %w", err)
			}
			if _, err = config.ParseLogLevel(s); err != nil {
				return ch, fmt.Errorf("log_level: %w", err)
			}
			ch.LogLevel = &s
		case "log_queries":
			if !hasQueries {
				return ch, errors.New("log_queries is not supported by this service")
			}
			var b bool
			if err = decodeValue(v, &b); err != nil {
				return ch, fmt.Errorf("log_queries must be a boolean: %w", err)
			}
			ch.LogQueries = &b
		case "log_flows":
			if !hasFlows {
				return ch, errors.New("log_flows is not supported by this service")
			}
			var b bool
			if err = decodeValue(v, &b); err != nil {
				return ch, fmt.Errorf("log_flows must be a boolean: %w", err)
			}
			ch.LogFlows = &b
		case "metrics":
			var b bool
			if err = decodeValue(v, &b); err != nil {
				return ch, fmt.Errorf("metrics must be a boolean: %w", err)
			}
			ch.Metrics = &b
		default:
			return ch, fmt.Errorf("unknown key %q", k)
		}
	}
	return ch, nil
}

// decodeValue is json.Unmarshal that also rejects null, which Unmarshal accepts as "no value".
func decodeValue(v json.RawMessage, dst any) error {
	if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
		return errors.New("got null")
	}
	return json.Unmarshal(v, dst)
}

// WhenMetrics serves h while enabled() is true, else 409 {"error":"metrics disabled"}. The route
// stays registered either way, so info.endpoints does not change with the metrics switch.
func WhenMetrics(enabled func() bool, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !enabled() {
			writeError(w, http.StatusConflict, metricsOffMsg)
			return
		}
		h.ServeHTTP(w, r)
	})
}
