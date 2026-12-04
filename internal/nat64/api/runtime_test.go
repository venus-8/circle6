package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// runtimeFake is the state behind a RuntimeControl in tests.
type runtimeFake struct {
	level   string
	queries bool
	metrics bool
	sets    int
}

func (r *runtimeFake) control(hasQueries bool) RuntimeControl {
	return RuntimeControl{
		HasQueries: hasQueries,
		State:      r.state,
		Set: func(ch RuntimeChange) RuntimeState {
			r.sets++
			if ch.LogLevel != nil {
				r.level = *ch.LogLevel
			}
			if ch.LogQueries != nil {
				r.queries = *ch.LogQueries
			}
			if ch.Metrics != nil {
				r.metrics = *ch.Metrics
			}
			return r.state()
		},
	}
}

func (r *runtimeFake) state() RuntimeState {
	st := RuntimeState{LogLevel: r.level, Metrics: r.metrics}
	st.LogQueries = &r.queries
	return st
}

func (f *fixture) do(t *testing.T, method, path, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, f.url+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+f.token(t))
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, strings.TrimSpace(string(b))
}

func TestRuntimeGetAndPut(t *testing.T) {
	f := newFixture(t)
	fake := &runtimeFake{level: "info"}
	f.srv.Handle(RuntimeName, Runtime(fake.control(true)))

	resp, body := f.do(t, http.MethodGet, "/v1/runtime", "")
	if resp.StatusCode != 200 || body != `{"log_level":"info","log_queries":false,"metrics":false}` {
		t.Fatalf("GET: %d %s", resp.StatusCode, body)
	}
	resp, body = f.do(t, http.MethodPut, "/v1/runtime", `{"log_level":"debug","metrics":true}`)
	if resp.StatusCode != 200 || body != `{"log_level":"debug","log_queries":false,"metrics":true}` {
		t.Fatalf("PUT subset: %d %s", resp.StatusCode, body)
	}
	resp, body = f.do(t, http.MethodPut, "/v1/runtime", `{"log_queries":true}`)
	if resp.StatusCode != 200 || body != `{"log_level":"debug","log_queries":true,"metrics":true}` {
		t.Fatalf("PUT one key: %d %s", resp.StatusCode, body)
	}
	resp, body = f.do(t, http.MethodPut, "/v1/runtime", `{}`)
	if resp.StatusCode != 200 || body != `{"log_level":"debug","log_queries":true,"metrics":true}` {
		t.Fatalf("PUT empty object: %d %s", resp.StatusCode, body)
	}
	if _, body = f.do(t, http.MethodGet, "/v1/info", ""); !strings.Contains(body, `"runtime"`) {
		t.Errorf("info.endpoints lacks runtime: %s", body)
	}
}

func TestRuntimeWithoutQueryLog(t *testing.T) {
	f := newFixture(t)
	fake := &runtimeFake{level: "warn"}
	ctl := fake.control(false)
	set := ctl.Set
	ctl.State = func() RuntimeState { return RuntimeState{LogLevel: fake.level, Metrics: fake.metrics} }
	ctl.Set = func(ch RuntimeChange) RuntimeState { set(ch); return ctl.State() }
	f.srv.Handle(RuntimeName, Runtime(ctl))

	if resp, body := f.do(t, http.MethodGet, "/v1/runtime", ""); resp.StatusCode != 200 || body != `{"log_level":"warn","metrics":false}` {
		t.Fatalf("GET: %d %s", resp.StatusCode, body)
	}
	resp, body := f.do(t, http.MethodPut, "/v1/runtime", `{"log_queries":true}`)
	if resp.StatusCode != 400 || fake.sets != 0 {
		t.Fatalf("log_queries without a query log: %d %s sets=%d", resp.StatusCode, body, fake.sets)
	}
	resp, body = f.do(t, http.MethodPut, "/v1/runtime", `{"log_flows":true}`)
	if resp.StatusCode != 400 || !strings.Contains(body, "log_flows is not supported by this service") || fake.sets != 0 {
		t.Fatalf("log_flows without a flow log: %d %s sets=%d", resp.StatusCode, body, fake.sets)
	}
	if resp, body = f.do(t, http.MethodPut, "/v1/runtime", `{"metrics":true}`); resp.StatusCode != 200 || body != `{"log_level":"warn","metrics":true}` {
		t.Fatalf("PUT metrics: %d %s", resp.StatusCode, body)
	}
}

func TestRuntimeRejectsBadBodies(t *testing.T) {
	f := newFixture(t)
	fake := &runtimeFake{level: "info"}
	f.srv.Handle(RuntimeName, Runtime(fake.control(true)))
	for _, body := range []string{
		``,
		`not json`,
		`[]`,
		`null`,
		`"info"`,
		`{"log_level":"info"} {"metrics":true}`,
		`{"colour":"red"}`,
		`{"metrics":true,"colour":"red"}`, // nothing applied although metrics is valid
		`{"log_level":"trace"}`,
		`{"log_level":"INFO"}`,
		`{"log_level":1}`,
		`{"log_level":null}`,
		`{"metrics":"yes"}`,
		`{"metrics":1}`,
		`{"metrics":null}`,
		`{"log_queries":"true"}`,
		`{"log_queries":null}`,
		`{"metrics":true,"log_level":"trace"}`,
		`{"log_level":"` + strings.Repeat("x", maxRuntimeBody) + `"}`,
	} {
		resp, got := f.do(t, http.MethodPut, "/v1/runtime", body)
		var e map[string]string
		if resp.StatusCode != 400 || json.Unmarshal([]byte(got), &e) != nil || e["error"] == "" {
			n := min(len(body), 60)
			t.Errorf("PUT %q: %d %s, want 400 with an error", body[:n], resp.StatusCode, got)
		}
	}
	if fake.sets != 0 || fake.metrics || fake.level != "info" {
		t.Errorf("a rejected PUT changed state: %+v", fake)
	}
}

func TestRuntimeMethods(t *testing.T) {
	f := newFixture(t)
	fake := &runtimeFake{level: "info"}
	f.srv.Handle(RuntimeName, Runtime(fake.control(true)))

	for _, m := range []string{http.MethodPost, http.MethodDelete, http.MethodPatch} {
		resp, _ := f.do(t, m, "/v1/runtime", `{}`)
		if resp.StatusCode != 405 || resp.Header.Get("Allow") != "GET, PUT" {
			t.Errorf("%s runtime: %d Allow=%q", m, resp.StatusCode, resp.Header.Get("Allow"))
		}
	}
	for _, p := range []string{"/v1/info", "/v1/config", "/v1/status"} {
		resp, _ := f.do(t, http.MethodPut, p, `{}`)
		if resp.StatusCode != 405 || resp.Header.Get("Allow") != "GET" {
			t.Errorf("PUT %s: %d Allow=%q, want 405 GET", p, resp.StatusCode, resp.Header.Get("Allow"))
		}
	}
	req, err := http.NewRequest(http.MethodPut, f.url+"/v1/runtime", bytes.NewReader([]byte(`{"metrics":true}`)))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 401 || fake.metrics {
		t.Errorf("PUT without a token: %d metrics=%v", resp.StatusCode, fake.metrics)
	}
}

func TestWhenMetricsAnswers409WhileOff(t *testing.T) {
	f := newFixture(t)
	on := false
	f.srv.Handle("metrics", WhenMetrics(func() bool { return on }, Metrics(func() []Metric { return []Metric{{Name: "q", Value: 1, Type: MetricCounter}} })))

	resp, body := f.do(t, http.MethodGet, "/v1/metrics", "")
	if resp.StatusCode != 409 || body != `{"error":"metrics disabled"}` {
		t.Fatalf("off: %d %s", resp.StatusCode, body)
	}
	if _, info := f.do(t, http.MethodGet, "/v1/info", ""); !strings.Contains(info, `"metrics"`) {
		t.Errorf("metrics left info.endpoints while off: %s", info)
	}
	on = true
	if resp, body = f.do(t, http.MethodGet, "/v1/metrics", ""); resp.StatusCode != 200 || !strings.Contains(body, `"name":"q"`) {
		t.Fatalf("on: %d %s", resp.StatusCode, body)
	}
}

func TestRuntimeLogFlowsKey(t *testing.T) {
	f := newFixture(t)
	flows := false
	level := "info"
	metrics := false
	sets := 0
	state := func() RuntimeState {
		on := flows
		return RuntimeState{LogLevel: level, LogFlows: &on, Metrics: metrics}
	}
	f.srv.Handle(RuntimeName, Runtime(RuntimeControl{
		HasFlows: true,
		State:    state,
		Set: func(ch RuntimeChange) RuntimeState {
			sets++
			if ch.LogLevel != nil {
				level = *ch.LogLevel
			}
			if ch.LogFlows != nil {
				flows = *ch.LogFlows
			}
			if ch.Metrics != nil {
				metrics = *ch.Metrics
			}
			return state()
		},
	}))
	resp, body := f.do(t, http.MethodGet, "/v1/runtime", "")
	if resp.StatusCode != 200 || body != `{"log_level":"info","log_flows":false,"metrics":false}` {
		t.Fatalf("GET: %d %s", resp.StatusCode, body)
	}
	resp, body = f.do(t, http.MethodPut, "/v1/runtime", `{"log_flows":true}`)
	if resp.StatusCode != 200 || body != `{"log_level":"info","log_flows":true,"metrics":false}` || sets != 1 {
		t.Fatalf("PUT log_flows: %d %s sets=%d", resp.StatusCode, body, sets)
	}
	resp, body = f.do(t, http.MethodPut, "/v1/runtime", `{"log_queries":true}`)
	if resp.StatusCode != 400 || !strings.Contains(body, "log_queries is not supported by this service") || sets != 1 {
		t.Fatalf("log_queries on a flow-log service: %d %s sets=%d", resp.StatusCode, body, sets)
	}
	for _, bad := range []string{`{"log_flows":"yes"}`, `{"log_flows":null}`} {
		resp, body = f.do(t, http.MethodPut, "/v1/runtime", bad)
		if resp.StatusCode != 400 || sets != 1 {
			t.Fatalf("PUT %s: %d %s sets=%d", bad, resp.StatusCode, body, sets)
		}
	}
	if resp, body = f.do(t, http.MethodGet, "/v1/runtime", ""); resp.StatusCode != 200 || body != `{"log_level":"info","log_flows":true,"metrics":false}` {
		t.Fatalf("state after rejected PUTs: %d %s", resp.StatusCode, body)
	}
}
