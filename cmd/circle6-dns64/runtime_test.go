package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/api/apitest"
)

const runtimeDefault = `{"log_level":"info","log_queries":false,"metrics":false}`

func (r *apiRun) put(t *testing.T, path, token, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, r.base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := apitest.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, strings.TrimSpace(string(b))
}

func (r *apiRun) getBody(t *testing.T, path, token string) (int, string) {
	t.Helper()
	code, b := r.get(t, path, token)
	return code, strings.TrimSpace(string(b))
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// localQuery asks the first listener for ipv4only.arpa AAAA, which is answered without an upstream.
func localQuery(t *testing.T, r *apiRun, token string) {
	t.Helper()
	st := getJSON(t, r, "/v1/status", token)
	addr := st["listeners"].([]any)[0].(map[string]any)["address"].(string)
	m := new(dns.Msg)
	m.SetQuestion("ipv4only.arpa.", dns.TypeAAAA)
	m.RecursionDesired = true
	if _, _, err := (&dns.Client{Net: "udp6", Timeout: 3 * time.Second}).Exchange(m, addr); err != nil {
		t.Fatal(err)
	}
}

func queriesCounted(t *testing.T, r *apiRun, token string) float64 {
	t.Helper()
	return metricMap(getMetrics(t, r, token))["queries"]
}

func rawRun(t *testing.T, extra string, args ...string) (*apiRun, string) {
	t.Helper()
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files, extra)
	token := issueToken(t, "--config", cfg)
	return startAPIRunRaw(t, append([]string{"--config", cfg, "--api-listen", "[::1]:0"}, args...)...), token
}

// Metrics are off by default: the four counter routes answer 409 but stay listed; PUT switches them
// on from zero, off again drops the counters, on again starts from zero.
func TestRuntimeMetricsSwitch(t *testing.T) {
	r, token := rawRun(t, "")
	if code, body := r.getBody(t, "/v1/runtime", token); code != 200 || body != runtimeDefault {
		t.Fatalf("GET runtime: %d %s", code, body)
	}
	info := getJSON(t, r, "/v1/info", token)
	var names []string
	for _, e := range info["endpoints"].([]any) {
		names = append(names, e.(string))
	}
	for _, want := range []string{"runtime", "metrics", "top", "errors", "clients"} {
		if !strings.Contains(strings.Join(names, ","), want) {
			t.Errorf("endpoints %v lack %s", names, want)
		}
	}
	for _, p := range []string{"/v1/metrics", "/v1/top", "/v1/errors", "/v1/clients"} {
		if code, body := r.getBody(t, p, token); code != http.StatusConflict || body != `{"error":"metrics disabled"}` {
			t.Errorf("off, GET %s: %d %s", p, code, body)
		}
	}
	localQuery(t, r, token) // not counted

	if code, body := r.put(t, "/v1/runtime", token, `{"metrics":true}`); code != 200 || body != `{"log_level":"info","log_queries":false,"metrics":true}` {
		t.Fatalf("PUT metrics on: %d %s", code, body)
	}
	if q := queriesCounted(t, r, token); q != 0 {
		t.Fatalf("counting starts from zero, got %v", q)
	}
	for _, p := range []string{"/v1/top", "/v1/errors", "/v1/clients"} {
		if code, body := r.getBody(t, p, token); code != 200 {
			t.Errorf("on, GET %s: %d %s", p, code, body)
		}
	}
	localQuery(t, r, token)
	localQuery(t, r, token)
	waitUntil(t, "two counted queries", func() bool { return queriesCounted(t, r, token) == 2 })

	if code, body := r.put(t, "/v1/runtime", token, `{"metrics":false}`); code != 200 || body != runtimeDefault {
		t.Fatalf("PUT metrics off: %d %s", code, body)
	}
	if code, _ := r.getBody(t, "/v1/metrics", token); code != http.StatusConflict {
		t.Errorf("off again: /v1/metrics %d, want 409", code)
	}
	localQuery(t, r, token)
	r.put(t, "/v1/runtime", token, `{"metrics":true}`)
	if q := queriesCounted(t, r, token); q != 0 {
		t.Errorf("after off and on, queries = %v, want a fresh 0", q)
	}
	r.put(t, "/v1/runtime", token, `{"metrics":true}`) // already on: counters keep counting
	localQuery(t, r, token)
	waitUntil(t, "count after a second on", func() bool { return queriesCounted(t, r, token) == 1 })
	r.put(t, "/v1/runtime", token, `{"metrics":true}`)
	if q := queriesCounted(t, r, token); q != 1 {
		t.Errorf("PUT metrics:true while on reset the counters: %v", q)
	}
}

func queryLines(r *apiRun) int { return strings.Count(r.out.String(), "msg=query") }

// The query log and the level follow PUT without a restart, on the logger the server already holds.
func TestRuntimeLevelAndQueryLogSwitch(t *testing.T) {
	r, token := rawRun(t, "")
	localQuery(t, r, token)
	time.Sleep(50 * time.Millisecond)
	if n := queryLines(r); n != 0 {
		t.Fatalf("query log is off at start, saw %d lines", n)
	}

	if code, body := r.put(t, "/v1/runtime", token, `{"log_queries":true}`); code != 200 || body != `{"log_level":"info","log_queries":true,"metrics":false}` {
		t.Fatalf("PUT log_queries: %d %s", code, body)
	}
	localQuery(t, r, token)
	waitUntil(t, "a query line", func() bool { return queryLines(r) == 1 })

	// Raising the level above info: the change line is still written (before the switch), the warning
	// says why queries vanish, and the query line is gone.
	if code, body := r.put(t, "/v1/runtime", token, `{"log_level":"warn"}`); code != 200 || body != `{"log_level":"warn","log_queries":true,"metrics":false}` {
		t.Fatalf("PUT warn: %d %s", code, body)
	}
	out := r.out.String()
	if !strings.Contains(out, `msg="runtime changed" log_level=warn log_queries=true metrics=false`) {
		t.Errorf("no change line for warn: %s", out)
	}
	if !strings.Contains(out, "log_queries is on but log_level hides the query lines") {
		t.Errorf("no warning about the hidden query lines: %s", out)
	}
	localQuery(t, r, token)
	time.Sleep(100 * time.Millisecond)
	if n := queryLines(r); n != 1 {
		t.Errorf("query lines at warn = %d, want still 1", n)
	}

	// Back to info: the change line is written after the switch, queries show again.
	if code, _ := r.put(t, "/v1/runtime", token, `{"log_level":"info"}`); code != 200 {
		t.Fatalf("PUT info: %d", code)
	}
	if !strings.Contains(r.out.String(), `msg="runtime changed" log_level=info`) {
		t.Errorf("no change line for info: %s", r.out.String())
	}
	localQuery(t, r, token)
	waitUntil(t, "a query line at info again", func() bool { return queryLines(r) == 2 })

	if code, _ := r.put(t, "/v1/runtime", token, `{"log_level":"debug","log_queries":false}`); code != 200 {
		t.Fatalf("PUT debug: %d", code)
	}
	if code, body := r.getBody(t, "/v1/runtime", token); code != 200 || body != `{"log_level":"debug","log_queries":false,"metrics":false}` {
		t.Errorf("GET after debug: %d %s", code, body)
	}
}

// log_flows is not a dns64 key. The decoder answers 400 unknown key and changes nothing.
func TestRuntimeRejectsLogFlows(t *testing.T) {
	r, token := rawRun(t, "")
	code, body := r.put(t, "/v1/runtime", token, `{"log_flows":true}`)
	if code != http.StatusBadRequest || !strings.Contains(body, `unknown key \"log_flows\"`) {
		t.Fatalf("PUT log_flows: %d %s", code, body)
	}
	if code, body := r.getBody(t, "/v1/runtime", token); code != 200 || body != runtimeDefault {
		t.Fatalf("state after rejected log_flows: %d %s", code, body)
	}
}

// A rejected PUT changes nothing, even the keys that were valid.
func TestRuntimeRejectedPutChangesNothing(t *testing.T) {
	r, token := rawRun(t, "")
	for _, body := range []string{`{"metrics":true,"log_level":"trace"}`, `{"log_queries":true,"metrics":"on"}`, `{"nope":1}`} {
		code, resp := r.put(t, "/v1/runtime", token, body)
		var e map[string]string
		if code != http.StatusBadRequest || json.Unmarshal([]byte(resp), &e) != nil || e["error"] == "" {
			t.Errorf("PUT %s: %d %s", body, code, resp)
		}
	}
	if code, body := r.getBody(t, "/v1/runtime", token); code != 200 || body != runtimeDefault {
		t.Errorf("state after rejected PUTs: %d %s", code, body)
	}
	if code, _ := r.getBody(t, "/v1/metrics", token); code != http.StatusConflict {
		t.Errorf("metrics came on through a rejected PUT: %d", code)
	}
	if strings.Contains(r.out.String(), "runtime changed") {
		t.Errorf("a rejected PUT was logged as a change: %s", r.out.String())
	}
}

// Start state: stats.enabled and --metrics (flag wins), --log-queries and --log-level.
func TestRuntimeStartState(t *testing.T) {
	for _, c := range []struct {
		name  string
		extra string
		args  []string
		want  string
	}{
		{"flag on", "", []string{"--metrics"}, `{"log_level":"info","log_queries":false,"metrics":true}`},
		{"file on", "stats: enabled: true", nil, `{"log_level":"info","log_queries":false,"metrics":true}`},
		{"flag off over file", "stats: enabled: true", []string{"--metrics=false"}, runtimeDefault},
		{"query log and level flags", "", []string{"--log-queries", "--log-level", "debug"}, `{"log_level":"debug","log_queries":true,"metrics":false}`},
	} {
		r, token := rawRun(t, c.extra, c.args...)
		if code, body := r.getBody(t, "/v1/runtime", token); code != 200 || body != c.want {
			t.Errorf("%s: %d %s, want %s", c.name, code, body, c.want)
		}
	}
}

// With stats.clients off the clients route is not registered, so metrics on or off never lists it.
func TestRuntimeClientsRouteFollowsConfig(t *testing.T) {
	r, token := rawRun(t, "stats: clients: false")
	if code, _ := r.getBody(t, "/v1/clients", token); code != http.StatusNotFound {
		t.Errorf("clients with stats.clients false, metrics off: %d, want 404", code)
	}
	if code, _ := r.getBody(t, "/v1/metrics", token); code != http.StatusConflict {
		t.Errorf("metrics off: %d, want 409", code)
	}
}

// --log-queries with a level above info prints nothing; the process says so at start.
func TestWarnsAtStartWhenQueryLogIsHidden(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, errOut syncBuf
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"--listen", "[::1]:0", "--upstream", "udp://[::1]:9", "--log-queries", "--log-level", "warn"}, &out, &errOut)
	}()
	waitUntil(t, "the warning", func() bool {
		return strings.Contains(out.String(), "log_queries is on but log_level hides the query lines")
	})
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit %d, err=%q", code, errOut.String())
		}
	case <-time.After(10 * time.Second):
		t.Error("did not shut down")
	}
}
