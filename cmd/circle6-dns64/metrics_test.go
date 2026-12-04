package main

import (
	"fmt"
	"math"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/api/apitest"
)

var metricOrder = []string{
	"queries", "servfail", "answered_upstream", "answered_cache", "answered_local",
	"aaaa_native", "aaaa_synthesized", "aaaa_empty", "aaaa_synthesized_share", "cache_hit_share",
	"cache_entries", "cache_bytes", "upstreams_up", "upstreams_total",
}

var metricTypes = map[string]string{
	"queries": "counter", "servfail": "counter", "answered_upstream": "counter", "answered_cache": "counter",
	"answered_local": "counter", "aaaa_native": "counter", "aaaa_synthesized": "counter", "aaaa_empty": "counter",
	"aaaa_synthesized_share": "ratio", "cache_hit_share": "ratio",
	"cache_entries": "gauge", "cache_bytes": "gauge", "upstreams_up": "gauge", "upstreams_total": "gauge",
}

// fakeUpstream serves plain DNS on [::1]: native.test has a real AAAA, v4.test and yandex.ru only an A record,
// every other name is NODATA. It returns the --upstream flag value.
func fakeUpstream(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg)
		r.SetReply(q)
		name, qtype := q.Question[0].Name, q.Question[0].Qtype
		hdr := dns.RR_Header{Name: name, Class: dns.ClassINET, Ttl: 300}
		switch {
		case name == "native.test." && qtype == dns.TypeAAAA:
			hdr.Rrtype = dns.TypeAAAA
			r.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.ParseIP("2001:db8::1")}}
		case (name == "v4.test." || name == "yandex.ru.") && qtype == dns.TypeA:
			hdr.Rrtype = dns.TypeA
			r.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4(93, 184, 216, 1)}}
		default:
			r.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "test.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60}, Ns: "ns.test.", Mbox: "h.test.", Minttl: 5}}
		}
		_ = w.WriteMsg(r)
	})
	srv := &dns.Server{PacketConn: pc, Handler: h}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return fmt.Sprintf("udp://%s", pc.LocalAddr())
}

type metric struct {
	name, typ string
	value     float64
}

func getMetrics(t *testing.T, r *apiRun, token string) []metric {
	t.Helper()
	m := getJSON(t, r, "/v1/metrics", token)
	list, _ := m["metrics"].([]any)
	var out []metric
	for _, e := range list {
		o := e.(map[string]any)
		v, ok := o["value"].(float64)
		if !ok {
			t.Fatalf("metric %v: value is not a number", o)
		}
		out = append(out, metric{name: o["name"].(string), typ: o["type"].(string), value: v})
	}
	return out
}

func metricMap(ms []metric) map[string]float64 {
	m := map[string]float64{}
	for _, e := range ms {
		m[e.name] = e.value
	}
	return m
}

func checkMetricShape(t *testing.T, ms []metric, order []string) {
	t.Helper()
	var names []string
	for _, e := range ms {
		names = append(names, e.name)
		if want := metricTypes[e.name]; e.typ != want {
			t.Errorf("metric %s type = %q, want %q", e.name, e.typ, want)
		}
	}
	if strings.Join(names, ",") != strings.Join(order, ",") {
		t.Errorf("metric names/order = %v, want %v", names, order)
	}
}

func TestAPIMetricsAfterQueries(t *testing.T) {
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files, "")
	token := issueToken(t, "--config", cfg)
	r := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0", "--listen", "[::1]:0", "--upstream", fakeUpstream(t))

	st := getJSON(t, r, "/v1/status", token)
	dnsAddr := st["listeners"].([]any)[0].(map[string]any)["address"].(string)
	c := &dns.Client{Net: "udp6", Timeout: 3 * time.Second}
	for _, q := range []struct {
		name  string
		qtype uint16
	}{
		{"native.test.", dns.TypeAAAA}, // native, upstream
		{"native.test.", dns.TypeAAAA}, // native, cache
		{"v4.test.", dns.TypeAAAA},     // synthesized, upstream (AAAA and A sub-query)
		{"nodata.test.", dns.TypeAAAA}, // empty, upstream
		{"v4.test.", dns.TypeA},        // not AAAA, cache (warmed by the sub-query)
	} {
		m := new(dns.Msg)
		m.SetQuestion(q.name, q.qtype)
		m.RecursionDesired = true
		if _, _, err := c.Exchange(m, dnsAddr); err != nil {
			t.Fatalf("query %s: %v", q.name, err)
		}
	}
	var ms []metric
	deadline := time.Now().Add(3 * time.Second)
	for {
		ms = getMetrics(t, r, token)
		if metricMap(ms)["queries"] >= 5 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	checkMetricShape(t, ms, metricOrder)
	got := metricMap(ms)
	for name, want := range map[string]float64{
		"queries": 5, "servfail": 0, "answered_upstream": 3, "answered_cache": 2, "answered_local": 0,
		"aaaa_native": 2, "aaaa_synthesized": 1, "aaaa_empty": 1, "upstreams_up": 1, "upstreams_total": 1,
	} {
		if got[name] != want {
			t.Errorf("%s = %v, want %v", name, got[name], want)
		}
	}
	if math.Abs(got["aaaa_synthesized_share"]-1.0/3) > 1e-9 || math.Abs(got["cache_hit_share"]-0.4) > 1e-9 {
		t.Errorf("shares = %v, %v, want 1/3 and 0.4", got["aaaa_synthesized_share"], got["cache_hit_share"])
	}
	if got["cache_entries"] < 1 || got["cache_bytes"] <= 0 {
		t.Errorf("cache gauges = %v, %v, want positive", got["cache_entries"], got["cache_bytes"])
	}
	if code, _ := r.get(t, "/v1/metrics", ""); code != http.StatusUnauthorized {
		t.Errorf("metrics without a token: %d", code)
	}
}

func TestAPIClientsAfterQueries(t *testing.T) {
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files, "")
	token := issueToken(t, "--config", cfg)
	r := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0", "--listen", "[::1]:0", "--upstream", fakeUpstream(t))
	st := getJSON(t, r, "/v1/status", token)
	dnsAddr := st["listeners"].([]any)[0].(map[string]any)["address"].(string)
	if info := getJSON(t, r, "/v1/info", token); !strings.Contains(fmt.Sprint(info["endpoints"]), "clients") {
		t.Errorf("clients missing from endpoints: %v", info["endpoints"])
	}
	for _, q := range []struct {
		net, name string
		qtype     uint16
	}{
		{"udp6", "native.test.", dns.TypeAAAA},
		{"udp6", "_dns.resolver.arpa.", dns.TypeSVCB},
		{"tcp6", "v4.test.", dns.TypeA},
	} {
		c := &dns.Client{Net: q.net, Timeout: 3 * time.Second}
		m := new(dns.Msg)
		m.SetQuestion(q.name, q.qtype)
		m.RecursionDesired = true
		if _, _, err := c.Exchange(m, dnsAddr); err != nil {
			t.Fatalf("query %s: %v", q.name, err)
		}
	}
	var body map[string]any
	var row map[string]any
	deadline := time.Now().Add(3 * time.Second)
	for {
		body = getJSON(t, r, "/v1/clients", token)
		list, _ := body["clients"].([]any)
		if len(list) == 1 {
			row, _ = list[0].(map[string]any)
		}
		if row != nil && row["total"] == float64(3) || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if row == nil || row["address"] != "::1" || row["total"] != float64(3) || row["ddr"] != float64(1) {
		t.Fatalf("clients = %v", body["clients"])
	}
	tr, _ := row["transports"].(map[string]any)
	if len(tr) != 2 || tr["udp"] != float64(2) || tr["tcp"] != float64(1) {
		t.Errorf("transports = %v, want udp 2 tcp 1", tr)
	}
	if _, err := time.Parse(time.RFC3339, body["since"].(string)); err != nil {
		t.Errorf("since = %v", body["since"])
	}
	if _, err := time.Parse(time.RFC3339, row["last_seen"].(string)); err != nil {
		t.Errorf("last_seen = %v", row["last_seen"])
	}
	if o, _ := body["other"].(map[string]any); o["total"] != float64(0) || o["clients"] != float64(0) {
		t.Errorf("other = %v", body["other"])
	}
	if conf := getJSON(t, r, "/v1/config", token); fmt.Sprint(conf["stats"]) != "map[clients:true enabled:true]" {
		t.Errorf("config stats = %v", conf["stats"])
	}
	if code, _ := r.get(t, "/v1/clients", ""); code != http.StatusUnauthorized {
		t.Errorf("no token: %d", code)
	}
}

func TestAPIClientsOffByFlag(t *testing.T) {
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files, "")
	token := issueToken(t, "--config", cfg)
	r := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0", "--client-stats=false")
	if info := getJSON(t, r, "/v1/info", token); strings.Contains(fmt.Sprint(info["endpoints"]), "clients") {
		t.Errorf("clients in endpoints with --client-stats=false: %v", info["endpoints"])
	}
	if code, _ := r.get(t, "/v1/clients", token); code != http.StatusNotFound {
		t.Errorf("/v1/clients with --client-stats=false: %d, want 404", code)
	}
	if conf := getJSON(t, r, "/v1/config", token); fmt.Sprint(conf["stats"]) != "map[clients:false enabled:true]" {
		t.Errorf("config stats = %v", conf["stats"])
	}
}

func TestAPIClientsOffByConfig(t *testing.T) {
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files, "stats: clients: false")
	token := issueToken(t, "--config", cfg)
	r := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0")
	if code, _ := r.get(t, "/v1/clients", token); code != http.StatusNotFound {
		t.Errorf("file false: /v1/clients %d, want 404", code)
	}
}

func TestAPIClientsFlagOnOverridesFileFalse(t *testing.T) {
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files, "stats: clients: false")
	token := issueToken(t, "--config", cfg)
	r := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0", "--client-stats")
	if code, _ := r.get(t, "/v1/clients", token); code != http.StatusOK {
		t.Errorf("--client-stats over file false: /v1/clients %d, want 200", code)
	}
}

func TestAPITopAfterQueries(t *testing.T) {
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files, "")
	token := issueToken(t, "--config", cfg)
	r := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0", "--listen", "[::1]:0", "--upstream", fakeUpstream(t))
	st := getJSON(t, r, "/v1/status", token)
	dnsAddr := st["listeners"].([]any)[0].(map[string]any)["address"].(string)
	c := &dns.Client{Net: "udp6", Timeout: 3 * time.Second}
	for _, q := range []struct {
		name  string
		qtype uint16
	}{
		{"native.test.", dns.TypeAAAA},
		{"native.test.", dns.TypeAAAA},
		{"v4.test.", dns.TypeAAAA}, // synthesized
	} {
		m := new(dns.Msg)
		m.SetQuestion(q.name, q.qtype)
		m.RecursionDesired = true
		if _, _, err := c.Exchange(m, dnsAddr); err != nil {
			t.Fatalf("query %s: %v", q.name, err)
		}
	}
	var tops []any
	deadline := time.Now().Add(3 * time.Second)
	for {
		body := getJSON(t, r, "/v1/top?minutes=2&n=5", token)
		tops, _ = body["tops"].([]any)
		if len(tops) == 3 && tops[0].(map[string]any)["total"].(float64) >= 3 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(tops) != 3 {
		t.Fatalf("tops = %v", tops)
	}
	keys := func(top any) string {
		var out []string
		for _, it := range top.(map[string]any)["items"].([]any) {
			o := it.(map[string]any)
			out = append(out, fmt.Sprintf("%v=%v", o["key"], o["count"]))
		}
		return strings.Join(out, ",")
	}
	for i, want := range []struct{ name, items string }{
		{"domains", "native.test.=2,v4.test.=1"},
		{"synthesized", "v4.test.=1"},
		{"clients", "::1=3"},
	} {
		if got := tops[i].(map[string]any)["name"]; got != want.name {
			t.Errorf("tops[%d].name = %v, want %s", i, got, want.name)
		}
		if got := keys(tops[i]); got != want.items {
			t.Errorf("top %s = %q, want %q", want.name, got, want.items)
		}
	}
	if code, _ := r.get(t, "/v1/top?n=0", token); code != http.StatusBadRequest {
		t.Errorf("n=0: %d, want 400", code)
	}
}

func TestAPIMetricsZeroDenominatorsAndNoCache(t *testing.T) {
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files, "")
	token := issueToken(t, "--config", cfg)
	r := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0", "--cache-mb=0")
	ms := getMetrics(t, r, token)
	var order []string
	for _, n := range metricOrder {
		if n != "cache_entries" && n != "cache_bytes" {
			order = append(order, n)
		}
	}
	checkMetricShape(t, ms, order)
	got := metricMap(ms)
	for _, n := range []string{"queries", "aaaa_synthesized_share", "cache_hit_share", "answered_upstream"} {
		if got[n] != 0 {
			t.Errorf("%s = %v with no queries, want 0", n, got[n])
		}
	}
	if got["upstreams_total"] != 2 || got["upstreams_up"] != 2 {
		t.Errorf("upstreams up/total = %v/%v, want 2/2", got["upstreams_up"], got["upstreams_total"])
	}
}
