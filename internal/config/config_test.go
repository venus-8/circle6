package config

import (
	"log/slog"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/venus-8/circle6/internal/testnet"
)

func TestMain(m *testing.M) { testnet.Main(m) }

func mustValidate(t *testing.T, c *Config) *Runtime {
	t.Helper()
	rt, err := c.Validate()
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	return rt
}

func TestExampleLoads(t *testing.T) {
	c, err := Load("../../examples/dns64.cue")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	rt := mustValidate(t, c)
	if got, want := rt.Listen, netip.MustParseAddrPort("[::1]:5300"); len(got) != 1 || got[0].Addr != want {
		t.Errorf("listen = %v, want %v", got, want)
	}
	if len(rt.Upstreams) != 3 {
		t.Fatalf("upstreams = %d, want 3", len(rt.Upstreams))
	}
	u := rt.Upstreams[0]
	if !u.TLS || u.TLSName != "cloudflare-dns.com" || u.Addr != netip.MustParseAddrPort("[2606:4700:4700::1111]:853") {
		t.Errorf("upstream[0] = %+v", u)
	}
	if rt.Listen[0].Prefix != netip.MustParsePrefix("64:ff9b::/96") {
		t.Errorf("prefix = %v", rt.Listen[0].Prefix)
	}
	if rt.Timeout != 2*time.Second || rt.LogQueries || rt.LogLevel != slog.LevelInfo {
		t.Errorf("timeout/log = %v %v %v", rt.Timeout, rt.LogQueries, rt.LogLevel)
	}
}

func TestDefaults(t *testing.T) {
	c, err := Parse("t.cue", []byte(`upstreams: [{address: "2001:db8::53"}]`))
	if err != nil {
		t.Fatal(err)
	}
	rt := mustValidate(t, c)
	if len(rt.Listen) != 1 || rt.Listen[0].Addr != netip.MustParseAddrPort("[::1]:5300") {
		t.Errorf("default listen = %v", rt.Listen)
	}
	if rt.Upstreams[0].TLS || rt.Upstreams[0].Addr.Port() != 53 {
		t.Errorf("default upstream = %+v", rt.Upstreams[0])
	}
	if rt.Listen[0].Prefix != netip.MustParsePrefix("64:ff9b::/96") {
		t.Errorf("dns64 must be on with the well-known prefix by default, got %v", rt.Listen[0].Prefix)
	}
	if rt.Timeout != 2*time.Second || rt.LogQueries || rt.LogLevel != slog.LevelInfo {
		t.Errorf("defaults = %v %v %v", rt.Timeout, rt.LogQueries, rt.LogLevel)
	}
}

func TestTranslateNAT64SectionIgnored(t *testing.T) {
	c, err := Parse("t.cue", []byte("upstreams: [{address: \"2001:db8::53\"}]\nnat64: {mode: \"translate\", pool: \"192.0.2.1\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.DNS64.Prefix != "64:ff9b::/96" {
		t.Fatalf("prefix %q", c.DNS64.Prefix)
	}
	rt := mustValidate(t, c)
	if rt.Listen[0].Prefix != netip.MustParsePrefix("64:ff9b::/96") {
		t.Fatalf("runtime prefix %v", rt.Listen[0].Prefix)
	}
	if _, err := Parse("t.cue", []byte(`other: 1`)); err == nil {
		t.Fatal("unknown top-level field accepted")
	}
}

func TestCacheAndHealthConfig(t *testing.T) {
	const up = `upstreams: [{address: "2001:db8::53"}]`
	rt := mustValidate(t, Default().withUpstream(t))
	if rt.HealthInterval != 5*time.Minute || rt.CacheMB != 8 {
		t.Errorf("defaults: health_interval=%v cache_mb=%d, want 5m and 8", rt.HealthInterval, rt.CacheMB)
	}

	c, err := Parse("t.cue", []byte(up+"\n"+`health_interval: "30s"`+"\n"+`cache: max_mb: 0`))
	if err != nil {
		t.Fatal(err)
	}
	rt = mustValidate(t, c)
	if rt.HealthInterval != 30*time.Second || rt.CacheMB != 0 {
		t.Errorf("file: health_interval=%v cache_mb=%d", rt.HealthInterval, rt.CacheMB)
	}

	zero, sixteen := 0, 16
	c = Default().withUpstream(t)
	if err := c.Apply(Overrides{CacheMB: &sixteen, HealthInterval: "1m"}); err != nil {
		t.Fatal(err)
	}
	if rt = mustValidate(t, c); rt.CacheMB != 16 || rt.HealthInterval != time.Minute {
		t.Errorf("flags: health_interval=%v cache_mb=%d", rt.HealthInterval, rt.CacheMB)
	}
	c = Default().withUpstream(t)
	if err := c.Apply(Overrides{CacheMB: &zero}); err != nil {
		t.Fatal(err)
	}
	if rt = mustValidate(t, c); rt.CacheMB != 0 {
		t.Errorf("--cache-mb 0 must disable the cache, got %d", rt.CacheMB)
	}

	neg := -1
	c = Default().withUpstream(t)
	_ = c.Apply(Overrides{CacheMB: &neg})
	if _, err := c.Validate(); err == nil || !strings.Contains(err.Error(), "cache.max_mb") {
		t.Errorf("negative --cache-mb: err = %v", err)
	}
	for _, bad := range []string{"never", "0s", "-1m"} {
		c = Default().withUpstream(t)
		_ = c.Apply(Overrides{HealthInterval: bad})
		if _, err := c.Validate(); err == nil || !strings.Contains(err.Error(), "health_interval") {
			t.Errorf("health_interval %q: err = %v", bad, err)
		}
	}
	if _, err := Parse("t.cue", []byte(up+"\n"+`cache: max_mb: -1`)); err == nil {
		t.Error("schema accepted a negative cache.max_mb")
	}
}

func (c *Config) withUpstream(t *testing.T) *Config {
	t.Helper()
	c.Upstreams = []Upstream{{Address: "2001:db8::53", Protocol: "udp"}}
	return c
}

func TestEmptyFileIsDefaults(t *testing.T) {
	c, err := Parse("", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Listen) != 1 || len(c.Upstreams) != 0 || !c.DNS64.Enabled || c.DNS64.Prefix != "64:ff9b::/96" {
		t.Errorf("empty config = %+v", c)
	}
}

func TestRejected(t *testing.T) {
	const up = `upstreams: [{address: "2001:db8::53"}]`
	tests := []struct {
		name, src, field string
	}{
		{"ipv4 listen", `listen: ["127.0.0.1:53"]` + "\n" + up, "listen[0]"},
		{"ipv4-mapped listen", `listen: ["[::ffff:192.0.2.1]:53"]` + "\n" + up, "listen[0]"},
		{"listen without port", `listen: ["[::1]"]` + "\n" + up, "listen[0]"},
		{"ipv4 upstream", `upstreams: [{address: "192.0.2.1"}]`, "upstreams[0].address"},
		{"ipv4-mapped upstream", `upstreams: [{address: "::ffff:192.0.2.1"}]`, "upstreams[0].address"},
		{"hostname upstream", `upstreams: [{address: "dns.example"}]`, "upstreams[0].address"},
		{"tls without tls_name", `upstreams: [{address: "2001:db8::53", protocol: "tls"}]`, "upstreams[0].tls_name"},
		{"prefix /64", up + "\n" + `dns64: prefix: "64:ff9b::/64"`, "dns64.prefix"},
		{"ipv4 prefix", up + "\n" + `dns64: prefix: "192.0.2.0/24"`, "dns64.prefix"},
		{"prefix with host bits", up + "\n" + `dns64: prefix: "64:ff9b::1/96"`, "dns64.prefix"},
		{"bad timeout", up + "\n" + `timeout: "soon"`, "timeout"},
		{"no upstream", `listen: ["[::1]:53"]`, "upstreams"},
		{"second upstream bad", `upstreams: [{address: "2001:db8::53"}, {address: "192.0.2.1"}]`, "upstreams[1].address"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Parse("t.cue", []byte(tt.src))
			if err == nil {
				_, err = c.Validate()
			}
			if err == nil {
				t.Fatalf("accepted %q", tt.src)
			}
			if !strings.Contains(err.Error(), tt.field) {
				t.Errorf("error %q does not name %q", err, tt.field)
			}
		})
	}
}

func TestPrefixLengthMessage(t *testing.T) {
	c, err := Parse("t.cue", []byte(`upstreams: [{address: "2001:db8::53"}]`+"\n"+`dns64: prefix: "64:ff9b::/64"`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Validate()
	if err == nil || !strings.Contains(err.Error(), "dns64.prefix") || !strings.Contains(err.Error(), "only /96 supported") {
		t.Errorf("err = %v", err)
	}
}

func TestSchemaRejectsUnknownFieldAndBadProtocol(t *testing.T) {
	for _, src := range []string{
		`listne: ["[::1]:53"]`,
		`upstreams: [{address: "2001:db8::53", protocol: "https"}]`,
		`log_level: "loud"`,
		`upstreams: [{address: "2001:db8::53", port: 70000}]`,
	} {
		if _, err := Parse("t.cue", []byte(src)); err == nil {
			t.Errorf("schema accepted %q", src)
		}
	}
}

func TestParseUpstreamForms(t *testing.T) {
	port5353 := 5353
	port853 := 853
	tests := []struct {
		in   string
		want Upstream
	}{
		{"udp://[2001:db8::53]", Upstream{Address: "2001:db8::53", Protocol: "udp"}},
		{"udp://[2001:db8::53]:5353", Upstream{Address: "2001:db8::53", Port: &port5353, Protocol: "udp"}},
		{"tcp://[2001:db8::53]", Upstream{Address: "2001:db8::53", Protocol: "tcp"}},
		{"tcp://[2001:db8::53]:5353", Upstream{Address: "2001:db8::53", Port: &port5353, Protocol: "tcp"}},
		{"tls://[2001:db8::53]:853#dns.example", Upstream{Address: "2001:db8::53", Port: &port853, Protocol: "tls", TLSName: "dns.example"}},
		{"tls://[2001:db8::53]#dns.example", Upstream{Address: "2001:db8::53", Protocol: "tls", TLSName: "dns.example"}},
	}
	for _, tt := range tests {
		got, err := ParseUpstream(tt.in)
		if err != nil {
			t.Errorf("%s: %v", tt.in, err)
			continue
		}
		if got.Address != tt.want.Address || got.Protocol != tt.want.Protocol || got.TLSName != tt.want.TLSName ||
			(got.Port == nil) != (tt.want.Port == nil) || (got.Port != nil && *got.Port != *tt.want.Port) {
			t.Errorf("%s: got %+v, want %+v", tt.in, got, tt.want)
		}
	}
	for _, bad := range []string{"https://[2001:db8::53]", "2001:db8::53", "udp://[2001:db8::53]/x", "udp://[2001:db8::53]:x", "udp://[2001:db8::53]#name", "plain://[2001:db8::53]", "tcp://[2001:db8::53]#name", "tcp://[2001:db8::53]/x", ""} {
		if _, err := ParseUpstream(bad); err == nil {
			t.Errorf("ParseUpstream(%q) accepted", bad)
		}
	}
}

// TestParseUpstreamZone: a raw zone inside the brackets and the RFC 6874 %25 form are the same
// upstream. --upstream reaches this through Apply; the config file does not (see TestUpstreamZoneFile).
func TestParseUpstreamZone(t *testing.T) {
	port5353 := 5353
	port853 := 853
	eth := "fe80::1%eth0"
	en := "fe80::1%en0"
	pairs := []struct {
		raw, enc string
		want     Upstream
	}{
		{"udp://[fe80::1%eth0]", "udp://[fe80::1%25eth0]", Upstream{Address: eth, Protocol: "udp"}},
		{"udp://[fe80::1%eth0]:5353", "udp://[fe80::1%25eth0]:5353", Upstream{Address: eth, Port: &port5353, Protocol: "udp"}},
		{"tcp://[fe80::1%eth0]", "tcp://[fe80::1%25eth0]", Upstream{Address: eth, Protocol: "tcp"}},
		{"tcp://[fe80::1%eth0]:5353", "tcp://[fe80::1%25eth0]:5353", Upstream{Address: eth, Port: &port5353, Protocol: "tcp"}},
		{"tls://[fe80::1%en0]#dns.example", "tls://[fe80::1%25en0]#dns.example", Upstream{Address: en, Protocol: "tls", TLSName: "dns.example"}},
		{"tls://[fe80::1%en0]:853#dns.example", "tls://[fe80::1%25en0]:853#dns.example", Upstream{Address: en, Port: &port853, Protocol: "tls", TLSName: "dns.example"}},
	}
	same := func(a, b Upstream) bool {
		if a.Address != b.Address || a.Protocol != b.Protocol || a.TLSName != b.TLSName || (a.Port == nil) != (b.Port == nil) {
			return false
		}
		return a.Port == nil || *a.Port == *b.Port
	}
	for _, tt := range pairs {
		raw, rawErr := ParseUpstream(tt.raw)
		enc, encErr := ParseUpstream(tt.enc)
		if rawErr != nil {
			t.Errorf("ParseUpstream(%q): %v", tt.raw, rawErr)
		} else if !same(raw, tt.want) {
			t.Errorf("ParseUpstream(%q) = %+v, want %+v", tt.raw, raw, tt.want)
		}
		if encErr != nil {
			t.Errorf("ParseUpstream(%q): %v", tt.enc, encErr)
		} else if !same(enc, tt.want) {
			t.Errorf("ParseUpstream(%q) = %+v, want %+v", tt.enc, enc, tt.want)
		}
		if rawErr == nil && encErr == nil && !same(raw, enc) {
			t.Errorf("raw %+v and %%25 %+v differ", raw, enc)
		}
	}
	for _, bad := range []string{
		"udp://[fe80::1]%eth0",
		"udp://[fe80::1]:53%eth0",
		"tcp://[fe80::1]%en0",
		"tls://[fe80::1]#dns.example%eth0",
		"udp://[fe80::1%eth0]%en0",
		"tls://[fe80::1%en0]:853#dns.example%eth0",
	} {
		if _, err := ParseUpstream(bad); err == nil {
			t.Errorf("ParseUpstream(%q) accepted a %% outside the brackets", bad)
		}
	}
}

// TestUpstreamZoneFlagAndFile: --upstream (ParseUpstream via Apply) and the config address field
// both keep the zone on the validated address. The file field is a literal, not a URL, so it has
// no %25 form.
func TestUpstreamZoneFlagAndFile(t *testing.T) {
	t.Run("flag", func(t *testing.T) {
		cases := []struct {
			in      string
			want    netip.AddrPort
			tls     bool
			tcp     bool
			tlsName string
		}{
			{"udp://[fe80::1%eth0]", netip.MustParseAddrPort("[fe80::1%eth0]:53"), false, false, ""},
			{"udp://[fe80::1%25eth0]:5353", netip.MustParseAddrPort("[fe80::1%eth0]:5353"), false, false, ""},
			{"tcp://[fe80::1%eth0]:5353", netip.MustParseAddrPort("[fe80::1%eth0]:5353"), false, true, ""},
			{"tcp://[fe80::1%25eth0]", netip.MustParseAddrPort("[fe80::1%eth0]:53"), false, true, ""},
			{"tls://[fe80::1%en0]#dns.example", netip.MustParseAddrPort("[fe80::1%en0]:853"), true, false, "dns.example"},
			{"tls://[fe80::1%25en0]:853#dns.example", netip.MustParseAddrPort("[fe80::1%en0]:853"), true, false, "dns.example"},
		}
		for _, tt := range cases {
			c := Default()
			if err := c.Apply(Overrides{Upstream: []string{tt.in}}); err != nil {
				t.Errorf("Apply %q: %v", tt.in, err)
				continue
			}
			rt := mustValidate(t, c)
			got := rt.Upstreams[0]
			if got.Addr != tt.want || got.Addr.Addr().Zone() == "" || got.TLS != tt.tls || got.TCP != tt.tcp || got.TLSName != tt.tlsName {
				t.Errorf("Apply %q = %+v, want %s tls=%v tcp=%v name=%q", tt.in, got, tt.want, tt.tls, tt.tcp, tt.tlsName)
			}
		}
	})
	t.Run("file", func(t *testing.T) {
		cases := []struct {
			src     string
			want    netip.AddrPort
			tls     bool
			tcp     bool
			tlsName string
		}{
			{`upstreams: [{address: "fe80::1%eth0"}]`, netip.MustParseAddrPort("[fe80::1%eth0]:53"), false, false, ""},
			{`upstreams: [{address: "fe80::1%eth0", port: 5353, protocol: "tcp"}]`, netip.MustParseAddrPort("[fe80::1%eth0]:5353"), false, true, ""},
			{`upstreams: [{address: "fe80::1%en0", protocol: "tls", tls_name: "dns.example"}]`, netip.MustParseAddrPort("[fe80::1%en0]:853"), true, false, "dns.example"},
		}
		for _, tt := range cases {
			c, err := Parse("t.cue", []byte("listen: [\"[::1]:5300\"]\n"+tt.src))
			if err != nil {
				t.Errorf("Parse %q: %v", tt.src, err)
				continue
			}
			rt := mustValidate(t, c)
			got := rt.Upstreams[0]
			if got.Addr != tt.want || got.Addr.Addr().Zone() == "" || got.TLS != tt.tls || got.TCP != tt.tcp || got.TLSName != tt.tlsName {
				t.Errorf("file %q = %+v, want %s tls=%v tcp=%v name=%q", tt.src, got, tt.want, tt.tls, tt.tcp, tt.tlsName)
			}
		}
	})
}

func TestFlagsReplaceConfigLists(t *testing.T) {
	c, err := Load("../../examples/dns64.cue")
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	err = c.Apply(Overrides{
		Listen:      []string{"[::1]:5353", "[2001:db8::1]:53"},
		Upstream:    []string{"udp://[2001:db8::53]:5353"},
		DNS64Prefix: "2001:db8:64::/96",
		Timeout:     "500ms",
		LogQueries:  &yes,
		LogLevel:    "debug",
	})
	if err != nil {
		t.Fatal(err)
	}
	rt := mustValidate(t, c)
	if len(rt.Listen) != 2 || rt.Listen[0].Addr.Port() != 5353 {
		t.Errorf("listen = %v", rt.Listen)
	}
	if len(rt.Upstreams) != 1 || rt.Upstreams[0].TLS || rt.Upstreams[0].Addr != netip.MustParseAddrPort("[2001:db8::53]:5353") {
		t.Errorf("upstreams = %+v", rt.Upstreams)
	}
	if rt.Listen[0].Prefix != netip.MustParsePrefix("2001:db8:64::/96") || rt.Listen[1].Prefix != rt.Listen[0].Prefix || rt.Timeout != 500*time.Millisecond || !rt.LogQueries || rt.LogLevel != slog.LevelDebug {
		t.Errorf("runtime = %+v", rt)
	}
}

func TestUnsetFlagsKeepConfig(t *testing.T) {
	c, err := Load("../../examples/dns64.cue")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(Overrides{}); err != nil {
		t.Fatal(err)
	}
	rt := mustValidate(t, c)
	if len(rt.Upstreams) != 3 || !rt.Listen[0].Prefix.IsValid() {
		t.Errorf("empty overrides changed config: %+v", rt)
	}
}

func TestFlagsOnlyNoFile(t *testing.T) {
	c := Default()
	if _, err := c.Validate(); err == nil || !strings.Contains(err.Error(), "upstreams") {
		t.Errorf("no upstream accepted or unnamed: %v", err)
	}
	if err := c.Apply(Overrides{Upstream: []string{"tls://[2001:db8::53]:853#dns.example"}}); err != nil {
		t.Fatal(err)
	}
	rt := mustValidate(t, c)
	if !rt.Upstreams[0].TLS || rt.Upstreams[0].TLSName != "dns.example" {
		t.Errorf("upstream = %+v", rt.Upstreams[0])
	}
}

func TestBadFlagUpstreamNamesFlag(t *testing.T) {
	err := Default().Apply(Overrides{Upstream: []string{"bogus"}})
	if err == nil || !strings.Contains(err.Error(), "--upstream") {
		t.Errorf("err = %v", err)
	}
}

func TestMissingFile(t *testing.T) {
	if _, err := Load("/nonexistent/circle6.cue"); err == nil {
		t.Error("Load of a missing file succeeded")
	}
}

func TestTCPUpstream(t *testing.T) {
	c := Default()
	if err := c.Apply(Overrides{Upstream: []string{"tcp://[2001:db8::53]", "tcp://[2001:db8::54]:5353"}}); err != nil {
		t.Fatal(err)
	}
	rt := mustValidate(t, c)
	if !rt.Upstreams[0].TCP || rt.Upstreams[0].TLS || rt.Upstreams[0].Addr != netip.MustParseAddrPort("[2001:db8::53]:53") {
		t.Errorf("upstream[0] = %+v", rt.Upstreams[0])
	}
	if !rt.Upstreams[1].TCP || rt.Upstreams[1].Addr.Port() != 5353 {
		t.Errorf("upstream[1] = %+v", rt.Upstreams[1])
	}
	f, err := Parse("t.cue", []byte(`listen: ["[::1]:5300"]
upstreams: [{address: "2001:db8::53", protocol: "tcp"}]`))
	if err != nil {
		t.Fatal(err)
	}
	if rt := mustValidate(t, f); !rt.Upstreams[0].TCP || rt.Upstreams[0].Addr.Port() != 53 {
		t.Errorf("file upstream = %+v", rt.Upstreams[0])
	}
	if _, err := Parse("t.cue", []byte(`upstreams: [{address: "2001:db8::53", protocol: "plain"}]`)); err == nil {
		t.Error("schema accepted protocol plain")
	}
	v4 := Default()
	v4.Upstreams = []Upstream{{Address: "192.0.2.1", Protocol: "tcp"}}
	if _, err := v4.Validate(); err == nil || !strings.Contains(err.Error(), "upstreams[0].address") {
		t.Errorf("IPv4 tcp upstream accepted or unnamed: %v", err)
	}
}

func TestDNS64Switches(t *testing.T) {
	const up = `upstreams: [{address: "2001:db8::53"}]`
	wkp := netip.MustParsePrefix("64:ff9b::/96")
	custom := netip.MustParsePrefix("2001:db8:64::/96")
	off, on := false, true
	tests := []struct {
		name string
		src  string
		o    Overrides
		want netip.Prefix
	}{
		{"default on with well-known prefix", up, Overrides{}, wkp},
		{"file enabled false", up + "\n" + `dns64: enabled: false`, Overrides{}, netip.Prefix{}},
		{"file prefix", up + "\n" + `dns64: prefix: "2001:db8:64::/96"`, Overrides{}, custom},
		{"disabled file ignores bad prefix", up + "\n" + `dns64: {enabled: false, prefix: "64:ff9b::/64"}`, Overrides{}, netip.Prefix{}},
		{"--dns64=false", up, Overrides{DNS64: &off}, netip.Prefix{}},
		{"--dns64-prefix alone", up, Overrides{DNS64Prefix: "2001:db8:64::/96"}, custom},
		{"--dns64-prefix turns on a disabled file", up + "\n" + `dns64: enabled: false`, Overrides{DNS64Prefix: "2001:db8:64::/96"}, custom},
		{"--dns64-prefix and --dns64=false", up, Overrides{DNS64Prefix: "2001:db8:64::/96", DNS64: &off}, netip.Prefix{}},
		{"--dns64=true turns on a disabled file", up + "\n" + `dns64: enabled: false`, Overrides{DNS64: &on}, wkp},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Parse("t.cue", []byte(tt.src))
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Apply(tt.o); err != nil {
				t.Fatal(err)
			}
			if rt := mustValidate(t, c); rt.Listen[0].Prefix != tt.want {
				t.Errorf("Prefix = %v, want %v", rt.Listen[0].Prefix, tt.want)
			}
		})
	}
	c := Default().withUpstream(t)
	_ = c.Apply(Overrides{DNS64Prefix: "64:ff9b::/64"})
	if _, err := c.Validate(); err == nil || !strings.Contains(err.Error(), "dns64.prefix") {
		t.Errorf("bad --dns64-prefix: err = %v", err)
	}
}

func TestClientStatsSwitch(t *testing.T) {
	const up = `upstreams: [{address: "2001:db8::53"}]`
	off, on := false, true
	for _, tc := range []struct {
		name string
		src  string
		o    Overrides
		want bool
	}{
		{"default", up, Overrides{}, true},
		{"file false", up + "\n" + `stats: clients: false`, Overrides{}, false},
		{"file true", up + "\n" + `stats: clients: true`, Overrides{}, true},
		{"flag off over default", up, Overrides{ClientStats: &off}, false},
		{"flag off over file true", up + "\n" + `stats: clients: true`, Overrides{ClientStats: &off}, false},
		{"flag on over file false", up + "\n" + `stats: clients: false`, Overrides{ClientStats: &on}, true},
	} {
		c, err := Parse("t.cue", []byte(tc.src))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if err := c.Apply(tc.o); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if rt := mustValidate(t, c); rt.ClientStats != tc.want || c.Stats.Clients != tc.want {
			t.Errorf("%s: runtime %v config %v, want %v", tc.name, rt.ClientStats, c.Stats.Clients, tc.want)
		}
	}
	if _, err := Parse("t.cue", []byte(up+"\n"+`stats: clients: "yes"`)); err == nil {
		t.Error("schema accepted a non-bool stats.clients")
	}
}

func TestExampleModesLoads(t *testing.T) {
	c, err := Load("../../examples/modes.cue")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	rt := mustValidate(t, c)
	want := []Listener{
		{netip.MustParseAddrPort("[::1]:5300"), wkp, nil, false, nil, defaultTTLCap},
		{netip.MustParseAddrPort("[2001:db8::53]:53"), wkp, nil, false, nil, defaultTTLCap},
		{netip.MustParseAddrPort("[2001:db8::54]:53"), netip.Prefix{}, nil, false, nil, defaultTTLCap},
		{netip.MustParseAddrPort("[2001:db8::55]:53"), netip.MustParsePrefix("2001:db8:64::/96"), nil, true, nil, defaultTTLCap},
	}
	if len(rt.Listen) != len(want) {
		t.Fatalf("listen = %v", rt.Listen)
	}
	for i := range want {
		if !reflect.DeepEqual(rt.Listen[i], want[i]) {
			t.Errorf("listen[%d] = %v, want %v", i, rt.Listen[i], want[i])
		}
	}
}

var wkp = netip.MustParsePrefix("64:ff9b::/96")

func listenRuntime(t *testing.T, listen string, o Overrides) (*Runtime, error) {
	t.Helper()
	c, err := Parse("t.cue", []byte(`upstreams: [{address: "2001:db8::53"}]`+"\n"+listen))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := c.Apply(o); err != nil {
		t.Fatal(err)
	}
	return c.Validate()
}

func TestListenForms(t *testing.T) {
	custom := netip.MustParsePrefix("2001:db8:64::/96")
	off, on := false, true
	tests := []struct {
		name   string
		listen string
		o      Overrides
		want   []Listener
	}{
		{"string form", `listen: ["[::1]:5300"]`, Overrides{},
			[]Listener{{netip.MustParseAddrPort("[::1]:5300"), wkp, nil, false, nil, defaultTTLCap}}},
		{"object default port 53", `listen: [{address: "2001:db8::53"}]`, Overrides{},
			[]Listener{{netip.MustParseAddrPort("[2001:db8::53]:53"), wkp, nil, false, nil, defaultTTLCap}}},
		{"object bracketed address and port", `listen: [{address: "[2001:db8::53]", port: 5353}]`, Overrides{},
			[]Listener{{netip.MustParseAddrPort("[2001:db8::53]:5353"), wkp, nil, false, nil, defaultTTLCap}}},
		{"zone address", `listen: [{address: "fe80::1%lo0", port: 5390}]`, Overrides{},
			[]Listener{{netip.MustParseAddrPort("[fe80::1%lo0]:5390"), wkp, nil, false, nil, defaultTTLCap}}},
		{"listener prefix alone turns dns64 on under a global off", `dns64: enabled: false` + "\n" + `listen: [{address: "::1", dns64: {prefix: "2001:db8:64::/96"}}]`, Overrides{},
			[]Listener{{netip.MustParseAddrPort("[::1]:53"), custom, nil, false, nil, defaultTTLCap}}},
		{"listener enabled false under a global on", `listen: [{address: "::1", dns64: {enabled: false}}, "[::1]:5300"]`, Overrides{},
			[]Listener{{netip.MustParseAddrPort("[::1]:53"), netip.Prefix{}, nil, false, nil, defaultTTLCap}, {netip.MustParseAddrPort("[::1]:5300"), wkp, nil, false, nil, defaultTTLCap}}},
		{"listener enabled inherits the global prefix", `dns64: {enabled: false, prefix: "2001:db8:64::/96"}` + "\n" + `listen: [{address: "::1", dns64: {enabled: true}}, "[::1]:5300"]`, Overrides{},
			[]Listener{{netip.MustParseAddrPort("[::1]:53"), custom, nil, false, nil, defaultTTLCap}, {netip.MustParseAddrPort("[::1]:5300"), netip.Prefix{}, nil, false, nil, defaultTTLCap}}},
		{"listener prefix with enabled false stays off", `listen: [{address: "::1", dns64: {enabled: false, prefix: "2001:db8:64::/96"}}]`, Overrides{},
			[]Listener{{netip.MustParseAddrPort("[::1]:53"), netip.Prefix{}, nil, false, nil, defaultTTLCap}}},
		{"global --dns64=false keeps a listener's explicit enabled true", `listen: [{address: "::1", dns64: {enabled: true}}, "[::1]:5300"]`, Overrides{DNS64: &off},
			[]Listener{{netip.MustParseAddrPort("[::1]:53"), wkp, nil, false, nil, defaultTTLCap}, {netip.MustParseAddrPort("[::1]:5300"), netip.Prefix{}, nil, false, nil, defaultTTLCap}}},
		{"global --dns64-prefix changes only inheriting listeners", `listen: [{address: "::1", dns64: {prefix: "2001:db8:99::/96"}}, "[::1]:5300"]`, Overrides{DNS64Prefix: "2001:db8:64::/96"},
			[]Listener{{netip.MustParseAddrPort("[::1]:53"), netip.MustParsePrefix("2001:db8:99::/96"), nil, false, nil, defaultTTLCap}, {netip.MustParseAddrPort("[::1]:5300"), custom, nil, false, nil, defaultTTLCap}}},
		{"--listen replaces object entries with strings", `listen: [{address: "::1", dns64: {enabled: false}}]`, Overrides{Listen: []string{"[::1]:5353"}, DNS64: &on},
			[]Listener{{netip.MustParseAddrPort("[::1]:5353"), wkp, nil, false, nil, defaultTTLCap}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rt, err := listenRuntime(t, tt.listen, tt.o)
			if err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if len(rt.Listen) != len(tt.want) {
				t.Fatalf("listen = %v, want %v", rt.Listen, tt.want)
			}
			for i := range tt.want {
				if !reflect.DeepEqual(rt.Listen[i], tt.want[i]) {
					t.Errorf("listen[%d] = %v, want %v", i, rt.Listen[i], tt.want[i])
				}
			}
		})
	}
}

func TestListenRejected(t *testing.T) {
	tests := []struct {
		name, listen, want string
	}{
		{"ipv4 object", `listen: [{address: "127.0.0.1"}]`, "listen[0].address"},
		{"ipv4-mapped object", `listen: [{address: "::ffff:192.0.2.1"}]`, "listen[0].address"},
		{"hostname object", `listen: [{address: "dns.example"}]`, "listen[0].address"},
		{"duplicate string and object", `listen: ["[::1]:53", {address: "::1"}]`, "listen[1]: [::1]:53 duplicates listen[0]"},
		{"duplicate objects", `listen: [{address: "::1", port: 5300}, "[2001:db8::1]:53", {address: "[::1]", port: 5300}]`, "listen[2]: [::1]:5300 duplicates listen[0]"},
		{"bad listener prefix length", `listen: ["[::1]:5300", {address: "::1", dns64: {prefix: "64:ff9b::/64"}}]`, "listen[1].dns64.prefix"},
		{"bad listener prefix host bits", `listen: [{address: "::1", dns64: {prefix: "2001:db8::1/96"}}]`, "listen[0].dns64.prefix"},
		{"bad listener prefix ipv4", `listen: [{address: "::1", dns64: {prefix: "192.0.2.0/24"}}]`, "listen[0].dns64.prefix"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := listenRuntime(t, tt.listen, Overrides{})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want it to contain %q", err, tt.want)
			}
		})
	}
	// A disabled listener does not validate its inherited or own bad prefix.
	if _, err := listenRuntime(t, `listen: [{address: "::1", dns64: {enabled: false, prefix: "64:ff9b::/64"}}]`, Overrides{}); err != nil {
		t.Errorf("disabled listener with bad prefix: %v", err)
	}
	// A bad global prefix is reported once under its own name, however many listeners inherit it.
	_, err := listenRuntime(t, `dns64: prefix: "64:ff9b::/64"`+"\n"+`listen: ["[::1]:5300", "[::1]:5301"]`, Overrides{})
	if err == nil || strings.Count(err.Error(), "dns64.prefix") != 1 {
		t.Errorf("global prefix error: %v", err)
	}
}

func TestListenSchemaRejects(t *testing.T) {
	for _, src := range []string{
		`listen: [{port: 53}]`,
		`listen: [{address: "::1", port: 0}]`,
		`listen: [{address: "::1", port: 70000}]`,
		`listen: [{address: "::1", dns64: {enable: false}}]`,
		`listen: [{address: "::1", extra: 1}]`,
		`listen: [5300]`,
	} {
		if _, err := Parse("t.cue", []byte(src)); err == nil {
			t.Errorf("schema accepted %q", src)
		}
	}
}

func TestIgnoreNativeDefaultOff(t *testing.T) {
	c, err := Parse("t.cue", []byte("upstreams: [{address: \"2001:db8::53\"}]\nlisten: [\"[::1]:5300\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.DNS64.IgnoreNative {
		t.Error("omitted dns64.ignore_native decoded true")
	}
	rt := mustValidate(t, c)
	if len(rt.Listen) != 1 || rt.Listen[0].IgnoreNative {
		t.Errorf("runtime = %+v, want ignore_native false", rt.Listen)
	}
}

func TestIgnoreNativeListenerOverride(t *testing.T) {
	rt, err := listenRuntime(t, `dns64: ignore_native: true`+"\n"+
		`listen: [{address: "::1", port: 5300, dns64: {ignore_native: false}}, "[::1]:5301"]`, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if rt.Listen[0].IgnoreNative || !rt.Listen[0].Prefix.IsValid() {
		t.Errorf("listener false = %+v", rt.Listen[0])
	}
	if !rt.Listen[1].IgnoreNative || !rt.Listen[1].Prefix.IsValid() {
		t.Errorf("string entry = %+v, want the global true", rt.Listen[1])
	}

	rt, err = listenRuntime(t, `listen: [{address: "::1", port: 5300, dns64: {ignore_native: true}}, "[::1]:5301"]`, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if !rt.Listen[0].IgnoreNative {
		t.Errorf("listener true = %+v", rt.Listen[0])
	}
	if rt.Listen[1].IgnoreNative {
		t.Errorf("string entry = %+v, want the global false", rt.Listen[1])
	}

	// A listener prefix turns DNS64 on and does not imply ignore_native.
	// Omitting the field on the object inherits the global value (nil, not false).
	rt, err = listenRuntime(t, `dns64: {enabled: false, ignore_native: true}`+"\n"+
		`listen: [{address: "::1", dns64: {prefix: "2001:db8:64::/96"}}]`, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if !rt.Listen[0].Prefix.IsValid() || !rt.Listen[0].IgnoreNative {
		t.Errorf("prefix alone = %+v, want DNS64 on and inherited ignore_native", rt.Listen[0])
	}
	rt, err = listenRuntime(t, `dns64: enabled: false`+"\n"+
		`listen: [{address: "::1", dns64: {prefix: "2001:db8:64::/96"}}]`, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if !rt.Listen[0].Prefix.IsValid() || rt.Listen[0].IgnoreNative {
		t.Errorf("prefix alone = %+v, want DNS64 on and ignore_native false", rt.Listen[0])
	}

	// DNS64 off stores ignore_native false even when the global value is true.
	rt, err = listenRuntime(t, `dns64: ignore_native: true`+"\n"+
		`listen: [{address: "::1", dns64: {enabled: false, ignore_native: true}}]`, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if rt.Listen[0].Prefix.IsValid() || rt.Listen[0].IgnoreNative {
		t.Errorf("disabled listener = %+v", rt.Listen[0])
	}
}
