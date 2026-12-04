package config

import (
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/venus-8/circle6/internal/testnet"
)

func TestMain(m *testing.M) { testnet.Main(m) }

func TestValidateNAT64(t *testing.T) {
	wkp := netip.MustParsePrefix("64:ff9b::/96")
	tests := []struct {
		name, src  string
		o          NAT64Overrides
		want       netip.Prefix
		level      slog.Level
		errSubstrs []string
	}{
		{name: "defaults, no upstream needed", want: wkp, level: slog.LevelInfo},
		{name: "file prefix", src: `dns64: prefix: "2001:db8:64::/96"`, want: netip.MustParsePrefix("2001:db8:64::/96"), level: slog.LevelInfo},
		{name: "prefix shared when dns64 is off", src: `dns64: {enabled: false, prefix: "2001:db8:64::/96"}`, want: netip.MustParsePrefix("2001:db8:64::/96"), level: slog.LevelInfo},
		{name: "--prefix wins", src: `dns64: prefix: "2001:db8:64::/96"`, o: NAT64Overrides{Prefix: "64:ff9b::/96"}, want: wkp, level: slog.LevelInfo},
		{name: "--log-level", src: `log_level: "warn"`, o: NAT64Overrides{LogLevel: "debug"}, want: wkp, level: slog.LevelDebug},
		{name: "dns fields ignored", src: `upstreams: [{address: "dns.example"}]` + "\n" + `timeout: "soon"`, want: wkp, level: slog.LevelInfo},
		{name: "file /64", src: `dns64: prefix: "64:ff9b::/64"`, errSubstrs: []string{"dns64.prefix", "only /96 supported"}},
		{name: "--prefix ipv4", o: NAT64Overrides{Prefix: "192.0.2.0/24"}, errSubstrs: []string{"--prefix", "IPv6"}},
		{name: "--prefix host bits", o: NAT64Overrides{Prefix: "64:ff9b::1/96"}, errSubstrs: []string{"--prefix", "beyond /96"}},
		{name: "bad --log-level", o: NAT64Overrides{LogLevel: "loud"}, errSubstrs: []string{"log_level"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Parse("t.cue", []byte(tt.src))
			if err != nil {
				t.Fatal(err)
			}
			rt, err := c.ValidateNAT64(tt.o)
			if len(tt.errSubstrs) > 0 {
				if err == nil {
					t.Fatalf("accepted: %+v", rt)
				}
				for _, s := range tt.errSubstrs {
					if !strings.Contains(err.Error(), s) {
						t.Errorf("error %q lacks %q", err, s)
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if rt.Prefix != tt.want || rt.LogLevel != tt.level {
				t.Errorf("got %+v, want prefix %v level %v", rt, tt.want, tt.level)
			}
		})
	}
}

func TestNAT64MetricsFollowsConfigAndFlag(t *testing.T) {
	on, off := true, false
	for _, c := range []struct {
		src  string
		flag *bool
		want bool
	}{
		{"", nil, false},
		{"stats: enabled: true", nil, true},
		{"stats: enabled: true", &off, false},
		{"", &on, true},
	} {
		cfg, err := Parse("t.cue", []byte(c.src))
		if err != nil {
			t.Fatal(err)
		}
		rt, err := cfg.ValidateNAT64(NAT64Overrides{Metrics: c.flag})
		if err != nil {
			t.Fatal(err)
		}
		if rt.Metrics != c.want {
			t.Errorf("src=%q flag=%v: Metrics=%v, want %v", c.src, c.flag, rt.Metrics, c.want)
		}
	}
}

func TestParseLogLevel(t *testing.T) {
	for s, want := range map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError} {
		if got, err := ParseLogLevel(s); err != nil || got != want {
			t.Errorf("ParseLogLevel(%q) = %v, %v", s, got, err)
		}
	}
	if _, err := ParseLogLevel("trace"); err == nil {
		t.Error("trace must be rejected")
	}
}

func TestPrefixUOctetMustBeZero(t *testing.T) {
	for _, tt := range []struct {
		prefix string
		ok     bool
	}{
		{"64:ff9b::/96", true},
		{"2001:db8:0:0:1::/96", true}, // byte 9 set, u octet (byte 8) zero
		{"2001:db8:0:0:100::/96", false},
		{"2001:db8:0:0:ff00::/96", false},
	} {
		_, err := parsePrefix(tt.prefix)
		if (err == nil) != tt.ok {
			t.Errorf("parsePrefix(%q): err = %v, want ok = %v", tt.prefix, err, tt.ok)
		}
		if err != nil && !strings.Contains(err.Error(), "u octet") {
			t.Errorf("parsePrefix(%q): error %q does not name the u octet", tt.prefix, err)
		}
	}
	c, err := Parse("t.cue", []byte(`dns64: prefix: "2001:db8:0:0:100::/96"`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ValidateNAT64(NAT64Overrides{}); err == nil || !strings.Contains(err.Error(), "dns64.prefix") {
		t.Errorf("ValidateNAT64 err = %v", err)
	}
}

func TestParseAPIListen(t *testing.T) {
	for _, s := range []string{"[::1]:8443", "[2001:db8::1]:443", "[::1]:0"} {
		if ap, err := ParseAPIListen(s); err != nil || ap != netip.MustParseAddrPort(s) {
			t.Errorf("%q: %v %v", s, ap, err)
		}
	}
	for _, s := range []string{"", "[::]:8443", "0.0.0.0:8443", "127.0.0.1:8443", "[::ffff:127.0.0.1]:8443", "[::1]", "::1:8443", "[::1]:x", "localhost:8443", ":8443"} {
		if _, err := ParseAPIListen(s); err == nil || !strings.Contains(err.Error(), "--api-listen") {
			t.Errorf("%q: err = %v, want a --api-listen error", s, err)
		}
	}
}

func TestValidateAPI(t *testing.T) {
	c := Default()
	if rt, err := c.ValidateAPI(""); rt != nil || err != nil {
		t.Errorf("no --api-listen: %v %v, want nil nil even with an empty api section", rt, err)
	}
	_, err := c.ValidateAPI("[::1]:8443")
	for _, f := range []string{"api.tls_cert", "api.tls_key", "api.jwt_key"} {
		if err == nil || !strings.Contains(err.Error(), f) {
			t.Errorf("missing %s not named: %v", f, err)
		}
	}
	c.API = API{TLSCert: "c.pem", TLSKey: "k.pem"}
	if _, err := c.ValidateAPI("[::1]:8443"); err == nil || !strings.Contains(err.Error(), "api.jwt_key") || strings.Contains(err.Error(), "api.tls_") {
		t.Errorf("only jwt_key is missing: %v", err)
	}
	c.API.JWTKey = "j.key"
	rt, err := c.ValidateAPI("[::1]:8443")
	if err != nil || rt.Listen != netip.MustParseAddrPort("[::1]:8443") || rt.TLSCert != "c.pem" || rt.TLSKey != "k.pem" || rt.JWTKey != "j.key" {
		t.Errorf("good: %+v %v", rt, err)
	}
	if _, err := c.ValidateAPI("[::]:8443"); err == nil || !strings.Contains(err.Error(), "--api-listen") {
		t.Errorf("[::]: %v", err)
	}
}

func TestAPISectionParses(t *testing.T) {
	c, err := Parse("t", []byte("api: {tls_cert: \"/c.pem\", tls_key: \"/k.pem\", jwt_key: \"/j.key\"}\n"))
	if err != nil || c.API != (API{TLSCert: "/c.pem", TLSKey: "/k.pem", JWTKey: "/j.key"}) {
		t.Errorf("api section: %+v %v", c, err)
	}
	if c = Default(); c.API != (API{}) {
		t.Errorf("default api section: %+v", c.API)
	}
	// An unknown api field is not this binary's: the open schema keeps it and decode drops it.
	c, err = Parse("t", []byte("api: {unknown: 1, tls_cert: \"/c.pem\"}\n"))
	if err != nil || c.API.TLSCert != "/c.pem" || c.API.TLSKey != "" || c.API.JWTKey != "" {
		t.Errorf("unknown api field: %+v %v", c, err)
	}
}

func TestAPITree(t *testing.T) {
	tree := API{TLSCert: "/c.pem"}.Tree("[::1]:8443")
	if tree["listen"] != "[::1]:8443" || tree["tls_cert"] != "/c.pem" || tree["tls_key"] != nil || tree["jwt_key"] != nil {
		t.Errorf("tree = %v", tree)
	}
}

// TestOpenSchemaIgnoresOtherFields: a file the closed dns64 schema rejects still loads here,
// and a bad value of a field this binary reads still fails.
func TestOpenSchemaIgnoresOtherFields(t *testing.T) {
	src := `
listne: ["[::1]:53"]
upstreams: [{address: "dns.example", protocol: "https", port: 70000}]
timeout: "soon"
hosts: "not-a-map"
stats: clients: "no"
dns64: enabled: false
`
	c, err := Parse("t.cue", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if c.DNS64.Prefix != "64:ff9b::/96" || c.Stats.Enabled || c.LogLevel != "info" {
		t.Errorf("decoded %+v", c)
	}
	rt, err := c.ValidateNAT64(NAT64Overrides{})
	if err != nil || rt.Prefix != netip.MustParsePrefix("64:ff9b::/96") || rt.LogLevel != slog.LevelInfo || rt.Metrics {
		t.Errorf("runtime %+v %v", rt, err)
	}
	for _, bad := range []string{
		`log_level: "loud"`,
		`stats: enabled: "yes"`,
		`dns64: prefix: 1`,
		`api: tls_cert: 1`,
	} {
		if _, err := Parse("t.cue", []byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestTranslateModeDefaultProxy(t *testing.T) {
	c := Default()
	rt, err := c.ValidateNAT64(NAT64Overrides{})
	if err != nil || rt.Mode != ModeProxy || rt.PoolFrom.IsValid() || rt.PoolTo.IsValid() {
		t.Fatalf("default: %+v %v", rt, err)
	}
	c, err = Parse("t.cue", []byte(`nat64: {mode: "translate", pool: "192.0.2.1"}`))
	if err != nil {
		t.Fatal(err)
	}
	rt, err = c.ValidateNAT64(NAT64Overrides{})
	if err != nil || rt.Mode != ModeTranslate || rt.PoolFrom != netip.MustParseAddr("192.0.2.1") || rt.PoolTo != rt.PoolFrom {
		t.Fatalf("file: %+v %v", rt, err)
	}
	rt, err = c.ValidateNAT64(NAT64Overrides{Mode: ModeProxy})
	if err != nil || rt.Mode != ModeProxy || rt.PoolFrom.IsValid() {
		t.Fatalf("flag proxy: %+v %v", rt, err)
	}
	ranged, err := Parse("t.cue", []byte(`nat64: {mode: "translate", pool: "192.0.2.1-192.0.2.3"}`))
	if err != nil {
		t.Fatal(err)
	}
	rt, err = ranged.ValidateNAT64(NAT64Overrides{})
	if err != nil || rt.PoolFrom != netip.MustParseAddr("192.0.2.1") || rt.PoolTo != netip.MustParseAddr("192.0.2.3") {
		t.Fatalf("range: %+v %v", rt, err)
	}
	// A pool on the proxy path is not read, even when it would not parse as a pool.
	proxy, err := Parse("t.cue", []byte(`nat64: {pool: "2001:db8::1"}`))
	if err != nil {
		t.Fatal(err)
	}
	rt, err = proxy.ValidateNAT64(NAT64Overrides{})
	if err != nil || rt.Mode != ModeProxy || rt.PoolFrom.IsValid() {
		t.Fatalf("ignored pool: %+v %v", rt, err)
	}
	bare := Default()
	if _, err := bare.ValidateNAT64(NAT64Overrides{Mode: ModeTranslate}); err == nil || !strings.Contains(err.Error(), "nat64.pool") {
		t.Fatalf("flag translate without a pool: %v", err)
	}
	if _, err := bare.ValidateNAT64(NAT64Overrides{Mode: "nat"}); err == nil || !strings.Contains(err.Error(), "--mode") {
		t.Fatalf("bad --mode: %v", err)
	}
}

func TestTranslatePoolRequired(t *testing.T) {
	for _, src := range []string{
		`nat64: {mode: "translate"}`,
		`nat64: {mode: "translate", pool: ""}`,
		`nat64: {mode: "translate", pool: "2001:db8::1"}`,
		`nat64: {mode: "translate", pool: "::ffff:192.0.2.1"}`,
		`nat64: {mode: "translate", pool: "192.0.2.0/24"}`,
		`nat64: {mode: "translate", pool: "192.0.2.10-192.0.2.1"}`,
	} {
		c, err := Parse("t.cue", []byte(src))
		if err != nil {
			t.Fatalf("parse %s: %v", src, err)
		}
		_, err = c.ValidateNAT64(NAT64Overrides{})
		if err == nil || !strings.Contains(err.Error(), "nat64.pool") {
			t.Errorf("%s: %v", src, err)
		}
	}
}

func TestExamplesLoad(t *testing.T) {
	wkp := netip.MustParsePrefix("64:ff9b::/96")
	for _, name := range []string{"dns64.cue", "dot.cue", "debug.cue", "modes.cue", "hosts.cue"} {
		c, err := Load("../../../examples/" + name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		rt, err := c.ValidateNAT64(NAT64Overrides{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if rt.Prefix != wkp {
			t.Errorf("%s: prefix %v, want %v", name, rt.Prefix, wkp)
		}
		wantLevel := slog.LevelInfo
		if name == "debug.cue" {
			wantLevel = slog.LevelDebug
		}
		if rt.LogLevel != wantLevel {
			t.Errorf("%s: level %v, want %v", name, rt.LogLevel, wantLevel)
		}
	}
}

func TestFakeIPConfig(t *testing.T) {
	const base = `nat64: {mode: "translate", pool: "192.0.2.1", fakeip: {prefix: "2001:db8:f::/64", source: "2001:db8:1::10-2001:db8:1::1f"}}`
	c, err := Parse("t.cue", []byte(base))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := c.ValidateNAT64(NAT64Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if rt.FakeIP == nil || rt.FakeIP.Prefix != netip.MustParsePrefix("2001:db8:f::/64") || rt.FakeIP.TTL != 10*time.Minute || rt.FakeIP.MaxEntries != 65536 {
		t.Fatalf("defaults: %+v", rt.FakeIP)
	}
	if rt.FakeIP.Source() != "2001:db8:1::10-2001:db8:1::1f" || rt.FakeIP.SourceFrom != netip.MustParseAddr("2001:db8:1::10") {
		t.Fatalf("source: %+v", rt.FakeIP)
	}
	one := `nat64: {mode: "translate", pool: "192.0.2.1", fakeip: {prefix: "2001:db8:f::/120", source: "2001:db8:1::1", ttl: "1s", max_entries: 1}}`
	c, err = Parse("t.cue", []byte(one))
	if err != nil {
		t.Fatal(err)
	}
	rt, err = c.ValidateNAT64(NAT64Overrides{})
	if err != nil || rt.FakeIP.Source() != "2001:db8:1::1" || rt.FakeIP.MaxEntries != 1 || rt.FakeIP.TTL != time.Second {
		t.Fatalf("one: %+v %v", rt.FakeIP, err)
	}
	absent, err := Parse("t.cue", []byte(`nat64: {mode: "translate", pool: "192.0.2.1"}`))
	if err != nil {
		t.Fatal(err)
	}
	rt, err = absent.ValidateNAT64(NAT64Overrides{})
	if err != nil || rt.FakeIP != nil {
		t.Fatalf("absent: %+v %v", rt, err)
	}
	for _, tc := range []struct{ name, src, mode, sub string }{
		{"prefix /63", `nat64: {mode: "translate", pool: "192.0.2.1", fakeip: {prefix: "2001:db8:f::/63", source: "2001:db8:1::1"}}`, "", "/63"},
		{"prefix /121", `nat64: {mode: "translate", pool: "192.0.2.1", fakeip: {prefix: "2001:db8:f::/121", source: "2001:db8:1::1"}}`, "", "/121"},
		{"host bits", `nat64: {mode: "translate", pool: "192.0.2.1", fakeip: {prefix: "2001:db8:f::1/64", source: "2001:db8:1::1"}}`, "", "bits set"},
		{"source inside prefix", `nat64: {mode: "translate", pool: "192.0.2.1", fakeip: {prefix: "2001:db8:f::/64", source: "2001:db8:f::1"}}`, "", "overlaps nat64.fakeip.prefix"},
		{"source inside nat64", `nat64: {mode: "translate", pool: "192.0.2.1", fakeip: {prefix: "2001:db8:f::/64", source: "64:ff9b::1"}}`, "", "overlaps the NAT64 prefix"},
		{"prefix overlaps nat64", `nat64: {mode: "translate", pool: "192.0.2.1", fakeip: {prefix: "64:ff9b::/96", source: "2001:db8:1::1"}}`, "", "prefix overlaps the NAT64 prefix"},
		{"reversed", `nat64: {mode: "translate", pool: "192.0.2.1", fakeip: {prefix: "2001:db8:f::/64", source: "2001:db8:1::2-2001:db8:1::1"}}`, "", "reversed"},
		{"too wide", `nat64: {mode: "translate", pool: "192.0.2.1", fakeip: {prefix: "2001:db8:f::/64", source: "2001:db8::-2001:db8:0:1::"}}`, "", "too wide"},
		{"ttl", `nat64: {mode: "translate", pool: "192.0.2.1", fakeip: {prefix: "2001:db8:f::/64", source: "2001:db8:1::1", ttl: "500ms"}}`, "", "nat64.fakeip.ttl"},
		{"max", `nat64: {mode: "translate", pool: "192.0.2.1", fakeip: {prefix: "2001:db8:f::/64", source: "2001:db8:1::1", max_entries: 0}}`, "", "max_entries"},
		{"proxy", `nat64: {mode: "proxy", fakeip: {prefix: "2001:db8:f::/64", source: "2001:db8:1::1"}}`, "", "nat64.fakeip: valid only with nat64.mode translate"},
		{"flag proxy", base, ModeProxy, "nat64.fakeip: valid only with nat64.mode translate"},
		{"multicast source", `nat64: {mode: "translate", pool: "192.0.2.1", fakeip: {prefix: "2001:db8:f::/64", source: "ff02::1"}}`, "", "not an IPv6 unicast"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse("t.cue", []byte(tc.src))
			if err != nil {
				t.Fatal(err)
			}
			_, err = cfg.ValidateNAT64(NAT64Overrides{Mode: tc.mode})
			if err == nil || !strings.Contains(err.Error(), tc.sub) {
				t.Fatalf("error %v, want substring %q", err, tc.sub)
			}
		})
	}
	// --mode translate makes a file that says proxy, plus the block, valid.
	proxyFile, err := Parse("t.cue", []byte(`nat64: {fakeip: {prefix: "2001:db8:f::/64", source: "2001:db8:1::1"}, pool: "192.0.2.1"}`))
	if err != nil {
		t.Fatal(err)
	}
	rt, err = proxyFile.ValidateNAT64(NAT64Overrides{Mode: ModeTranslate})
	if err != nil || rt.Mode != ModeTranslate || rt.FakeIP == nil {
		t.Fatalf("flag translate: %+v %v", rt, err)
	}
	if _, err := Parse("t.cue", []byte(base+"\n"+`nat64: fakeip: {prefix: "2001:db8:f::/64", source: "2001:db8:1::1", extra: 1}`)); err == nil {
		t.Fatal("unknown fakeip field accepted")
	}
}

func TestFakeIPExample(t *testing.T) {
	c, err := Load("../../../examples/fakeip-nat64.cue")
	if err != nil {
		t.Fatal(err)
	}
	rt, err := c.ValidateNAT64(NAT64Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if rt.Mode != ModeTranslate || rt.Prefix != netip.MustParsePrefix("2001:db8:64::/96") || rt.FakeIP == nil {
		t.Fatalf("%+v", rt)
	}
	if rt.FakeIP.Prefix != netip.MustParsePrefix("2001:db8:f::/64") || rt.FakeIP.MaxEntries != 65536 || rt.PoolFrom != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("example runtime: %+v pool %v", rt.FakeIP, rt.PoolFrom)
	}
}
