package config

import (
	"log/slog"
	"testing"
)

func TestStatsEnabledDefaultFileAndFlag(t *testing.T) {
	on, off := true, false
	cases := []struct {
		name string
		src  string
		flag *bool
		want bool
	}{
		{"default off", "", nil, false},
		{"file on", "stats: enabled: true", nil, true},
		{"file off", "stats: enabled: false", nil, false},
		{"flag on over default", "", &on, true},
		{"flag off over file on", "stats: enabled: true", &off, false},
		{"flag on over file off", "stats: enabled: false", &on, true},
	}
	for _, c := range cases {
		cfg, err := Parse("t.cue", []byte(c.src))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if err := cfg.Apply(Overrides{Listen: []string{"[::1]:5300"}, Upstream: []string{"udp://[2001:db8::1]"}, Metrics: c.flag}); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		rt, err := cfg.Validate()
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if cfg.Stats.Enabled != c.want || rt.Metrics != c.want {
			t.Errorf("%s: config=%v runtime=%v, want %v", c.name, cfg.Stats.Enabled, rt.Metrics, c.want)
		}
		if !rt.ClientStats {
			t.Errorf("%s: stats.clients default must stay true", c.name)
		}
	}
	if _, err := Parse("t.cue", []byte(`stats: enabled: "yes"`)); err == nil {
		t.Error("stats.enabled must be a bool")
	}
}

func TestParseLogLevelExported(t *testing.T) {
	for s, want := range map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError} {
		if got, err := ParseLogLevel(s); err != nil || got != want {
			t.Errorf("ParseLogLevel(%q) = %v, %v", s, got, err)
		}
	}
	if _, err := ParseLogLevel("trace"); err == nil {
		t.Error("trace must be rejected")
	}
}
