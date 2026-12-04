// Package config loads the CUE file for circle6-nat64 and validates the fields that
// binary reads. The embedded schema lists only those fields and is open, so a field
// this binary does not read cannot fail startup. The program never writes the config file.
package config

import (
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"strings"
	"time"

	"cuelang.org/go/cue"
	"cuelang.org/go/cue/cuecontext"
)

//go:embed schema.cue
var schemaSrc string

// Config is the decoded part of the file this binary reads: defaults applied, not yet
// semantically valid. Every other field is dropped at decode.
type Config struct {
	DNS64    DNS64  `json:"dns64"`
	NAT64    NAT64  `json:"nat64"`
	Stats    Stats  `json:"stats"`
	LogLevel string `json:"log_level"`
	API      API    `json:"api"`
}

// ModeProxy is the gVisor path. ModeTranslate is packet translation.
const (
	ModeProxy     = "proxy"
	ModeTranslate = "translate"
)

// NAT64 is nat64.mode, nat64.pool and the optional nat64.fakeip block. Mode
// defaults to proxy. Pool is one IPv4 address or an inclusive start-end;
// translate requires it, proxy ignores it. FakeIP nil means the block is absent.
type NAT64 struct {
	Mode   string  `json:"mode"`
	Pool   string  `json:"pool,omitempty"`
	FakeIP *FakeIP `json:"fakeip,omitempty"`
}

// FakeIP is nat64.fakeip. Prefix is an IPv6 CIDR of length 64..120. Source is
// one IPv6 address or an inclusive start-end. TTL and MaxEntries take the
// schema defaults when the file omits them.
type FakeIP struct {
	Prefix     string `json:"prefix"`
	Source     string `json:"source"`
	TTL        string `json:"ttl"`
	MaxEntries int    `json:"max_entries"`
}

// DNS64 carries the global prefix. dns64.enabled is not read: the prefix is used either way.
type DNS64 struct {
	Prefix string `json:"prefix"`
}

// Stats carries the metrics start state. stats.clients is not read.
type Stats struct {
	Enabled bool `json:"enabled"`
}

// API holds the file paths of the read-only API; the listen address is the per-process flag
// --api-listen, never part of the file. Read only when --api-listen is given.
type API struct {
	TLSCert string `json:"tls_cert,omitempty"`
	TLSKey  string `json:"tls_key,omitempty"`
	JWTKey  string `json:"jwt_key,omitempty"`
}

// APIRuntime is the validated API setup of one process.
type APIRuntime struct {
	Listen  netip.AddrPort
	TLSCert string
	TLSKey  string
	JWTKey  string
}

// Tree is the `api` object of the effective config: the bound address and the three paths, null when unset.
func (a API) Tree(listen string) map[string]any {
	nz := func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	return map[string]any{"listen": nz(listen), "tls_cert": nz(a.TLSCert), "tls_key": nz(a.TLSKey), "jwt_key": nz(a.JWTKey)}
}

// ParseAPIListen parses --api-listen: "[ipv6]:port", an IPv6 literal that is not the unspecified
// address, port required.
func ParseAPIListen(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	switch {
	case err != nil:
		return netip.AddrPort{}, fmt.Errorf("--api-listen: %q is not [ipv6]:port: %v", s, err)
	case !isIPv6(ap.Addr()):
		return netip.AddrPort{}, fmt.Errorf("--api-listen: %q must be an IPv6 address (IPv4 and IPv4-mapped are not allowed)", s)
	case ap.Addr().IsUnspecified():
		return netip.AddrPort{}, fmt.Errorf("--api-listen: %q is the unspecified address: name one address", s)
	}
	return ap, nil
}

// ValidateAPI checks --api-listen and the api section. listen "" means the API is off: it returns
// nil and the section is ignored. Every violation names its field.
func (c *Config) ValidateAPI(listen string) (*APIRuntime, error) {
	if listen == "" {
		return nil, nil
	}
	var errs []error
	rt := &APIRuntime{TLSCert: c.API.TLSCert, TLSKey: c.API.TLSKey, JWTKey: c.API.JWTKey}
	ap, err := ParseAPIListen(listen)
	if err != nil {
		errs = append(errs, err)
	}
	rt.Listen = ap
	for _, f := range []struct{ name, val string }{{"api.tls_cert", rt.TLSCert}, {"api.tls_key", rt.TLSKey}, {"api.jwt_key", rt.JWTKey}} {
		if f.val == "" {
			errs = append(errs, fmt.Errorf("%s: required with --api-listen", f.name))
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return rt, nil
}

// Load reads a CUE file, unifies it with the embedded schema and decodes it.
func Load(path string) (*Config, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return Parse(path, src)
}

// Default is the schema defaults with no file.
func Default() *Config {
	c, err := Parse("", nil)
	if err != nil {
		panic("config: embedded schema is broken: " + err.Error())
	}
	return c
}

// Parse unifies CUE source with the embedded schema and decodes it. name is only for messages.
func Parse(name string, src []byte) (*Config, error) {
	ctx := cuecontext.New()
	schema := ctx.CompileString(schemaSrc, cue.Filename("schema.cue")).LookupPath(cue.ParsePath("#Config"))
	if err := schema.Err(); err != nil {
		return nil, fmt.Errorf("embedded schema: %w", err)
	}
	if name == "" {
		name = "config"
	}
	doc := ctx.CompileBytes(src, cue.Filename(name))
	if err := doc.Err(); err != nil {
		return nil, fmt.Errorf("config %s: %w", name, err)
	}
	v := schema.Unify(doc)
	if err := v.Validate(cue.Concrete(true)); err != nil {
		return nil, fmt.Errorf("config %s: %w", name, err)
	}
	var c Config
	if err := v.Decode(&c); err != nil {
		return nil, fmt.Errorf("config %s: %w", name, err)
	}
	return &c, nil
}

// NAT64Overrides carry circle6-nat64's flags; "" means the flag was not given.
type NAT64Overrides struct {
	Prefix   string // --prefix: replaces dns64.prefix for this run
	LogLevel string
	Metrics  *bool  // --metrics: explicit on/off of stats.enabled
	Mode     string // --mode: replaces nat64.mode when the flag is present
}

// NAT64Runtime is the validated part of the config file that circle6-nat64 reads.
type NAT64Runtime struct {
	Prefix   netip.Prefix
	LogLevel slog.Level
	Metrics  bool // stats.enabled, or --metrics
	Mode     string
	PoolFrom netip.Addr // valid only in translate; inclusive
	PoolTo   netip.Addr
	FakeIP   *FakeIPRuntime // nil when the block is absent
}

// FakeIPRuntime is a validated nat64.fakeip block.
type FakeIPRuntime struct {
	Prefix     netip.Prefix
	SourceFrom netip.Addr
	SourceTo   netip.Addr
	TTL        time.Duration
	MaxEntries int
}

// Source is the source as in the file: one address, or an inclusive start-end.
func (f *FakeIPRuntime) Source() string {
	if f == nil {
		return ""
	}
	if f.SourceFrom == f.SourceTo {
		return f.SourceFrom.String()
	}
	return f.SourceFrom.String() + "-" + f.SourceTo.String()
}

// ValidateNAT64 checks only what circle6-nat64 reads: the global dns64.prefix (also when
// dns64.enabled is false: the prefix is shared, enabled switches synthesis only) and log_level.
// DNS-only fields (listen and its per-listener dns64, upstreams, timeouts, cache) are not checked.
func (c *Config) ValidateNAT64(o NAT64Overrides) (*NAT64Runtime, error) {
	var errs []error
	rt := &NAT64Runtime{Metrics: c.Stats.Enabled}
	if o.Metrics != nil {
		rt.Metrics = *o.Metrics
	}
	prefix, field := c.DNS64.Prefix, "dns64.prefix"
	if o.Prefix != "" {
		prefix, field = o.Prefix, "--prefix"
	}
	p, err := parsePrefix(prefix)
	if err != nil {
		errs = append(errs, fmt.Errorf("%s: %w", field, err))
	}
	rt.Prefix = p
	level := c.LogLevel
	if o.LogLevel != "" {
		level = o.LogLevel
	}
	if rt.LogLevel, err = ParseLogLevel(level); err != nil {
		errs = append(errs, fmt.Errorf("log_level: %w", err))
	}
	mode := c.NAT64.Mode
	modeField := "nat64.mode"
	if o.Mode != "" {
		mode, modeField = o.Mode, "--mode"
	}
	switch mode {
	case ModeProxy:
		rt.Mode = ModeProxy
	case ModeTranslate:
		rt.Mode = ModeTranslate
		from, to, perr := parsePool(c.NAT64.Pool)
		if perr != nil {
			errs = append(errs, fmt.Errorf("nat64.pool: %w", perr))
		} else {
			rt.PoolFrom, rt.PoolTo = from, to
		}
	default:
		errs = append(errs, fmt.Errorf("%s: %q must be proxy or translate", modeField, mode))
	}
	if c.NAT64.FakeIP != nil {
		if rt.Mode != ModeTranslate {
			errs = append(errs, errors.New("nat64.fakeip: valid only with nat64.mode translate"))
		} else if fi, ferr := parseFakeIP(c.NAT64.FakeIP, rt.Prefix); ferr != nil {
			errs = append(errs, ferr)
		} else {
			rt.FakeIP = fi
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return rt, nil
}

// parseFakeIP checks nat64.fakeip. The block is valid only in translate mode;
// the caller enforces that. source must lie outside prefix and the NAT64 prefix,
// and the two prefixes must not overlap, so one packet is not both translations.
func parseFakeIP(in *FakeIP, nat netip.Prefix) (*FakeIPRuntime, error) {
	var errs []error
	p, err := parseFakePrefix(in.Prefix)
	if err != nil {
		errs = append(errs, fmt.Errorf("nat64.fakeip.prefix: %w", err))
	}
	from, to, serr := parseFakeSource(in.Source)
	if serr != nil {
		errs = append(errs, fmt.Errorf("nat64.fakeip.source: %w", serr))
	}
	ttl, terr := time.ParseDuration(in.TTL)
	if terr != nil || ttl < time.Second {
		errs = append(errs, fmt.Errorf("nat64.fakeip.ttl: %q must be a duration of at least 1s", in.TTL))
	}
	if in.MaxEntries <= 0 {
		errs = append(errs, fmt.Errorf("nat64.fakeip.max_entries: %d must be positive", in.MaxEntries))
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if nat.IsValid() && nat.Overlaps(p) {
		errs = append(errs, errors.New("nat64.fakeip.prefix overlaps the NAT64 prefix"))
	}
	if fakeRangeOverlaps(from, to, p) {
		errs = append(errs, errors.New("nat64.fakeip.source overlaps nat64.fakeip.prefix"))
	}
	if nat.IsValid() && fakeRangeOverlaps(from, to, nat) {
		errs = append(errs, errors.New("nat64.fakeip.source overlaps the NAT64 prefix"))
	}
	if !fakeRangeFits(from, to) {
		errs = append(errs, errors.New("nat64.fakeip.source: range is too wide to allocate ports"))
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return &FakeIPRuntime{Prefix: p, SourceFrom: from, SourceTo: to, TTL: ttl, MaxEntries: in.MaxEntries}, nil
}

func parseFakePrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil:
		return netip.Prefix{}, fmt.Errorf("%q is not an IPv6 prefix: %v", s, err)
	case !isIPv6(p.Addr()) || p.Addr().Zone() != "":
		return netip.Prefix{}, fmt.Errorf("%q must be an IPv6 prefix", s)
	case p.Bits() < 64 || p.Bits() > 120:
		return netip.Prefix{}, fmt.Errorf("%q has length /%d: want /64 to /120", s, p.Bits())
	case p.Masked() != p:
		return netip.Prefix{}, fmt.Errorf("%q has bits set beyond /%d", s, p.Bits())
	}
	return p, nil
}

func parseFakeSource(s string) (from, to netip.Addr, err error) {
	if s == "" {
		return netip.Addr{}, netip.Addr{}, errors.New("required")
	}
	if strings.Contains(s, "/") {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("%q is a CIDR prefix, want one IPv6 address or an inclusive start-end", s)
	}
	left, right, ranged := strings.Cut(s, "-")
	if !ranged {
		a, err := parseFakeSourceAddr(s)
		if err != nil {
			return netip.Addr{}, netip.Addr{}, err
		}
		return a, a, nil
	}
	if left == "" || right == "" || strings.Contains(right, "-") {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("%q is not an IPv6 address or an inclusive start-end", s)
	}
	a, err1 := parseFakeSourceAddr(left)
	b, err2 := parseFakeSourceAddr(right)
	if err1 != nil {
		return netip.Addr{}, netip.Addr{}, err1
	}
	if err2 != nil {
		return netip.Addr{}, netip.Addr{}, err2
	}
	if b.Compare(a) < 0 {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("%q is reversed", s)
	}
	return a, b, nil
}

func parseFakeSourceAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !fakeSourceAddrOK(a) {
		return netip.Addr{}, fmt.Errorf("%q is not an IPv6 unicast address", s)
	}
	return a, nil
}

func fakeSourceAddrOK(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.Zone() == "" && !a.IsMulticast() && !a.IsLoopback() && !a.IsUnspecified()
}

func fakeRangeOverlaps(from, to netip.Addr, p netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	p = p.Masked()
	if p.Contains(from) || p.Contains(to) {
		return true
	}
	a := p.Addr()
	return from.Compare(a) <= 0 && a.Compare(to) <= 0
}

// fakeRangeFits reports whether the inclusive range can be numbered into the
// port window without the slot index overflowing uint64. A whole /64 does not.
func fakeRangeFits(from, to netip.Addr) bool {
	fb, tb := from.As16(), to.As16()
	hiF := be64(fb[:8])
	hiT := be64(tb[:8])
	loF := be64(fb[8:])
	loT := be64(tb[8:])
	var delta uint64
	switch {
	case hiT == hiF && loT >= loF:
		delta = loT - loF
	case hiT == hiF+1 && loT < loF:
		delta = (math.MaxUint64 - loF + 1) + loT
	default:
		return false
	}
	if delta == math.MaxUint64 {
		return false
	}
	nAddr := delta + 1
	const nPort = uint64(65535 - 1024 + 1)
	return nAddr <= math.MaxUint64/nPort
}

func be64(b []byte) uint64 {
	var n uint64
	for _, c := range b {
		n = n<<8 | uint64(c)
	}
	return n
}

// parsePool accepts one IPv4 address or an inclusive start-end. Empty, IPv6,
// a CIDR prefix and a reversed range are errors. The caller names the field.
func parsePool(s string) (from, to netip.Addr, err error) {
	if s == "" {
		return netip.Addr{}, netip.Addr{}, errors.New("required")
	}
	if strings.Contains(s, "/") {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("%q is a CIDR prefix, want one IPv4 address or an inclusive start-end", s)
	}
	left, right, ranged := strings.Cut(s, "-")
	if !ranged {
		a, err := parsePoolAddr(s)
		if err != nil {
			return netip.Addr{}, netip.Addr{}, err
		}
		return a, a, nil
	}
	if left == "" || right == "" || strings.Contains(right, "-") {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("%q is not an IPv4 address or an inclusive start-end", s)
	}
	a, err1 := parsePoolAddr(left)
	b, err2 := parsePoolAddr(right)
	if err1 != nil {
		return netip.Addr{}, netip.Addr{}, err1
	}
	if err2 != nil {
		return netip.Addr{}, netip.Addr{}, err2
	}
	if b.Compare(a) < 0 {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("%q is reversed", s)
	}
	return a, b, nil
}

func parsePoolAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return netip.Addr{}, fmt.Errorf("%q is not an IPv4 address", s)
	}
	return a, nil
}

// parsePrefix checks a NAT64 prefix: IPv6, /96, no bits set beyond /96, and a zero u octet
// (RFC 6052 section 2.2). The error names the problem only; the caller names the field.
func parsePrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil:
		return netip.Prefix{}, fmt.Errorf("%q is not an IPv6 prefix: %v", s, err)
	case !isIPv6(p.Addr()):
		return netip.Prefix{}, fmt.Errorf("%q must be an IPv6 prefix", s)
	case p.Bits() != 96:
		return netip.Prefix{}, fmt.Errorf("%q has length /%d: only /96 supported", s, p.Bits())
	case p.Masked() != p:
		return netip.Prefix{}, fmt.Errorf("%q has bits set beyond /96", s)
	case !checkUOctet(p):
		return netip.Prefix{}, fmt.Errorf("%q has the u octet (bits 64-71) set: it must be zero (RFC 6052 section 2.2)", s)
	}
	return p, nil
}

// checkUOctet rejects a /96 prefix whose u octet (bits 64-71) is not zero (RFC 6052 section 2.2).
func checkUOctet(p netip.Prefix) bool { return p.Addr().As16()[8] == 0 }

// ParseLogLevel maps debug, info, warn and error to a slog level.
func ParseLogLevel(s string) (slog.Level, error) {
	switch s {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, fmt.Errorf("%q must be debug, info, warn or error", s)
}

func isIPv6(a netip.Addr) bool { return a.Is6() && !a.Is4In6() }
