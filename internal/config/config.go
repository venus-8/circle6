// Package config loads the CUE configuration (schema embedded in the binary), applies per-run flag
// overrides and validates the result. The program never writes the config file.
package config

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"cuelang.org/go/cue"
	"cuelang.org/go/cue/cuecontext"
	"github.com/miekg/dns"
)

//go:embed schema.cue
var schemaSrc string

// Config is the decoded CUE document: raw values, defaults applied, not yet semantically valid.
type Config struct {
	Listen         []Listen   `json:"listen"`
	Upstreams      []Upstream `json:"upstreams"`
	DNS64          DNS64      `json:"dns64"`
	Timeout        string     `json:"timeout"`
	HealthInterval string     `json:"health_interval"`
	Cache          Cache      `json:"cache"`
	Stats          Stats      `json:"stats"`
	LogQueries     bool       `json:"log_queries"`
	LogLevel       string     `json:"log_level"`
	API            API        `json:"api"`
	// Hosts: static local records, name -> IP literals (IPv6 answers AAAA, IPv4 answers A).
	Hosts map[string][]string `json:"hosts,omitempty"`
	// ACME is the optional HTTP-01 account for DoT listeners that set tls.acme.
	// Nil when the section is absent: file cert and key stay the only path.
	ACME *ACME `json:"acme,omitempty"`
}

// Schema defaults for acme.directory and acme.listen. The same strings are in schema.cue;
// an empty value after decode is filled with these so a hand-built Config matches the file.
const (
	defaultACMEDirectory = "https://acme-v02.api.letsencrypt.org/directory"
	defaultACMEListen    = "[::]:80"
)

// ACME is the acme section: contact email, cache directory, ACME directory URL and the
// HTTP-01 listen address. The process may create Cache; it never writes the CUE file.
type ACME struct {
	Email     string `json:"email"`
	Cache     string `json:"cache"`
	Directory string `json:"directory"`
	Listen    string `json:"listen"`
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

// Listen is one entry of the listen list: the string form "[ipv6]:port" (Raw) or an object. Address
// is an IPv6 literal, brackets optional; Port nil means 53 (853 with TLS). A set DNS64 field
// overrides the global dns64 field for this listener; an unset one inherits. TLS set makes the
// listener DNS over TLS (TCP only).
type Listen struct {
	Raw     string
	Address string
	Port    *int
	DNS64   *ListenDNS64
	TLS     *ListenTLS
	object  bool
}

// ListenTLS is the tls object of a DoT listener: PEM file paths, the certificate's DNS name (the DDR
// target) and whether DDR advertises this listener. DDR true comes from the schema default.
// ACME true forbids Cert and Key; the key pair is not loaded and the acme section is required.
type ListenTLS struct {
	Cert string `json:"cert,omitempty"`
	Key  string `json:"key,omitempty"`
	Name string `json:"name"`
	DDR  bool   `json:"ddr"`
	ACME bool   `json:"acme,omitempty"`
}

// ListenDNS64 is the per-listener DNS64 override. A nil field inherits the global value.
// IgnoreNative does not turn DNS64 on.
// Rules, when non-nil (even empty), replaces the global rule list whole.
type ListenDNS64 struct {
	Enabled      *bool  `json:"enabled,omitempty"`
	Prefix       string `json:"prefix,omitempty"`
	IgnoreNative *bool  `json:"ignore_native,omitempty"`
	// NegativeMaxTTL nil inherits the global cap. 0 turns the cap off on this listener.
	// omitempty hides nil, not a pointer to 0, so "off" stays visible in GET /v1/config (#281).
	NegativeMaxTTL *int   `json:"negative_max_ttl,omitempty"`
	Rules          []Rule `json:"rules,omitempty"`
}

// Rule gives the domains and their subdomains their own synthesis prefix. A nil IgnoreNative keeps
// the DNS64 mode's value for those names. A rule applies only where DNS64 is on; it does not turn it on.
// Lists name runtime domain lists (#265, #296) whose domains join Domains.
// A dns64.lists file seeds the list at startup; the API then changes the memory copy.
// NoA answers A for a matched name with NODATA and strips ipv4hint and ipv6hint from HTTPS
// and SVCB. False, the zero value, leaves those types unchanged (#295).
type Rule struct {
	Domains      []string `json:"domains"`
	Lists        []string `json:"lists,omitempty"`
	Prefix       string   `json:"prefix"`
	IgnoreNative *bool    `json:"ignore_native,omitempty"`
	Route        *Route   `json:"route,omitempty"`
	MaxTTL       *int     `json:"max_ttl"` // seconds; nil before defaults means defaultTTLCap; 0 is off (#281)
	NoA          bool     `json:"no_a,omitempty"`
	DualStack    *bool    `json:"dual_stack,omitempty"` // nil inherits dns64.fakeip.dual_stack; false keeps A synthesis; true fakes even when the global key is false (#302)
}

// Route is a rule's route object (#272): a /128 route per native AAAA answered for the rule's names,
// installed into routing table Table over Dev, through the IPv6 gateway Via when set. Linux only.
type Route struct {
	Table uint32 `json:"table"`
	Dev   string `json:"dev"`
	Via   string `json:"via,omitempty"`
}

// RuntimeRoute is a validated Route: Table 1..4294967295, Dev non-empty, Via invalid when unset.
type RuntimeRoute struct {
	Table uint32
	Dev   string
	Via   netip.Addr
}

// RuntimeRule is a validated Rule: Domains are lower-case FQDNs, Lists are valid list names without
// duplicates, Prefix is a valid /96.
type RuntimeRule struct {
	Domains      []string
	Lists        []string
	Prefix       netip.Prefix
	IgnoreNative *bool
	Route        *RuntimeRoute // nil: no routes for this rule
	MaxTTL       uint32        // 0: cap off. An absent config field is defaultTTLCap before this is set (#281)
	NoA          bool          // false when absent (#295)
	DualStack    *bool         // nil inherits dns64.fakeip.dual_stack (#302)
}

// listNameRE is the shape of a list name: a path segment of /v1/lists/<name>.
var listNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// UnmarshalJSON decodes the string form or the object form (CUE decoding goes through it).
func (l *Listen) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*l = Listen{Raw: s}
		return nil
	}
	var o struct {
		Address string       `json:"address"`
		Port    *int         `json:"port"`
		DNS64   *ListenDNS64 `json:"dns64"`
		TLS     *ListenTLS   `json:"tls"`
	}
	if err := json.Unmarshal(b, &o); err != nil {
		return err
	}
	*l = Listen{Address: o.Address, Port: o.Port, DNS64: o.DNS64, TLS: o.TLS, object: true}
	return nil
}

// MarshalJSON writes the form the entry was given in: a string stays a string, an object an object.
func (l Listen) MarshalJSON() ([]byte, error) {
	if !l.object {
		return json.Marshal(l.Raw)
	}
	return json.Marshal(struct {
		Address string       `json:"address"`
		Port    *int         `json:"port,omitempty"`
		DNS64   *ListenDNS64 `json:"dns64,omitempty"`
		TLS     *ListenTLS   `json:"tls,omitempty"`
	}{l.Address, l.Port, l.DNS64, l.TLS})
}

// Cache configures the answer cache; MaxMB 0 disables it.
type Cache struct {
	MaxMB int `json:"max_mb"`
}

// Stats configures optional counters. Enabled is the start state of metrics (counters behind
// /v1/metrics, /v1/top, /v1/errors and /v1/clients; switchable at runtime); Clients is the per-client
// transport table behind /v1/clients and applies only while metrics are on.
type Stats struct {
	Enabled bool `json:"enabled"`
	Clients bool `json:"clients"`
}

// Upstream is one resolver. Address is an IPv6 literal without brackets; Port nil means the
// protocol default (53 udp and tcp, 853 tls).
type Upstream struct {
	Address  string `json:"address"`
	Port     *int   `json:"port,omitempty"`
	Protocol string `json:"protocol"`
	TLSName  string `json:"tls_name,omitempty"`
}

// FakeIP is dns64.fakeip (#233). Prefix is an IPv6 CIDR of length 64..120. TTL is a Go duration,
// default 10m. DualStack (#300) also fakes a name that has an A; false keeps A synthesis.
// NAT64 is the circle6-nat64 API that learns each fake address; CA is a PEM file,
// not the certificate bytes. The block is absent when the feature is off.
type FakeIP struct {
	Prefix    string      `json:"prefix"`
	TTL       string      `json:"ttl"`
	DualStack bool        `json:"dual_stack"`
	NAT64     FakeIPNAT64 `json:"nat64"`
}

// FakeIPNAT64 is the nat64 API address and the CA that verifies its certificate.
type FakeIPNAT64 struct {
	API string `json:"api"`
	CA  string `json:"ca"`
}

// RuntimeFakeIP is a validated FakeIP. Roots is the parsed CA; it is not part of /v1/config.
// DualStack is dns64.fakeip.dual_stack (#300).
type RuntimeFakeIP struct {
	Prefix    netip.Prefix
	TTL       time.Duration
	DualStack bool
	API       string
	CA        string
	Roots     *x509.CertPool
}

// ListFile is one dns64.lists entry (#296): the file that seeds the named list at startup.
// File is the path as written. A relative path is resolved against the config file's
// directory when the process reads it. The program never writes the file.
type ListFile struct {
	File string `json:"file"`
}

// DNS64 is on by default with the RFC 6052 well-known prefix; Prefix is not validated when disabled.
// IgnoreNative defaults false (a real AAAA passes through) and does not turn DNS64 on.
// Rules are the per-domain prefixes of every listener that sets none of its own.
// ListFiles nil means no list is seeded from a file. FakeIP nil means the feature is off.
type DNS64 struct {
	Enabled        bool                `json:"enabled"`
	Prefix         string              `json:"prefix"`
	IgnoreNative   bool                `json:"ignore_native"`
	NegativeMaxTTL *int                `json:"negative_max_ttl"` // seconds; nil before defaults means defaultTTLCap; 0 is off (#281)
	Rules          []Rule              `json:"rules,omitempty"`
	ListFiles      map[string]ListFile `json:"lists,omitempty"`
	FakeIP         *FakeIP             `json:"fakeip,omitempty"`
}

// Runtime is the validated form of Config, ready for wiring.
type Runtime struct {
	Listen         []Listener
	Upstreams      []RuntimeUpstream
	Timeout        time.Duration
	HealthInterval time.Duration
	CacheMB        int // 0 means no cache
	ClientStats    bool
	Metrics        bool // stats.enabled: start state of metrics
	LogQueries     bool
	LogLevel       slog.Level
	Hosts          map[string][]netip.Addr // lower-case FQDN -> addresses; nil when none
	ACME           *RuntimeACME            // nil unless a listener set tls.acme
	FakeIP         *RuntimeFakeIP          // nil when dns64.fakeip is absent (#233)
}

// RuntimeACME is the validated acme section plus the host whitelist (tls.name of each
// listener with tls.acme, lower-case, no trailing dot, config order, duplicates dropped).
type RuntimeACME struct {
	Email     string
	Cache     string
	Directory string
	Listen    string
	Names     []string
}

// Listener is a validated Listen entry with its effective DNS64 mode.
type Listener struct {
	Addr           netip.AddrPort
	Prefix         netip.Prefix  // invalid (zero) when DNS64 is off for this listener
	TLS            *ListenerTLS  // nil: plain DNS
	IgnoreNative   bool          // false when DNS64 is off for this listener
	Rules          []RuntimeRule // nil when DNS64 is off or no rule applies
	NegativeMaxTTL uint32        // SOA cap for NODATA and NXDOMAIN; 0 means off. Absent config is defaultTTLCap; a listener 0 wins. Set even when DNS64 is off (#281)
}

// ListenerTLS is the validated tls object. Name is a lower-case FQDN. Config holds the
// loaded key pair, or stays nil when ACME is true (the caller sets GetCertificate).
type ListenerTLS struct {
	Name   string
	DDR    bool
	ACME   bool
	Config *tls.Config // Certificates only; the server adds ALPN and the minimum version
}

// RuntimeUpstream is a validated Upstream.
type RuntimeUpstream struct {
	Addr    netip.AddrPort
	TLS     bool
	TCP     bool // plain DNS over TCP only
	TLSName string
}

// Load reads a CUE file, unifies it with the embedded schema and decodes it.
func Load(path string) (*Config, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return Parse(path, src)
}

// Default is the schema defaults with no file: no upstream, so it needs flags before Validate.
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

// Overrides carry the command-line flags; a zero field means the flag was not given.
type Overrides struct {
	Listen         []string // replaces the config list
	Upstream       []string // replaces the config list; forms accepted by ParseUpstream
	DNS64          *bool    // --dns64: explicit on/off of the global mode, wins over DNS64Prefix; a listener's own field wins over it
	DNS64Prefix    string   // sets the global prefix and turns DNS64 on unless DNS64 is explicitly false
	Timeout        string
	HealthInterval string
	CacheMB        *int
	ClientStats    *bool // --client-stats: explicit on/off of stats.clients
	Metrics        *bool // --metrics: explicit on/off of stats.enabled
	LogQueries     *bool
	LogLevel       string
}

// Apply replaces config values with the flags that were given, for this run only.
func (c *Config) Apply(o Overrides) error {
	if len(o.Listen) > 0 {
		c.Listen = make([]Listen, 0, len(o.Listen))
		for _, s := range o.Listen {
			c.Listen = append(c.Listen, Listen{Raw: s})
		}
	}
	if len(o.Upstream) > 0 {
		ups := make([]Upstream, 0, len(o.Upstream))
		for _, s := range o.Upstream {
			u, err := ParseUpstream(s)
			if err != nil {
				return fmt.Errorf("--upstream %q: %w", s, err)
			}
			ups = append(ups, u)
		}
		c.Upstreams = ups
	}
	if o.DNS64Prefix != "" {
		c.DNS64.Prefix = o.DNS64Prefix
		c.DNS64.Enabled = true
	}
	if o.DNS64 != nil {
		c.DNS64.Enabled = *o.DNS64
	}
	if o.Timeout != "" {
		c.Timeout = o.Timeout
	}
	if o.HealthInterval != "" {
		c.HealthInterval = o.HealthInterval
	}
	if o.CacheMB != nil {
		c.Cache.MaxMB = *o.CacheMB
	}
	if o.ClientStats != nil {
		c.Stats.Clients = *o.ClientStats
	}
	if o.Metrics != nil {
		c.Stats.Enabled = *o.Metrics
	}
	if o.LogQueries != nil {
		c.LogQueries = *o.LogQueries
	}
	if o.LogLevel != "" {
		c.LogLevel = o.LogLevel
	}
	return nil
}

// ParseUpstream parses udp://[addr][:port], tcp://[addr][:port] and tls://[addr][:port]#tls_name.
// A zone inside the brackets may be raw ([fe80::1%eth0]) or RFC 6874 ([fe80::1%25eth0]).
func ParseUpstream(s string) (Upstream, error) {
	u, err := url.Parse(escapeRawIPv6Zone(s))
	if err != nil {
		return Upstream{}, err
	}
	if u.Scheme != "udp" && u.Scheme != "tcp" && u.Scheme != "tls" {
		return Upstream{}, errors.New(`scheme must be "udp", "tcp" or "tls"`)
	}
	if u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
		return Upstream{}, errors.New("want <udp|tcp|tls>://[ipv6][:port][#tls_name]")
	}
	if u.Scheme != "tls" && u.Fragment != "" {
		return Upstream{}, errors.New("#tls_name is only valid for tls")
	}
	up := Upstream{Address: u.Hostname(), Protocol: u.Scheme, TLSName: u.Fragment}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return Upstream{}, fmt.Errorf("port %q is not a number", p)
		}
		up.Port = &n
	}
	return up, nil
}

// escapeRawIPv6Zone rewrites the one raw zone introducer inside an IPv6 literal
// ([fe80::1%eth0] -> [fe80::1%25eth0]) so url.Parse accepts it. %25 is already the
// RFC 6874 encoding of that introducer and is left as written; a later % in the
// zone stays for url.Parse. A % outside the brackets is not rewritten.
func escapeRawIPv6Zone(s string) string {
	open := strings.IndexByte(s, '[')
	if open < 0 {
		return s
	}
	rel := strings.IndexByte(s[open:], ']')
	if rel < 0 {
		return s
	}
	inside := s[open+1 : open+rel]
	i := strings.IndexByte(inside, '%')
	if i < 0 || strings.HasPrefix(inside[i:], "%25") {
		return s
	}
	at := open + 1 + i
	return s[:at] + "%25" + s[at+1:]
}

// Validate checks the semantic rules and returns the typed form. Every violation names its field.
func (c *Config) Validate() (*Runtime, error) {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	rt := &Runtime{LogQueries: c.LogQueries, ClientStats: c.Stats.Clients, Metrics: c.Stats.Enabled}
	c.validateACME(fail)
	validateListFiles(c.DNS64.ListFiles, fail)

	if len(c.Listen) == 0 {
		fail("listen: at least one address is required")
	}

	globalPrefix, globalErr := parsePrefix(c.DNS64.Prefix)
	globalRules := validateRules(c.DNS64.Rules, "dns64.rules", fail)
	globalNeg, _ := capSeconds(c.DNS64.NegativeMaxTTL, defaultTTLCap, "dns64.negative_max_ttl", fail)
	globalReported := false
	seen := map[netip.AddrPort]int{}
	seenACME := map[string]struct{}{}
	var acmeNames []string
	for i, l := range c.Listen {
		ap, ok := l.addrPort(i, fail)
		var lt *ListenerTLS
		if l.TLS != nil {
			var tok bool
			if lt, tok = l.TLS.validate(i, c.ACME != nil, fail); !tok {
				ok = false
			}
		}
		if !ok {
			continue
		}
		if prev, dup := seen[ap]; dup && ap.Port() != 0 {
			fail("listen[%d]: %s duplicates listen[%d]", i, ap, prev)
			continue
		}
		seen[ap] = i

		enabled, prefix, perr, field := c.DNS64.Enabled, globalPrefix, globalErr, "dns64.prefix"
		ignoreNative := c.DNS64.IgnoreNative
		rules := globalRules
		neg := globalNeg
		if d := l.DNS64; d != nil {
			if d.NegativeMaxTTL != nil {
				if n, okCap := capSeconds(d.NegativeMaxTTL, 0, fmt.Sprintf("listen[%d].dns64.negative_max_ttl", i), fail); okCap {
					neg = n
				}
			}
			if d.Rules != nil {
				rules = validateRules(d.Rules, fmt.Sprintf("listen[%d].dns64.rules", i), fail)
			}
			if d.Prefix != "" {
				prefix, perr = parsePrefix(d.Prefix)
				field = fmt.Sprintf("listen[%d].dns64.prefix", i)
				enabled = true // prefix alone turns DNS64 on; it does not set ignore_native
			}
			if d.Enabled != nil {
				enabled = *d.Enabled
			}
			if d.IgnoreNative != nil {
				ignoreNative = *d.IgnoreNative
			}
		}
		ln := Listener{Addr: ap, TLS: lt, NegativeMaxTTL: neg}
		switch {
		case !enabled:
			// IgnoreNative stays false: the mode applies only while this listener's DNS64 is on.
		case perr != nil:
			if field != "dns64.prefix" || !globalReported {
				fail("%s: %v", field, perr)
				globalReported = globalReported || field == "dns64.prefix"
			}
			continue
		default:
			ln.Prefix = prefix
			ln.IgnoreNative = ignoreNative
			ln.Rules = rules
		}
		rt.Listen = append(rt.Listen, ln)
		if lt != nil && lt.ACME && lt.Name != "" {
			name := strings.TrimSuffix(lt.Name, ".")
			if _, dup := seenACME[name]; name != "" && !dup {
				seenACME[name] = struct{}{}
				acmeNames = append(acmeNames, name)
			}
		}
	}
	checkRouteTables(rt.Listen, fail)
	if len(acmeNames) > 0 && c.ACME != nil {
		rt.ACME = &RuntimeACME{
			Email: c.ACME.Email, Cache: c.ACME.Cache,
			Directory: c.ACME.Directory, Listen: c.ACME.Listen, Names: acmeNames,
		}
	}
	if c.DNS64.Enabled && globalErr != nil && !globalReported {
		fail("dns64.prefix: %v", globalErr)
	}

	if len(c.Upstreams) == 0 {
		fail("upstreams: at least one upstream is required (config file or --upstream)")
	}
	for i, u := range c.Upstreams {
		addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(u.Address, "["), "]"))
		ru := RuntimeUpstream{TLSName: u.TLSName}
		ok := true
		switch {
		case err != nil:
			fail("upstreams[%d].address: %q is not an IPv6 literal", i, u.Address)
			ok = false
		case !isIPv6(addr):
			fail("upstreams[%d].address: %q must be an IPv6 address (IPv4 and IPv4-mapped are not allowed)", i, u.Address)
			ok = false
		}
		port := 53
		switch u.Protocol {
		case "udp":
		case "tcp":
			ru.TCP = true
		case "tls":
			ru.TLS = true
			port = 853
			if u.TLSName == "" {
				fail("upstreams[%d].tls_name: required when protocol is tls", i)
				ok = false
			}
		default:
			fail("upstreams[%d].protocol: %q must be udp, tcp or tls", i, u.Protocol)
			ok = false
		}
		if u.Port != nil {
			port = *u.Port
			if port < 1 || port > 65535 {
				fail("upstreams[%d].port: %d out of range", i, port)
				ok = false
			}
		}
		if ok {
			ru.Addr = netip.AddrPortFrom(addr, uint16(port))
			rt.Upstreams = append(rt.Upstreams, ru)
		}
	}

	d, err := time.ParseDuration(c.Timeout)
	if err != nil || d <= 0 {
		fail("timeout: %q is not a positive duration (for example 2s)", c.Timeout)
	}
	rt.Timeout = d

	hi, err := time.ParseDuration(c.HealthInterval)
	if err != nil || hi <= 0 {
		fail("health_interval: %q is not a positive duration (for example 5m)", c.HealthInterval)
	}
	rt.HealthInterval = hi

	if c.Cache.MaxMB < 0 {
		fail("cache.max_mb: %d must be 0 (cache off) or more", c.Cache.MaxMB)
	}
	rt.CacheMB = c.Cache.MaxMB

	if rt.LogLevel, err = ParseLogLevel(c.LogLevel); err != nil {
		fail("log_level: %v", err)
	}

	rt.Hosts = validateHosts(c.Hosts, fail)
	if c.DNS64.FakeIP != nil {
		if fip, ok := validateFakeIP(*c.DNS64.FakeIP, c.API.JWTKey, fail); ok {
			rt.FakeIP = fip
		}
	}

	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return rt, nil
}

// addrPort validates one listen entry (index i for messages) and returns its address and port.
func (l Listen) addrPort(i int, fail func(string, ...any)) (netip.AddrPort, bool) {
	if !l.object {
		ap, err := netip.ParseAddrPort(l.Raw)
		switch {
		case err != nil:
			fail("listen[%d]: %q is not [ipv6]:port: %v", i, l.Raw, err)
		case !isIPv6(ap.Addr()):
			fail("listen[%d]: %q must be an IPv6 address (IPv4 and IPv4-mapped are not allowed)", i, l.Raw)
		default:
			return ap, true
		}
		return netip.AddrPort{}, false
	}
	addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(l.Address, "["), "]"))
	ok := true
	switch {
	case err != nil:
		fail("listen[%d].address: %q is not an IPv6 literal", i, l.Address)
		ok = false
	case !isIPv6(addr):
		fail("listen[%d].address: %q must be an IPv6 address (IPv4 and IPv4-mapped are not allowed)", i, l.Address)
		ok = false
	}
	port := 53
	if l.TLS != nil {
		port = 853
	}
	if l.Port != nil {
		port = *l.Port
		if port < 1 || port > 65535 {
			fail("listen[%d].port: %d out of range", i, port)
			ok = false
		}
	}
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, uint16(port)), true
}

// notNameChar reports a rune outside letters, digits, '-', '_' and '.', the only ones tls.name may use.
func notNameChar(r rune) bool {
	letter := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
	return !letter && (r < '0' || r > '9') && r != '-' && r != '_' && r != '.'
}

// validate checks the tls object of listen[i]. A file listener loads the key pair.
// An ACME listener leaves Config nil: cert and key are forbidden, and the acme section
// (acmeSection) is required. The caller sets GetCertificate before the listener opens.
func (t ListenTLS) validate(i int, acmeSection bool, fail func(string, ...any)) (*ListenerTLS, bool) {
	ok := true
	if t.ACME {
		if !acmeSection {
			fail("acme: required when listen[%d].tls.acme is true", i)
			ok = false
		}
		if t.Cert != "" {
			fail("listen[%d].tls.cert: forbidden when acme is true", i)
			ok = false
		}
		if t.Key != "" {
			fail("listen[%d].tls.key: forbidden when acme is true", i)
			ok = false
		}
	} else {
		for _, f := range []struct{ name, val string }{{"cert", t.Cert}, {"key", t.Key}} {
			if f.val == "" {
				fail("listen[%d].tls.%s: required", i, f.name)
				ok = false
			}
		}
	}
	if t.Name == "" {
		fail("listen[%d].tls.name: required", i)
		ok = false
	}
	rt := &ListenerTLS{DDR: t.DDR, ACME: t.ACME}
	if t.Name != "" {
		if labels, valid := dns.IsDomainName(t.Name); !valid || labels == 0 || t.Name == "." || strings.ContainsFunc(t.Name, notNameChar) {
			fail("listen[%d].tls.name: %q is not a domain name", i, t.Name)
			ok = false
		} else {
			rt.Name = strings.ToLower(dns.Fqdn(t.Name))
		}
	}
	if !t.ACME && t.Cert != "" && t.Key != "" {
		pair, err := tls.LoadX509KeyPair(t.Cert, t.Key)
		if err != nil {
			fail("listen[%d].tls: load key pair: %v", i, err)
			ok = false
		}
		rt.Config = &tls.Config{Certificates: []tls.Certificate{pair}}
	}
	return rt, ok
}

// validateACME checks the acme section when it is present. An absent section is the
// file-certificate path and is not an error here; a listener with tls.acme reports that itself.
func (c *Config) validateACME(fail func(string, ...any)) {
	a := c.ACME
	if a == nil {
		return
	}
	if a.Email == "" {
		fail("acme.email: required")
	}
	if a.Cache == "" {
		fail("acme.cache: required")
	}
	if a.Directory == "" {
		a.Directory = defaultACMEDirectory
	}
	if a.Listen == "" {
		a.Listen = defaultACMEListen
	}
	if err := checkACMEListen(a.Listen); err != nil {
		fail("acme.listen: %v", err)
	}
}

// checkACMEListen accepts only an IPv6 literal with a port. A hostname or an IPv4
// address, including 127.0.0.1 and 0.0.0.0, is an error. The socket is opened later.
func checkACMEListen(s string) error {
	ap, err := netip.ParseAddrPort(s)
	switch {
	case err != nil:
		return fmt.Errorf("%q is not an IPv6 literal", s)
	case !isIPv6(ap.Addr()):
		return fmt.Errorf("%q must be an IPv6 address (IPv4 and IPv4-mapped are not allowed)", s)
	}
	return nil
}

// ttlSecondsMax is the schema ceiling for max_ttl and negative_max_ttl (7 days, #281).
// defaultTTLCap is the cap when the field is absent. 0 in the config turns that cap off.
// The same numbers are the schema bounds and the schema default. A listener's
// negative_max_ttl has no default of its own: absent inherits the global value.
const (
	ttlSecondsMax = 604800
	defaultTTLCap = 60
)

// capSeconds validates a TTL cap in seconds. A nil pointer takes fallback (defaultTTLCap
// for a rule or the global negative cap). 0 is off. An out-of-range value is reported on
// field and ok is false; Validate then fails.
func capSeconds(v *int, fallback uint32, field string, fail func(string, ...any)) (uint32, bool) {
	if v == nil {
		return fallback, true
	}
	if *v < 0 || *v > ttlSecondsMax {
		fail("%s: %d out of range (0..%d)", field, *v, ttlSecondsMax)
		return 0, false
	}
	return uint32(*v), true
}

// validateListFiles checks dns64.lists keys and paths. A bad key or an empty file fails
// the load naming dns64.lists.<name>. The file itself is opened later, at startup.
func validateListFiles(files map[string]ListFile, fail func(string, ...any)) {
	if len(files) == 0 {
		return
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		if !listNameRE.MatchString(n) {
			fail("dns64.lists.%s: %q is not a list name (lower-case letters, digits and '-', 1 to 63 characters, not starting with '-')", n, n)
		}
		if files[n].File == "" {
			fail("dns64.lists.%s.file: required", n)
		}
	}
}

// validateRules checks each rule of the list named field and returns the runtime form. Every
// violation names its element (field[i].prefix, field[i].domains[j]); a rule with a violation is
// left out of the result and the reported error fails Validate.
func validateRules(rules []Rule, field string, fail func(string, ...any)) []RuntimeRule {
	var out []RuntimeRule
	for i, r := range rules {
		ok := true
		rr := RuntimeRule{IgnoreNative: r.IgnoreNative, NoA: r.NoA, DualStack: r.DualStack}
		if n, okCap := capSeconds(r.MaxTTL, defaultTTLCap, fmt.Sprintf("%s[%d].max_ttl", field, i), fail); !okCap {
			ok = false
		} else {
			rr.MaxTTL = n
		}
		p, err := parsePrefix(r.Prefix)
		if err != nil {
			fail("%s[%d].prefix: %v", field, i, err)
			ok = false
		}
		rr.Prefix = p
		if r.Route != nil {
			rr.Route = validateRoute(*r.Route, fmt.Sprintf("%s[%d].route", field, i), fail)
			ok = ok && rr.Route != nil
		}
		if len(r.Domains) == 0 && len(r.Lists) == 0 {
			fail("%s[%d].domains: at least one domain is required (or a name in lists)", field, i)
			ok = false
		}
		for j, n := range r.Lists {
			if !listNameRE.MatchString(n) {
				fail("%s[%d].lists[%d]: %q is not a list name (lower-case letters, digits and '-', 1 to 63 characters, not starting with '-')", field, i, j, n)
				ok = false
				continue
			}
			if !slices.Contains(rr.Lists, n) {
				rr.Lists = append(rr.Lists, n)
			}
		}
		for j, d := range r.Domains {
			if labels, valid := dns.IsDomainName(d); !valid || labels == 0 || d == "." || strings.ContainsFunc(d, notNameChar) {
				fail("%s[%d].domains[%d]: %q is not a domain name", field, i, j, d)
				ok = false
				continue
			}
			rr.Domains = append(rr.Domains, strings.ToLower(dns.Fqdn(d)))
		}
		if ok {
			out = append(out, rr)
		}
	}
	return out
}

// checkRouteTables fails when two rules use the same routing table with a different dev or via: a route
// is keyed by (table, address), so the egress of a table is one.
func checkRouteTables(listeners []Listener, fail func(string, ...any)) {
	first := map[uint32]*RuntimeRoute{}
	reported := map[uint32]bool{}
	for _, l := range listeners {
		for j, ru := range l.Rules {
			r := ru.Route
			if r == nil {
				continue
			}
			f := first[r.Table]
			if f == nil {
				first[r.Table] = r
				continue
			}
			if (f.Dev != r.Dev || f.Via != r.Via) && !reported[r.Table] {
				reported[r.Table] = true
				fail("listener %s rule %d: route.table %d is used with dev %q via %q and with dev %q via %q: rules sharing a table must share dev and via",
					l.Addr, j, r.Table, f.Dev, f.Via, r.Dev, r.Via)
			}
		}
	}
}

// validateRoute checks a rule's route object; field is its path for messages. It returns nil after
// reporting a violation.
func validateRoute(r Route, field string, fail func(string, ...any)) *RuntimeRoute {
	ok := true
	if r.Table < 1 {
		fail("%s.table: %d must be 1..4294967295", field, r.Table)
		ok = false
	}
	if r.Table == 253 || r.Table == 254 || r.Table == 255 {
		fail("%s.table: %d is a reserved table (253 default, 254 main, 255 local)", field, r.Table)
		ok = false
	}
	if r.Dev == "" {
		fail("%s.dev: required", field)
		ok = false
	}
	out := &RuntimeRoute{Table: r.Table, Dev: r.Dev}
	if r.Via != "" {
		a, err := netip.ParseAddr(r.Via)
		switch {
		case err != nil:
			fail("%s.via: %q is not an IPv6 literal", field, r.Via)
			ok = false
		case !isIPv6(a):
			fail("%s.via: %q must be an IPv6 address (IPv4 and IPv4-mapped are not allowed)", field, r.Via)
			ok = false
		default:
			out.Via = a
		}
	}
	if !ok {
		return nil
	}
	return out
}

// fakeJWTMin is api.MinKeyBytes. config does not import api (api imports config).
const fakeJWTMin = 32

// validateFakeIP checks dns64.fakeip. The CA file is read and must hold a PEM certificate.
// api.jwt_key is required: dns64 signs the bearer token for the nat64 API with it.
func validateFakeIP(f FakeIP, jwtPath string, fail func(string, ...any)) (*RuntimeFakeIP, bool) {
	ok := true
	p, err := parseFakePrefix(f.Prefix)
	if err != nil {
		fail("dns64.fakeip.prefix: %v", err)
		ok = false
	}
	d, err := time.ParseDuration(f.TTL)
	if err != nil || d <= 0 {
		fail("dns64.fakeip.ttl: %q is not a positive duration (for example 10m)", f.TTL)
		ok = false
	}
	apiURL, err := parseFakeAPI(f.NAT64.API)
	if err != nil {
		fail("dns64.fakeip.nat64.api: %v", err)
		ok = false
	}
	pool, err := loadFakeCA(f.NAT64.CA)
	if err != nil {
		fail("dns64.fakeip.nat64.ca: %v", err)
		ok = false
	}
	if err := checkFakeJWT(jwtPath); err != nil {
		fail("%v", err)
		ok = false
	}
	if !ok {
		return nil, false
	}
	return &RuntimeFakeIP{Prefix: p, TTL: d, DualStack: f.DualStack, API: apiURL, CA: f.NAT64.CA, Roots: pool}, true
}

// parseFakePrefix checks an IPv6 prefix of length 64..120 with no host bits set.
func parseFakePrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil:
		return netip.Prefix{}, fmt.Errorf("%q is not an IPv6 prefix: %v", s, err)
	case !isIPv6(p.Addr()):
		return netip.Prefix{}, fmt.Errorf("%q must be an IPv6 prefix", s)
	case p.Bits() < 64 || p.Bits() > 120:
		return netip.Prefix{}, fmt.Errorf("%q has length /%d: want 64..120", s, p.Bits())
	case p.Masked() != p:
		return netip.Prefix{}, fmt.Errorf("%q has bits set beyond /%d", s, p.Bits())
	}
	return p, nil
}

// parseFakeAPI accepts only https://[ipv6]:port. The returned URL has no trailing slash.
func parseFakeAPI(s string) (string, error) {
	u, err := url.Parse(s)
	bad := err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Port() == "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil
	if bad {
		return "", fmt.Errorf("%q is not https://[ipv6]:port", s)
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil || !isIPv6(addr) || addr.Zone() != "" {
		return "", fmt.Errorf("%q must use an IPv6 address", s)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("%q has a bad port", s)
	}
	return "https://" + netip.AddrPortFrom(addr, uint16(port)).String(), nil
}

// loadFakeCA reads a PEM file of CA certificates. The bytes are not kept on Config, so /v1/config
// shows the path only.
func loadFakeCA(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, errors.New("required")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("no certificate in %s", path)
	}
	return pool, nil
}

// checkFakeJWT requires api.jwt_key when fakeip is set: a readable file of at least fakeJWTMin bytes.
func checkFakeJWT(path string) error {
	if path == "" {
		return errors.New("api.jwt_key: required with dns64.fakeip")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("api.jwt_key: %w", err)
	}
	n := len(bytes.TrimRight(b, " \t\r\n"))
	if n < fakeJWTMin {
		return fmt.Errorf("api.jwt_key: key is %d bytes after trimming, need at least %d", n, fakeJWTMin)
	}
	return nil
}

// parsePrefix checks a DNS64 prefix: IPv6, /96, no bits set beyond /96. The error names the
// problem only; the caller names the field.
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
