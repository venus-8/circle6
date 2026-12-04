// Command circle6-dns64 is an IPv6-only DNS forwarder with UDP, TCP and DoT upstreams and DNS64 on by default.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/venus-8/circle6/internal/acme"
	"github.com/venus-8/circle6/internal/api"
	"github.com/venus-8/circle6/internal/cache"
	"github.com/venus-8/circle6/internal/capture"
	"github.com/venus-8/circle6/internal/config"
	"github.com/venus-8/circle6/internal/ddr"
	"github.com/venus-8/circle6/internal/dns64"
	"github.com/venus-8/circle6/internal/hosts"
	"github.com/venus-8/circle6/internal/server"
	"github.com/venus-8/circle6/internal/upstream"
	"github.com/venus-8/circle6/internal/version"
)

const shutdownGrace = 5 * time.Second

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// stringList is a repeatable string flag.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

type args struct {
	o           config.Overrides
	configPath  string
	apiListen   string
	issueToken  bool
	tokenTTL    time.Duration
	showVersion bool
}

// parseArgs parses the command line; configPath may be empty.
func parseArgs(argv []string, stderr io.Writer) (a args, err error) {
	fs := flag.NewFlagSet("circle6-dns64", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var listen, upstreams stringList
	o := &a.o
	fs.StringVar(&a.configPath, "config", "", "CUE config file (optional); flags override it for this run")
	fs.Var(&listen, "listen", "listen address [ipv6]:port, repeatable; replaces the config list (object entries with per-listener DNS64 are config-file only)")
	fs.Var(&upstreams, "upstream", "upstream udp://[ipv6][:port], tcp://[ipv6][:port] or tls://[ipv6][:port]#tls_name, repeatable; replaces the config list")
	fs.StringVar(&o.DNS64Prefix, "dns64-prefix", "", "global NAT64 /96 prefix (default 64:ff9b::/96); turns DNS64 on unless --dns64=false; per-listener dns64 fields in the config file win")
	fs.StringVar(&o.Timeout, "timeout", "", "timeout per upstream attempt, for example 2s")
	fs.StringVar(&o.HealthInterval, "health-interval", "", "how often every upstream is probed, for example 5m")
	cacheMB := fs.Int("cache-mb", 0, "answer cache size limit in MB; 0 disables the cache")
	clientStats := fs.Bool("client-stats", true, "per-client transport counts and /v1/clients on or off for this run (default on; --client-stats=false turns them off); applies while metrics are on")
	metrics := fs.Bool("metrics", false, "counters behind /v1/metrics, /v1/top, /v1/errors and /v1/clients and the per-minute debug stats line, on at start (default off; switchable at runtime through /v1/runtime)")
	dns64On := fs.Bool("dns64", true, "DNS64 on or off for this run (default on; --dns64=false turns it off)")
	logQueries := fs.Bool("log-queries", false, "log one line per query")
	fs.StringVar(&o.LogLevel, "log-level", "", "debug, info, warn or error")
	fs.StringVar(&a.apiListen, "api-listen", "", "read-only HTTPS API on [ipv6]:port (one address, never [::]); needs api.tls_cert, api.tls_key and api.jwt_key in the config; off when not given")
	fs.BoolVar(&a.issueToken, "issue-token", false, "print one API JWT signed with api.jwt_key of --config, then exit")
	fs.DurationVar(&a.tokenTTL, "token-ttl", api.DefaultTokenTTL, "lifetime of the token --issue-token prints")
	fs.BoolVar(&a.showVersion, "version", false, "print version, commit and build time, then exit")
	if err = fs.Parse(argv); err != nil {
		return a, err
	}
	if fs.NArg() > 0 {
		return a, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	o.Listen, o.Upstream = listen, upstreams
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "dns64":
			o.DNS64 = dns64On
		case "client-stats":
			o.ClientStats = clientStats
		case "metrics":
			o.Metrics = metrics
		case "log-queries":
			o.LogQueries = logQueries
		case "cache-mb":
			o.CacheMB = cacheMB
		}
	})
	return a, nil
}

func run(ctx context.Context, argv []string, stdout, stderr io.Writer) int {
	a, err := parseArgs(argv, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		return 2
	}
	if a.showVersion {
		_, _ = fmt.Fprintf(stdout, "circle6-dns64 %s build=%s commit=%s ref=%s built=%s %s\n",
			version.Version, version.Build, version.Commit, version.Ref, version.BuiltAt, version.GoVersion())
		return 0
	}
	if a.issueToken {
		tok, err := api.IssueToken(a.configPath, a.tokenTTL, time.Now())
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "circle6-dns64: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, tok)
		return 0
	}
	if err := serve(ctx, a, stdout); err != nil {
		_, _ = fmt.Fprintf(stderr, "circle6-dns64: %v\n", err)
		return 1
	}
	return 0
}

// dns64Rule copies a validated rule into the resolver, NoA and DualStack included (#295, #302).
// The caller sets Route. A nil DualStack inherits the process fakeip flag.
func dns64Rule(ru config.RuntimeRule) dns64.Rule {
	return dns64.Rule{
		Domains: ru.Domains, Lists: ru.Lists, Prefix: ru.Prefix,
		IgnoreNative: ru.IgnoreNative, MaxTTL: ru.MaxTTL, NoA: ru.NoA,
		DualStack: ru.DualStack,
	}
}

func serve(ctx context.Context, a args, stdout io.Writer) error {
	started := time.Now()
	cfg := config.Default()
	if a.configPath != "" {
		var err error
		if cfg, err = config.Load(a.configPath); err != nil {
			return err
		}
	}
	if err := cfg.Apply(a.o); err != nil {
		return err
	}
	rt, err := cfg.Validate()
	if err != nil {
		return err
	}
	if err := checkRoutesSupported(rt, runtime.GOOS); err != nil {
		return err
	}
	artime, err := cfg.ValidateAPI(a.apiListen)
	if err != nil {
		return err
	}

	logOut := stdout
	var logHub *api.LogHub
	if artime != nil {
		logHub = api.NewLogHub()
		logOut = io.MultiWriter(stdout, logHub)
	}
	level := new(slog.LevelVar) // switched at runtime through /v1/runtime
	level.Set(rt.LogLevel)
	log := slog.New(slog.NewTextHandler(logOut, &slog.HandlerOptions{Level: level}))
	routes, err := startRoutes(rt, log)
	if err != nil {
		return err
	}
	fakes, err := startFakeIP(cfg, rt, log)
	if err != nil {
		return err
	}
	chain := upstream.FromConfig(rt, log)
	var ex upstream.Exchanger = chain
	var answers *cache.Cache
	if rt.CacheMB > 0 {
		answers = cache.New(chain, rt.CacheMB<<20, log)
		ex = answers
	}
	// A prefix shared by two listeners is still two resolvers when ignore_native or the rules differ.
	type resolverEntry struct {
		prefix       netip.Prefix
		ignoreNative bool
		rules        []config.RuntimeRule
		res          *dns64.Resolver
	}
	var resolvers []resolverEntry
	lists := dns64.NewLists(listNames(rt.Listen))
	if routes != nil {
		lists.SetOnChange(routes.Reeval) // every list change (load, clear, add, remove) prunes routes
	}
	// Seed before listeners open, so the first query sees the file.
	if err := seedLists(lists, cfg, a.configPath, log); err != nil {
		return err
	}
	directory := &ddr.Directory{}
	records := hosts.New(rt.Hosts)
	// Obtain ACME certificates before any DNS listener opens. Failure returns
	// and the process exits. File-cert listeners keep the loaded key pair.
	var acmeCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	if rt.ACME != nil {
		mgr, err := acme.Start(ctx, acme.Config{
			Email: rt.ACME.Email, Directory: rt.ACME.Directory,
			Cache: rt.ACME.Cache, Listen: rt.ACME.Listen, Names: rt.ACME.Names,
		})
		if err != nil {
			return err
		}
		defer func() { _ = mgr.Close() }()
		acmeCert = mgr.GetCertificate
	}
	binds := make([]server.Bind, 0, len(rt.Listen))
	for _, l := range rt.Listen {
		var r *dns64.Resolver
		routed := hasRouteRule(l.Rules) // a rule with routes is per listener: it reports its listener
		for _, e := range resolvers {
			if !routed && e.prefix == l.Prefix && e.ignoreNative == l.IgnoreNative && reflect.DeepEqual(e.rules, l.Rules) {
				r = e.res
				break
			}
		}
		if r == nil {
			rules := make([]dns64.Rule, len(l.Rules))
			for i, ru := range l.Rules {
				rules[i] = dns64Rule(ru)
				if ru.Route != nil {
					rules[i].Route = routes.NewRule(l.Addr.String(), ru.Prefix, routeSpec(ru.Route))
				}
			}
			r = dns64.NewWithLists(ex, l.Prefix, l.IgnoreNative, rules, lists)
			if fakes != nil {
				r.SetFakeIP(fakes)
			}
			resolvers = append(resolvers, resolverEntry{l.Prefix, l.IgnoreNative, l.Rules, r})
		}
		for _, ru := range l.Rules {
			for _, n := range ru.Lists {
				lists.AddRule(n, l.Addr.String(), ru.Prefix)
			}
		}
		b := server.Bind{Addr: l.Addr, Res: dns64.LimitTTL(directory.Wrap(records.Wrap(r)), r, l.NegativeMaxTTL)}
		if l.TLS != nil {
			if l.TLS.ACME {
				if acmeCert == nil {
					return errors.New("acme: listener has tls.acme but no manager")
				}
				b.TLS = &tls.Config{GetCertificate: acmeCert}
			} else {
				b.TLS = l.TLS.Config
			}
		}
		binds = append(binds, b)
	}
	var apiSrv *api.Server
	var capHub *capture.Hub
	var listeners []listenerState // set before the API serves
	if artime != nil {
		apiSrv, err = api.New(api.Options{
			Service: "circle6-dns64",
			Listen:  artime.Listen,
			TLSCert: artime.TLSCert, TLSKey: artime.TLSKey, JWTKey: artime.JWTKey,
			Started: started,
			Config:  func() any { return configTree(cfg, apiSrv.Addr().String()) },
			Status: func() any {
				return map[string]any{
					"uptime_s":  int64(time.Since(started).Seconds()),
					"listeners": listeners,
					"upstreams": upstreamStates(chain),
					"cache":     cacheState(answers, rt.CacheMB),
					"chain":     chainStatus(chain),
				}
			},
		})
		if err != nil {
			return err
		}
		apiSrv.HandleLogs(logHub)
		capHub = capture.NewHub()
		apiSrv.OnShutdown(capHub.Close)
		apiSrv.Handle("capture", capHub.Handler())
		defer func() { _ = apiSrv.Close() }()
	}
	if routes != nil {
		routes.Cleanup()
	}
	srv, err := server.Listen(binds, rt.LogQueries, log)
	if err != nil {
		return err
	}
	if capHub != nil {
		srv.SetCapture(capHub)
	}
	var endpoints []ddr.Endpoint
	for i, a := range srv.Addrs() {
		if t := rt.Listen[i].TLS; t != nil {
			endpoints = append(endpoints, ddr.Endpoint{Name: t.Name, Addr: a, Advertise: t.DDR})
		}
	}
	directory.Set(endpoints)
	pctx, stopProbes := context.WithCancel(ctx)
	ctl := &runtimeCtl{
		log: log, level: level, srv: srv, chain: chain, clients: rt.ClientStats, parent: pctx,
		snapshot: func() []any {
			var attrs []any
			if answers != nil {
				entries, bytes := answers.Len()
				attrs = append(attrs, "cache_entries", entries, "cache_bytes", bytes)
			}
			return append(attrs, "order", chain.Order())
		},
	}
	ctl.setMetrics(rt.Metrics)
	ctl.warnSilentQueries()
	if apiSrv != nil { // before Serve
		apiSrv.Handle(api.RuntimeName, api.Runtime(ctl.control()))
		apiSrv.Handle(api.ListsName, api.Lists(listControl(lists, log)))
		apiSrv.Handle(api.RoutesName, api.Routes(func() api.RoutesReport { return routesReport(routes) }))
		if fakes != nil {
			apiSrv.Handle(api.FakeIPName, api.FakeIP(func() api.FakeIPReport { return fakeIPReport(fakes) }))
		}
		apiSrv.Handle("metrics", api.WhenMetrics(ctl.metricsOn, api.Metrics(func() []api.Metric { return metricList(ctl.counters(), chain, answers) })))
		apiSrv.Handle("top", api.WhenMetrics(ctl.metricsOn, api.Top(func(minutes, n int) []api.TopList { return topLists(ctl.counters(), minutes, n) })))
		apiSrv.Handle("errors", api.WhenMetrics(ctl.metricsOn, api.Errors(func() api.ErrorsReport { return errorReport(ctl.counters()) })))
		if rt.ClientStats {
			apiSrv.Handle("clients", api.WhenMetrics(ctl.metricsOn, api.Clients(func() api.ClientList { return clientList(ctl.counters()) })))
		}
	}
	probesDone := make(chan struct{})
	go func() {
		defer close(probesDone)
		chain.Run(pctx)
	}()
	cacheDone := make(chan struct{})
	go func() {
		defer close(cacheDone)
		if answers != nil {
			answers.Run(pctx)
		}
	}()
	// The route manager has its own context: a signal must not delete the routes while the DNS servers
	// still answer. serve cancels it from the deferred block, after the servers have shut down.
	rctx, stopRoutes := context.WithCancel(context.Background())
	routesDone := make(chan struct{})
	go func() {
		defer close(routesDone)
		if routes != nil {
			routes.Run(rctx) // deletes every route when rctx ends
		}
	}()
	defer func() {
		stopProbes()
		<-probesDone
		<-cacheDone
		stopRoutes()
		<-routesDone
		ctl.stop()
	}()

	ups := make([]string, 0, len(cfg.Upstreams))
	for _, u := range rt.Upstreams {
		s := "udp://" + u.Addr.String()
		switch {
		case u.TLS:
			s = "tls://" + u.Addr.String() + "#" + u.TLSName
		case u.TCP:
			s = "tcp://" + u.Addr.String()
		}
		ups = append(ups, s)
	}
	listen := make([]string, 0, len(srv.Addrs()))
	for i, a := range srv.Addrs() {
		mode := "off"
		if p := rt.Listen[i].Prefix; p.IsValid() {
			mode = p.String()
			if rt.Listen[i].IgnoreNative {
				mode += " ignore_native"
			}
		}
		entry := a.String() + " dns64=" + mode
		if t := rt.Listen[i].TLS; t != nil {
			entry += " tls=" + t.Name
		}
		listen = append(listen, entry)
		listeners = append(listeners, listenerState{Address: a.String(), DNS64: mode})
	}
	attrs := []any{"version", version.Version, "listen", listen, "upstreams", ups, "timeout", rt.Timeout,
		"health_interval", rt.HealthInterval, "cache_mb", rt.CacheMB}
	apiDone := make(chan error, 1)
	if apiSrv != nil {
		attrs = append(attrs, "api", apiSrv.Addr().String(), "api_cert_sha256", apiSrv.CertSHA256())
		go func() { apiDone <- apiSrv.Serve() }()
	}
	log.Info("started", attrs...)

	served := make(chan error, 1)
	go func() { served <- srv.Serve() }()
	select {
	case err := <-served:
		return err
	case err := <-apiDone:
		if err == nil {
			err = errors.New("server stopped")
		}
		return fmt.Errorf("api: %w", err)
	case <-ctx.Done():
	}
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if apiSrv != nil {
		if err := apiSrv.Shutdown(sctx); err != nil {
			log.Warn("api shutdown", "error", err)
		}
	}
	if err := srv.Shutdown(sctx); err != nil {
		return err
	}
	return <-served
}

type listenerState struct {
	Address string `json:"address"`
	DNS64   string `json:"dns64"`
}

type upstreamState struct {
	Upstream string `json:"upstream"`
	Up       bool   `json:"up"`
	RTTMS    *int64 `json:"rtt_ms,omitempty"`
}

func upstreamStates(c *upstream.Chain) []upstreamState {
	states := c.States()
	out := make([]upstreamState, 0, len(states))
	for _, s := range states {
		st := upstreamState{Upstream: s.Name, Up: s.Up}
		if s.Measured {
			ms := s.RTT.Round(time.Millisecond).Milliseconds()
			st.RTTMS = &ms
		}
		out = append(out, st)
	}
	return out
}

// chainView is the chain object of /v1/status. Pointers encode as JSON null; times are not formatted.
type chainView struct {
	State     string          `json:"state"`
	DownSince *time.Time      `json:"down_since"`
	Cause     *string         `json:"cause"`
	Last      *lastOutageView `json:"last_outage"`
}

type lastOutageView struct {
	StartedAt     time.Time `json:"started_at"`
	EndedAt       time.Time `json:"ended_at"`
	DurationS     float64   `json:"duration_s"`
	Cause         string    `json:"cause"`
	FailedQueries int       `json:"failed_queries"`
}

func chainStatus(c *upstream.Chain) chainView {
	o := c.Outage()
	v := chainView{State: o.State, DownSince: o.DownSince}
	if o.State == "down" {
		cause := o.Cause
		v.Cause = &cause
	}
	if o.Last != nil {
		v.Last = &lastOutageView{
			StartedAt:     o.Last.StartedAt,
			EndedAt:       o.Last.EndedAt,
			DurationS:     o.Last.Duration.Seconds(),
			Cause:         o.Last.Cause,
			FailedQueries: o.Last.FailedQueries,
		}
	}
	return v
}

// cacheState is the cache object of /v1/status, nil (JSON null) when the cache is off.
func cacheState(c *cache.Cache, maxMB int) any {
	if c == nil {
		return nil
	}
	entries, bytes := c.Len()
	return map[string]any{"entries": entries, "bytes": bytes, "max_bytes": maxMB << 20}
}

// configTree is the effective config (file, schema defaults and flags) under the schema's field
// names, with the api section replaced by the bound address and the three paths. No key or
// certificate content is read.
func configTree(cfg *config.Config, apiListen string) any {
	b, err := json.Marshal(cfg)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	var tree map[string]any
	if err := json.Unmarshal(b, &tree); err != nil {
		return map[string]any{"error": err.Error()}
	}
	tree["api"] = cfg.API.Tree(apiListen)
	return tree
}
