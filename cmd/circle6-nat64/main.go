// Command circle6-nat64 is a userspace NAT64 for the /96 prefix that circle6-dns64
// synthesizes (dns64.prefix of the same config). The default path is an L4 proxy
// over a gVisor netstack. Mode translate rewrites packets with a session table and
// does not dial. Needs root or CAP_NET_ADMIN.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/venus-8/circle6/internal/nat64"
	"github.com/venus-8/circle6/internal/nat64/api"
	"github.com/venus-8/circle6/internal/nat64/config"
	"github.com/venus-8/circle6/internal/version"
)

// apiShutdownGrace bounds the wait for API requests in flight at shutdown.
const apiShutdownGrace = 5 * time.Second

// Seams for tests: the real ones need root and change the host's network; goos lets a test take
// either side of the linux-only check on any host.
var (
	goos      = runtime.GOOS
	openTUN   = nat64.OpenTUN
	addRoute  = nat64.AddRoute
	newDialer = nat64.NewDialer
	newProxy  = nat64.New
	newPinger = func(mark uint32) (nat64.Pinger, error) {
		p, err := nat64.NewSystemPinger(mark)
		if err != nil {
			return nil, err
		}
		return p, nil
	}
)

func main() {
	ctx, stop := signalContext(context.Background(), signal.NotifyContext, os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// signalContext is notify's context, canceled by the first of sigs. stop is called as soon as that
// context is done, which restores the default signal behaviour: a second signal during a stuck
// shutdown (a hung `ip route del`) then terminates the process. Waiting for main's exit would not
// do it, the process is gone by then.
func signalContext(parent context.Context, notify func(context.Context, ...os.Signal) (context.Context, context.CancelFunc), sigs ...os.Signal) (context.Context, context.CancelFunc) {
	ctx, stop := notify(parent, sigs...)
	go func() {
		<-ctx.Done()
		stop()
	}()
	return ctx, stop
}

type args struct {
	o           config.NAT64Overrides
	configPath  string
	tunName     string
	mark        uint32 // 0: none
	table       uint32 // 0: main
	maxFlows    int    // 0: no cap
	logFlows    bool
	apiListen   string
	issueToken  bool
	tokenTTL    time.Duration
	showVersion bool
}

// parseMark takes hex (0x1) or decimal per strconv base 0; "" and 0 mean no mark.
func parseMark(s string) (uint32, error) {
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 0, 32)
	if err != nil {
		return 0, errors.New("want a 32-bit number, hex (0x1) or decimal")
	}
	return uint32(v), nil
}

// parseTable takes a decimal table number 1..4294967295; "" means main.
func parseTable(s string) (uint32, error) {
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || v == 0 {
		return 0, errors.New("want a decimal table number 1..4294967295")
	}
	return uint32(v), nil
}

// parseMaxFlows takes a decimal count; 0 means no cap.
func parseMaxFlows(s string) (int, error) {
	v, err := strconv.ParseUint(s, 10, 31)
	if err != nil {
		return 0, errors.New("want a decimal number 0..2147483647 (0 = no cap)")
	}
	return int(v), nil
}

func parseArgs(argv []string, stderr io.Writer) (a args, err error) {
	fs := flag.NewFlagSet("circle6-nat64", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&a.configPath, "config", "", "CUE config file (optional, same file as circle6-dns64); flags override it for this run")
	fs.StringVar(&a.o.Prefix, "prefix", "", "NAT64 /96 prefix for this run (default: dns64.prefix of the config, 64:ff9b::/96)")
	modeFlag := fs.String("mode", "", "data path for this run: proxy (default) or translate (packet translation; needs nat64.pool; a non-zero --mark is rejected; serves only /v1/info, /v1/status, /v1/config, /v1/flows and /v1/logs, plus /v1/fakeip when nat64.fakeip is set; no /v1/runtime and no metrics)")
	fs.StringVar(&a.tunName, "tun", "", "TUN interface name (default: OS-assigned; darwin needs utun[N])")
	fs.Func("mark", "linux only: SO_MARK on every egress socket (TCP, UDP, ICMP echo), hex (0x1) or decimal (default: none)", func(s string) (err error) {
		a.mark, err = parseMark(s)
		return err
	})
	fs.Func("route-table", "linux only: routing table for the prefix route (metric "+strconv.Itoa(nat64.TableRouteMetric)+"), 1..4294967295, checked every "+nat64.RouteReassertInterval.String()+" and re-added when missing (default: main, no metric, added once)", func(s string) (err error) {
		a.table, err = parseTable(s)
		return err
	})
	a.maxFlows = nat64.DefaultMaxFlows
	fs.Func("max-flows", "cap on live TCP+UDP flows (with --mode translate also ICMP echo sessions and fakeip sessions); at the cap a new TCP flow gets RST and a new UDP flow is dropped; 0 = no cap (default "+strconv.Itoa(nat64.DefaultMaxFlows)+")", func(s string) (err error) {
		a.maxFlows, err = parseMaxFlows(s)
		return err
	})
	fs.StringVar(&a.o.LogLevel, "log-level", "", "debug, info, warn or error")
	metrics := fs.Bool("metrics", false, "counters behind /v1/metrics on at start (default off; switchable at runtime through /v1/runtime); proxy mode only: with --mode translate it only logs a warning")
	logFlows := fs.Bool("log-flows", false, "log one line per flow at info, including refusals and cap drops (default off: the line is debug); proxy mode only: with --mode translate it only logs a warning")
	fs.StringVar(&a.apiListen, "api-listen", "", "read-only HTTPS API on [ipv6]:port (one address, never [::]); needs api.tls_cert, api.tls_key and api.jwt_key in the config; off when not given")
	fs.BoolVar(&a.issueToken, "issue-token", false, "print one API JWT signed with api.jwt_key of --config, then exit (no TUN, no root)")
	fs.DurationVar(&a.tokenTTL, "token-ttl", api.DefaultTokenTTL, "lifetime of the token --issue-token prints")
	fs.BoolVar(&a.showVersion, "version", false, "print version, commit and build time, then exit")
	if err = fs.Parse(argv); err != nil {
		return a, err
	}
	if fs.NArg() > 0 {
		return a, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	a.logFlows = *logFlows
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "metrics":
			a.o.Metrics = metrics
		case "mode":
			a.o.Mode = *modeFlag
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
		_, _ = fmt.Fprintf(stdout, "circle6-nat64 %s build=%s commit=%s ref=%s built=%s %s\n",
			version.Version, version.Build, version.Commit, version.Ref, version.BuiltAt, version.GoVersion())
		return 0
	}
	if a.issueToken {
		tok, err := api.IssueToken(a.configPath, a.tokenTTL, time.Now())
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "circle6-nat64: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, tok)
		return 0
	}
	if err := serve(ctx, a, stdout); err != nil {
		_, _ = fmt.Fprintf(stderr, "circle6-nat64: %v\n", err)
		return 1
	}
	return 0
}

// linuxOnly rejects --mark and --route-table off linux, before the TUN opens.
func linuxOnly(a args) error {
	if goos == "linux" {
		return nil
	}
	var given []string
	if a.mark != 0 {
		given = append(given, "--mark")
	}
	if a.table != 0 {
		given = append(given, "--route-table")
	}
	if len(given) == 0 {
		return nil
	}
	return fmt.Errorf("%s: linux only, this is %s", strings.Join(given, ", "), goos)
}

// warnIgnoredUnderTranslate says once per flag or setting that translate mode has
// no flow log and no metrics, so it has nothing to switch on. A flag given as
// false changes nothing and is not named.
func warnIgnoredUnderTranslate(log *slog.Logger, a args, statsEnabled bool) {
	const why = "has no effect with mode translate (no flow log, no metrics, no /v1/runtime)"
	if a.logFlows {
		log.Warn("--log-flows " + why)
	}
	if a.o.Metrics != nil && *a.o.Metrics {
		log.Warn("--metrics " + why)
	}
	if statsEnabled {
		log.Warn("stats.enabled " + why)
	}
}

func serve(ctx context.Context, a args, stdout io.Writer) error {
	startedAt := time.Now()
	if err := linuxOnly(a); err != nil {
		return err
	}
	cfg := config.Default()
	if a.configPath != "" {
		var err error
		if cfg, err = config.Load(a.configPath); err != nil {
			return err
		}
	}
	rt, err := cfg.ValidateNAT64(a.o)
	if err != nil {
		return err
	}
	if rt.Mode == config.ModeTranslate {
		if err := nat64.RejectTranslateMark(a.mark); err != nil {
			return err
		}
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

	if rt.Mode == config.ModeTranslate {
		warnIgnoredUnderTranslate(log, a, cfg.Stats.Enabled)
	}

	var name string // set before the API serves
	var apiSrv *api.Server
	var proxy *nat64.Proxy        // proxy path only; nil on translate
	var live nat64View            // assigned after the TUN exists; the status closure reads it
	var routeSt *nat64.RouteState // assigned with the route; nil View is the main-table object
	if artime != nil {
		apiSrv, err = api.New(api.Options{
			Service: "circle6-nat64",
			Listen:  artime.Listen,
			TLSCert: artime.TLSCert, TLSKey: artime.TLSKey, JWTKey: artime.JWTKey,
			Started: startedAt,
			Config: func() any {
				view := map[string]any{
					"prefix":      rt.Prefix.String(),
					"mode":        rt.Mode,
					"tun":         name,
					"mark":        markValue(a.mark),
					"route_table": tableValue(a.table),
					"log_level":   levelName(level.Level()),
					"api":         cfg.API.Tree(apiSrv.Addr().String()),
				}
				if rt.Mode == config.ModeTranslate {
					view["pool"] = poolLabel(rt.PoolFrom, rt.PoolTo)
				}
				if rt.FakeIP != nil {
					view["fakeip"] = map[string]any{
						"prefix":      rt.FakeIP.Prefix.String(),
						"source":      rt.FakeIP.Source(),
						"ttl":         cfg.NAT64.FakeIP.TTL,
						"max_entries": rt.FakeIP.MaxEntries,
					}
				}
				return view
			},
			Status: func() any {
				flows := nat64.LiveFlows{}
				egress := nat64.EgressView{Minutes: nat64.EgressMinutes}
				var own nat64.OwnView
				if live != nil {
					flows = live.LiveFlows()
					egress = live.Egress()
					own = live.OwnAddresses()
				}
				view := map[string]any{
					"uptime_s":      int64(time.Since(startedAt).Seconds()),
					"tun":           name,
					"prefix":        rt.Prefix.String(),
					"mark":          markValue(a.mark),
					"route_table":   tableValue(a.table),
					"flows":         flows,
					"route":         routeSt.View(),
					"egress":        egress,
					"own_addresses": own,
				}
				if tr, ok := live.(*nat64.Translator); ok {
					if st, on := tr.FakeIPStatus(); on {
						view["fakeip"] = st
					}
				}
				return view
			},
		})
		if err != nil {
			return err
		}
		apiSrv.HandleLogs(logHub)
		defer func() { _ = apiSrv.Close() }()
	}

	dev, err := openTUN(a.tunName)
	if err != nil {
		return err
	}
	defer func() { _ = dev.Close() }()
	name, err = dev.Name()
	if err != nil {
		return fmt.Errorf("tun name: %w", err)
	}
	removeRoute, routeSt, err := addRoute(ctx, rt.Prefix, name, a.table, log)
	if err != nil {
		return fmt.Errorf("route %s via %s: %w", rt.Prefix, name, err)
	}

	linkCtx, cancelLink := context.WithCancel(ctx)
	defer cancelLink()
	linkDone := make(chan error, 1)
	if rt.Mode == config.ModeTranslate {
		var fakeCfg *nat64.FakeIPConfig
		if rt.FakeIP != nil {
			fakeCfg = &nat64.FakeIPConfig{
				Prefix:     rt.FakeIP.Prefix,
				SourceFrom: rt.FakeIP.SourceFrom,
				SourceTo:   rt.FakeIP.SourceTo,
				TTL:        rt.FakeIP.TTL,
				MaxEntries: rt.FakeIP.MaxEntries,
			}
		}
		tr, terr := nat64.NewTranslator(nat64.TranslateConfig{
			Prefix:   rt.Prefix,
			PoolFrom: rt.PoolFrom,
			PoolTo:   rt.PoolTo,
			MaxFlows: a.maxFlows,
			Mark:     a.mark,
			Log:      log,
			FakeIP:   fakeCfg,
		})
		if terr != nil {
			if rerr := removeRoute(); rerr != nil {
				log.Warn("route remove failed", "error", rerr)
			}
			return terr
		}
		live = tr
		if apiSrv != nil {
			apiSrv.Handle("flows", api.Flows(func() any { return tr.Flows() }))
			if tr.FakeIPOn() {
				apiSrv.Handle(api.FakeIPName, api.FakeIP(tr))
			}
		}
		go func() { linkDone <- tr.Run(linkCtx, dev) }()
	} else {
		pinger, err := newPinger(a.mark)
		if err != nil {
			log.Warn("icmp echo disabled", "error", err)
		}
		link := nat64.NewTUNLink(dev, log)
		proxy, err = newProxy(link.Endpoint(), nat64.Config{Prefix: rt.Prefix, Dialer: newDialer(a.mark), Pinger: pinger, Log: log, MaxFlows: a.maxFlows})
		if err != nil {
			if rerr := removeRoute(); rerr != nil {
				log.Warn("route remove failed", "error", rerr)
			}
			return err
		}
		proxy.SetLogFlows(a.logFlows)
		ctl := &runtimeCtl{log: log, level: level, proxy: proxy}
		ctl.setMetrics(rt.Metrics)
		ctl.warnSilentFlows()
		live = proxy
		if apiSrv != nil {
			apiSrv.Handle(api.RuntimeName, api.Runtime(ctl.control()))
			apiSrv.Handle("metrics", api.WhenMetrics(ctl.metricsOn, api.Metrics(func() []api.Metric { return metricList(proxy.Stats()) })))
			apiSrv.Handle("flows", api.Flows(func() any { return proxy.Flows() }))
			apiSrv.Handle("history", api.WhenMetrics(ctl.metricsOn, api.History(func(m int) any { return proxy.History(m) })))
			apiSrv.Handle("errors", api.WhenMetrics(ctl.metricsOn, api.FlowErrors(proxy.ErrorReport)))
			apiSrv.Handle("top", api.WhenMetrics(ctl.metricsOn, api.Top(proxy.TopLists)))
			apiSrv.Handle("clients", api.WhenMetrics(ctl.metricsOn, api.FlowClients(proxy.ClientList)))
		}
		go func() { linkDone <- link.Run(linkCtx) }()
	}
	started := []any{"version", version.Version, "prefix", rt.Prefix.String(), "tun", name, "mtu", nat64.MTU}
	if a.mark != 0 {
		started = append(started, "mark", fmt.Sprintf("%#x", a.mark))
	}
	if a.table != 0 {
		started = append(started, "table", a.table)
	}
	if rt.Mode == config.ModeTranslate {
		started = append(started, "mode", config.ModeTranslate)
	}
	if rt.FakeIP != nil {
		started = append(started, "fakeip", rt.FakeIP.Prefix.String())
	}
	apiDone := make(chan error, 1)
	if apiSrv != nil {
		started = append(started, "api", apiSrv.Addr().String(), "api_cert_sha256", apiSrv.CertSHA256())
		go func() { apiDone <- apiSrv.Serve() }()
	}
	log.Info("started", started...)

	var runErr, apiErr error
	received := false
	select {
	case <-ctx.Done():
	case runErr = <-linkDone:
		received = true
	case err := <-apiDone:
		if err == nil {
			err = errors.New("server stopped")
		}
		apiErr = fmt.Errorf("api: %w", err)
		cancelLink()
	}
	log.Info("shutting down")
	if apiSrv != nil {
		sctx, cancel := context.WithTimeout(context.Background(), apiShutdownGrace)
		if err := apiSrv.Shutdown(sctx); err != nil {
			log.Warn("api shutdown", "error", err)
		}
		cancel()
	}
	var routeErr error
	if err := removeRoute(); err != nil {
		log.Warn("route remove failed", "error", err)
		routeErr = fmt.Errorf("route remove: %w", err) // the prefix route stays installed: not a clean stop
	}
	if proxy != nil {
		proxy.Close()
	}
	_ = dev.Close()
	if !received {
		runErr = <-linkDone
	}
	return errors.Join(apiErr, runErr, routeErr)
}

// nat64View is the status surface both paths fill. translate has no dial, so its egress is empty.
type nat64View interface {
	LiveFlows() nat64.LiveFlows
	Egress() nat64.EgressView
	OwnAddresses() nat64.OwnView
}

// poolLabel is the nat64.pool string: one address, or an inclusive start-end.
func poolLabel(from, to netip.Addr) string {
	if from.String() == to.String() {
		return from.String()
	}
	return from.String() + "-" + to.String()
}

// markValue is the mark as in the started line (hex string), nil when none.
func markValue(mark uint32) any {
	if mark == 0 {
		return nil
	}
	return fmt.Sprintf("%#x", mark)
}

// tableValue is the route table number, nil for the main table.
func tableValue(table uint32) any {
	if table == 0 {
		return nil
	}
	return table
}
