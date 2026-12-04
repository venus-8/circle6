package nat64

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// RouteReassertInterval is how often a route in a non-main table is checked and added again when
// missing: the target router flushes its IPv6 policy tables at unknown events (#52). The
// main-table route is not.
const RouteReassertInterval = 5 * time.Second

// TableRouteMetric is the metric of the prefix route in a non-main table. The router mirrors
// main-table routes into its policy tables (a main instance's route appears there at the default
// metric 1024), and an IPv6 route add with the same prefix and metric fails with "File exists"
// whatever the dev; metric 1 coexists with that copy and wins (#52). The main-table route carries
// no metric.
const TableRouteMetric = 1

// routeCmds is one OS's command set for the prefix route.
type routeCmds struct {
	up       [][]string     // run once at start, in order
	reassert *tableReassert // run every interval until removal; nil: never
	down     []string       // run once at removal
}

// tableReassert keeps a table route: show lists the table's routes for the prefix, one per line;
// a line whose tokens hold "dev <dev>" and "metric <metric>" as adjacent pairs is ours; add puts
// ours back.
type tableReassert struct {
	show   []string
	add    []string
	dev    string
	metric string
}

// listed reports whether out, show's stdout, has our route.
func (r *tableReassert) listed(out string) bool {
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		if hasPair(f, "dev", r.dev) && hasPair(f, "metric", r.metric) {
			return true
		}
	}
	return false
}

func hasPair(f []string, k, v string) bool {
	for i := 0; i+1 < len(f); i++ {
		if f[i] == k && f[i+1] == v {
			return true
		}
	}
	return false
}

// cmdRunner runs one command and returns its stdout; a failure's error text carries the command
// line and its combined output.
type cmdRunner func(name string, args ...string) (stdout string, err error)

// routeOps are AddRoute's dependencies; tests replace them.
type routeOps struct {
	commands func(prefix netip.Prefix, ifname string, table uint32) (routeCmds, error)
	run      cmdRunner
	every    time.Duration
}

var hostRouteOps = routeOps{commands: routeCommands, run: runCmd, every: RouteReassertInterval}

// AddRoute brings the TUN interface up and routes prefix to it in routing table table (0: main;
// any other table is linux only, metric TableRouteMetric). Commands per OS: route_darwin.go,
// route_linux.go. With a table the route is checked every RouteReassertInterval and added again
// when missing, until ctx is done or remove is called. remove stops that loop and waits for it
// before deleting the route, so the route is never added again after the delete; closing the
// device would drop it too. st is the /v1/status route object (nil when the startup commands
// fail). The host commands are untested (they change the host's network and need root);
// routeOps.add carries the logic.
func AddRoute(ctx context.Context, prefix netip.Prefix, ifname string, table uint32, log *slog.Logger) (remove func() error, st *RouteState, err error) {
	return hostRouteOps.add(ctx, prefix, ifname, table, log)
}

func (o routeOps) add(ctx context.Context, prefix netip.Prefix, ifname string, table uint32, log *slog.Logger) (remove func() error, st *RouteState, err error) {
	cmds, err := o.commands(prefix, ifname, table)
	if err != nil {
		return nil, nil, err
	}
	for _, c := range cmds.up {
		if _, err := o.run(c[0], c[1:]...); err != nil {
			return nil, nil, err
		}
	}
	st = NewRouteState(cmds.reassert != nil)
	stop := func() {}
	if r := cmds.reassert; r != nil {
		loopCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		log = log.With("prefix", prefix.String(), "tun", ifname, "table", table, "metric", r.metric)
		go func() {
			defer close(done)
			keepRoute(loopCtx, r, o.run, o.every, log, st)
		}()
		stop = func() { cancel(); <-done }
	}
	return func() error {
		stop()
		_, err := o.run(cmds.down[0], cmds.down[1:]...)
		return err
	}, st, nil
}

// keepRoute runs show every interval until ctx is done. Ours listed: silent. Not listed: add;
// exit 0 warns "route restored". A failed show or add enters the failing state: warned once on
// entering ("route re-assert failed") and once on leaving ("route re-assert recovered" when ours
// is listed again, or "route restored"), never per tick. A foreign route with our metric makes
// add fail ("File exists"): failing, never taken for ours. st receives the same transitions.
func keepRoute(ctx context.Context, r *tableReassert, run cmdRunner, every time.Duration, log *slog.Logger, st *RouteState) {
	t := time.NewTicker(every)
	defer t.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if ctx.Err() != nil {
			return
		}
		failing = reassertOnce(r, run, log, st, failing, time.Now())
	}
}

// reassertOnce is one presence check. failing is the value returned by the previous call.
func reassertOnce(r *tableReassert, run cmdRunner, log *slog.Logger, st *RouteState, failing bool, now time.Time) bool {
	out, err := run(r.show[0], r.show[1:]...)
	if err != nil {
		st.showFailed(now, err)
		if !failing {
			log.Warn("route re-assert failed", "error", err)
		}
		return true
	}
	if r.listed(out) {
		st.recovered(now)
		if failing {
			log.Warn("route re-assert recovered")
		}
		return false
	}
	if _, err := run(r.add[0], r.add[1:]...); err != nil {
		st.absent(now, err)
		if !failing {
			log.Warn("route re-assert failed", "error", err)
		}
		return true
	}
	st.restored(now)
	log.Warn("route restored")
	return false
}

// ipRouteCommands is the linux set (route_linux.go); ip comes from PATH (iproute2 or busybox on
// the router). add, not replace: a second process on the same table, or any foreign route with
// the same prefix and metric there, fails at start instead of being taken over. A table route
// carries TableRouteMetric and is re-asserted; the main-table route is neither.
func ipRouteCommands(prefix netip.Prefix, ifname string, table uint32) routeCmds {
	route := []string{prefix.String(), "dev", ifname}
	metric := strconv.Itoa(TableRouteMetric)
	tbl := strconv.FormatUint(uint64(table), 10)
	if table != 0 {
		route = append(route, "metric", metric, "table", tbl)
	}
	add := append([]string{"ip", "-6", "route", "add"}, route...)
	c := routeCmds{
		up:   [][]string{{"ip", "link", "set", "dev", ifname, "up"}, add},
		down: append([]string{"ip", "-6", "route", "del"}, route...),
	}
	if table != 0 {
		c.reassert = &tableReassert{
			show:   []string{"ip", "-6", "route", "show", "table", tbl, "exact", prefix.String()},
			add:    add,
			dev:    ifname,
			metric: metric,
		}
	}
	return c
}

// runCmd runs one command and returns its stdout; the error names the command line and its
// output (stdout, then stderr).
func runCmd(name string, args ...string) (string, error) {
	var stdout, stderr strings.Builder
	c := exec.Command(name, args...)
	c.Stdout, c.Stderr = &stdout, &stderr
	if err := c.Run(); err != nil {
		out := strings.TrimSpace(strings.TrimSpace(stdout.String()) + "\n" + strings.TrimSpace(stderr.String()))
		return stdout.String(), fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, out)
	}
	return stdout.String(), nil
}
