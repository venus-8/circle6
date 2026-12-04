// Package testnet makes a test binary fail on any unmocked outbound HTTP call or upstream DNS
// dial. A test that reaches the real network is flaky, slow and leaks data. Every package with
// tests calls Main from TestMain (internal/layering enforces it).
//
// HTTP is the Proxy hook of http.DefaultTransport: it runs per request, before dialing. Loopback
// hosts (127.0.0.1, localhost, ::1) are allowed. DNS is dialhook.Hook, which internal/upstream
// calls before a socket exists. Loopback there is ::1 and 127.0.0.0/8. Anything else is refused
// and recorded; a non-empty record fails the binary.
package testnet

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/venus-8/circle6/internal/upstream/dialhook"
)

var (
	mu       sync.Mutex
	recorded []string
)

// Main installs the guard, runs the tests and fails the binary when a request was refused.
// Call it as `func TestMain(m *testing.M) { testnet.Main(m) }`.
func Main(m *testing.M) {
	os.Exit(run(m.Run, os.Stderr))
}

func run(tests func() int, stderr interface{ Write([]byte) (int, error) }) int {
	install()
	code := tests()
	if report := Report(); report != "" {
		_, _ = fmt.Fprint(stderr, report)
		if code == 0 {
			code = 1
		}
	}
	return code
}

func install() {
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		t := base.Clone()
		t.Proxy = guard
		http.DefaultTransport = t
	}
	dialhook.Hook = guardDial
}

// guard is the Proxy hook: nil (no proxy) for an allowed request, an error for a refused one.
func guard(req *http.Request) (*url.URL, error) {
	if allowed(req.URL) {
		return nil, nil
	}
	return nil, refuse(req.Method + " " + origin(req.URL) + req.URL.Path)
}

// guardDial refuses a non-loopback upstream dial before the socket is opened.
func guardDial(network, address string) error {
	if dnsLoopback(address) {
		return nil
	}
	return refuse(network + " " + address)
}

// dnsLoopback is ::1 and 127.0.0.0/8, including IPv4-mapped forms (netip.Addr.IsLoopback).
func dnsLoopback(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return ip.IsLoopback()
}

func refuse(line string) error {
	mu.Lock()
	recorded = append(recorded, line)
	mu.Unlock()
	return errors.New("testnet: unmocked network call refused: " + line)
}

func allowed(u *url.URL) bool {
	host := u.Hostname()
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func origin(u *url.URL) string { return u.Scheme + "://" + u.Host }

// Report is the failure text for the refused calls so far ("" when there were none).
func Report() string {
	mu.Lock()
	defer mu.Unlock()
	if len(recorded) == 0 {
		return ""
	}
	lines := append([]string(nil), recorded...)
	sort.Strings(lines)
	return fmt.Sprintf("\nLIVE-NETWORK-BLOCKED: %d unmocked network call(s)\n  %s\n", len(lines), strings.Join(lines, "\n  "))
}

// Reset forgets refused calls. A test that expects a refusal asserts Report, then
// Reset, so Main does not fail the binary for that expected refusal.
func Reset() {
	mu.Lock()
	recorded = nil
	mu.Unlock()
}
