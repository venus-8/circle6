//go:build netns && linux

package route

import (
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// These tests change kernel routes. They run only in a network namespace of their own with nothing but
// `lo`, for example `unshare -rn go test -tags netns -run Netns ./internal/dns64/route/`; anywhere else
// they skip, so the tag alone never touches a real host's routing tables.
func netnsOnly(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root inside a user+network namespace (unshare -rn)")
	}
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifs {
		if i.Name != "lo" {
			t.Skipf("interface %q present: not a fresh network namespace", i.Name)
		}
	}
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, 0) // IPv6 only: the socket is just an ioctl handle
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		t.Fatalf("get lo flags: %v", err)
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr); err != nil {
		t.Fatalf("bring lo up: %v", err)
	}
}

func listTable(t *testing.T, nl Router, table uint32) []netip.Addr {
	t.Helper()
	all, err := nl.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	return all[table]
}

func TestNetnsAddListDel(t *testing.T) {
	netnsOnly(t)
	nl, _ := NewNetlink()
	a := netip.MustParseAddr("2001:db8:1::1")
	r := Route{Addr: a, Table: 100, Dev: "lo"}
	for range 2 { // the second Add replaces
		if err := nl.Add(r); err != nil {
			t.Fatalf("Add: %v", err)
		}
	}
	if got := listTable(t, nl, 100); !slices.Equal(got, []netip.Addr{a}) {
		t.Errorf("List()[100] = %v", got)
	}
	if got := listTable(t, nl, 101); len(got) != 0 {
		t.Errorf("List()[101] = %v, want empty", got)
	}
	if err := nl.Del(r); err != nil {
		t.Fatalf("Del: %v", err)
	}
	if got := listTable(t, nl, 100); len(got) != 0 {
		t.Errorf("List after Del = %v", got)
	}
	if err := nl.Del(r); err != nil {
		t.Errorf("Del of a missing route = %v, want nil", err)
	}
	if err := nl.Add(Route{Addr: a, Table: 100, Dev: "nosuchdev0"}); err == nil {
		t.Error("Add over a missing device succeeded")
	}
}

func TestNetnsCleanupTouchesOnlyOurProtocol(t *testing.T) {
	netnsOnly(t)
	nl, _ := NewNetlink()
	ours := Route{Addr: netip.MustParseAddr("2001:db8:1::1"), Table: 100, Dev: "lo"}
	foreign := Route{Addr: netip.MustParseAddr("2001:db8:1::2"), Table: 100, Dev: "lo"}
	if err := nl.Add(ours); err != nil {
		t.Fatal(err)
	}
	ifi, _ := net.InterfaceByName("lo")
	add := encodeRoute(unix.RTM_NEWROUTE, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE, foreign, uint32(ifi.Index))
	add[unix.SizeofNlMsghdr+5] = unix.RTPROT_STATIC
	if err := request(add); err != nil {
		t.Fatalf("add foreign route: %v", err)
	}
	m := New(nl, slog.New(slog.DiscardHandler), time.Now)
	m.NewRule("[::1]:53", netip.MustParsePrefix("2001:db8:a::/96"), Spec{Table: 100, Dev: "lo"})
	m.Cleanup()
	if got := listTable(t, nl, 100); len(got) != 0 {
		t.Errorf("our route survived the cleanup: %v", got)
	}
	// A delete with the foreign protocol must find the route: ESRCH is mapped to success only by Del,
	// request returns the raw error.
	del := encodeRoute(unix.RTM_DELROUTE, unix.NLM_F_REQUEST|unix.NLM_F_ACK, foreign, 0)
	del[unix.SizeofNlMsghdr+5] = unix.RTPROT_STATIC
	if err := request(del); err != nil {
		t.Errorf("the foreign route was removed by the cleanup: %v", err)
	}
}

func TestNetnsManagerInstallsAndShutsDown(t *testing.T) {
	netnsOnly(t)
	nl, _ := NewNetlink()
	m := New(nl, slog.New(slog.DiscardHandler), time.Now)
	r := m.NewRule("[::1]:53", netip.MustParsePrefix("2001:db8:a::/96"), Spec{Table: 100, Dev: "lo"})
	r.Ensure("a.test.", ans("2001:db8:1::5", 600))
	if got := listTable(t, nl, 100); len(got) != 1 {
		t.Fatalf("routes after Ensure: %v", got)
	}
	m.Shutdown()
	if got := listTable(t, nl, 100); len(got) != 0 {
		t.Errorf("routes after Shutdown: %v", got)
	}
}
