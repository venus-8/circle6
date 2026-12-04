package nat64

import (
	"errors"
	"net/netip"
)

// darwinLinkLocal is assigned to the utun so the kernel attaches IPv6 to it before the route is
// added (a fresh utun has no IPv6 address).
const darwinLinkLocal = "fe80::64"

func routeCommands(prefix netip.Prefix, ifname string, table uint32) (routeCmds, error) {
	if table != 0 {
		return routeCmds{}, errors.New("route table is linux only")
	}
	return routeCmds{
		up: [][]string{
			{"/sbin/ifconfig", ifname, "inet6", darwinLinkLocal, "prefixlen", "64", "up"},
			{"/sbin/route", "-n", "add", "-inet6", prefix.String(), "-interface", ifname},
		},
		down: []string{"/sbin/route", "-n", "delete", "-inet6", prefix.String(), "-interface", ifname},
	}, nil
}
