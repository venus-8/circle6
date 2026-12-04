package nat64

import "net/netip"

func routeCommands(prefix netip.Prefix, ifname string, table uint32) (routeCmds, error) {
	return ipRouteCommands(prefix, ifname, table), nil
}
