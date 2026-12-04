//go:build !darwin && !linux

package nat64

import (
	"fmt"
	"net/netip"
	"runtime"
)

func routeCommands(netip.Prefix, string, uint32) (routeCmds, error) {
	return routeCmds{}, fmt.Errorf("route setup is implemented for darwin and linux, not %s", runtime.GOOS)
}
