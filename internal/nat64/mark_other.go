//go:build !linux

package nat64

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"syscall"
)

// errMarkLinuxOnly fails every marked socket off linux: an egress must never leave unmarked.
var errMarkLinuxOnly = fmt.Errorf("SO_MARK is linux only, not %s", runtime.GOOS)

func markControl(uint32) func(network, address string, c syscall.RawConn) error {
	return func(string, string, syscall.RawConn) error { return errMarkLinuxOnly }
}

func listenMarked(context.Context, string, uint32) (net.PacketConn, error) {
	return nil, errMarkLinuxOnly
}
