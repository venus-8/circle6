//go:build linux

package capture

import "golang.org/x/sys/unix"

func keepaliveOpts() (idle, intvl, cnt int) {
	return unix.TCP_KEEPIDLE, unix.TCP_KEEPINTVL, unix.TCP_KEEPCNT
}
