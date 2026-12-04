package upstream

import (
	"context"
	"net"

	"github.com/venus-8/circle6/internal/upstream/dialhook"
)

// plainDialer opens upstream sockets. One value, so a dial allocates no dialer.
// nat64 tests built with -tags live pass their own net.Dialer into the proxy
// and do not call dial, so a hook set here does not see those sockets.
var plainDialer net.Dialer

// dial opens one upstream socket. dialhook.Hook, when set, runs first; a
// non-nil error returns before any socket exists. A nil hook is plainDialer.
func dial(ctx context.Context, network, address string) (net.Conn, error) {
	if dialhook.Hook != nil {
		if err := dialhook.Hook(network, address); err != nil {
			return nil, err
		}
	}
	return plainDialer.DialContext(ctx, network, address)
}
