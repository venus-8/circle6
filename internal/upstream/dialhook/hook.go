// Package dialhook is the pre-socket hook for upstream dials.
//
// The variable is not in package upstream. Those tests import testnet for
// TestMain, so testnet cannot import upstream: go test ./internal/upstream
// reports an import cycle. testnet.Main sets Hook. A nil Hook means the
// plain dialer, and a dial does not allocate.
package dialhook

// Hook runs before an upstream socket is opened (UDP, TCP, DoT, probes).
// A non-nil error refuses the dial and no socket is created. Set once from
// testnet.Main before any dial; production leaves it nil.
var Hook func(network, address string) error
