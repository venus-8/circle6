//go:build !linux

package route

import "errors"

// NewNetlink fails off Linux: routes are installed over rtnetlink.
func NewNetlink() (Router, error) {
	return nil, errors.New("routes are supported on Linux only")
}
