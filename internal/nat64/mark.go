package nat64

import "net"

// NewDialer returns the egress dialer (#52). mark 0: a plain net.Dialer. Otherwise every socket
// gets SO_MARK=mark before connect (mark_linux.go) and a setsockopt failure fails the dial, so no
// flow leaves unmarked past the router's fwmark policy; off linux every marked dial fails
// (mark_other.go). SystemPinger takes the same mark for echo sockets.
func NewDialer(mark uint32) *net.Dialer {
	d := &net.Dialer{}
	if mark != 0 {
		d.Control = markControl(mark)
	}
	return d
}
