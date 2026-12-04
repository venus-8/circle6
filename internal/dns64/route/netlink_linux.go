//go:build linux

package route

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"
)

// Protocol is the rtm_protocol value of every route this package installs, so a dump, a delete and the
// startup cleanup touch only our routes. 212 is not a kernel RTPROT_* value and not in iproute2's
// rt_protos (from memory, not checked against every distribution's /etc/iproute2/rt_protos).
const Protocol = 212

const recvTimeout = 2 // seconds; a netlink call never blocks longer than this

var native = binary.NativeEndian

func align(n int) int { return (n + 3) &^ 3 }

// Netlink is the Router over rtnetlink (AF_NETLINK, NETLINK_ROUTE). Every call opens its own socket.
type Netlink struct{}

// NewNetlink returns the Linux Router.
func NewNetlink() (Router, error) { return Netlink{}, nil }

// Add installs or replaces the route.
func (Netlink) Add(r Route) error {
	ifi, err := net.InterfaceByName(r.Dev)
	if err != nil {
		return fmt.Errorf("device %q: %w", r.Dev, err)
	}
	return request(encodeRoute(unix.RTM_NEWROUTE, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_REPLACE, r, uint32(ifi.Index)))
}

// Del removes the route of our protocol for r.Addr in r.Table. A route that is already gone (a flushed
// table) is success: ESRCH and ENOENT are not errors.
func (Netlink) Del(r Route) error {
	err := request(encodeRoute(unix.RTM_DELROUTE, unix.NLM_F_REQUEST|unix.NLM_F_ACK, r, 0))
	if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

// List dumps the IPv6 routes once and returns the /128 destinations of our protocol, grouped by table.
func (Netlink) List() (map[uint32][]netip.Addr, error) {
	msg := header(unix.RTM_GETROUTE, unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	msg = append(msg, rtmsg(0, 0, 0, 0)...)
	setLen(msg)
	out := map[uint32][]netip.Addr{}
	err := exchange(msg, func(typ uint16, body []byte) {
		if typ != unix.RTM_NEWROUTE {
			return
		}
		if a, t, ok := parseRoute(body); ok {
			out[t] = append(out[t], a)
		}
	})
	return out, err
}

func header(typ, flags uint16) []byte {
	h := make([]byte, unix.SizeofNlMsghdr)
	native.PutUint16(h[4:], typ)
	native.PutUint16(h[6:], flags)
	native.PutUint32(h[8:], 1) // sequence
	return h
}

func setLen(msg []byte) { native.PutUint32(msg[0:], uint32(len(msg))) }

// rtmsg is struct rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags.
func rtmsg(dstLen, protocol, scope, typ uint8) []byte {
	b := make([]byte, unix.SizeofRtMsg)
	b[0] = unix.AF_INET6
	b[1] = dstLen
	b[4] = unix.RT_TABLE_UNSPEC // the table travels in RTA_TABLE
	b[5] = protocol
	b[6] = scope
	b[7] = typ
	return b
}

func attr(typ uint16, data []byte) []byte {
	b := make([]byte, align(4+len(data)))
	native.PutUint16(b[0:], uint16(4+len(data)))
	native.PutUint16(b[2:], typ)
	copy(b[4:], data)
	return b
}

func u32(v uint32) []byte {
	b := make([]byte, 4)
	native.PutUint32(b, v)
	return b
}

// encodeRoute builds RTM_NEWROUTE (oif non-zero) or RTM_DELROUTE (oif 0) for a /128 of our protocol.
func encodeRoute(typ, flags uint16, r Route, oif uint32) []byte {
	msg := header(typ, flags)
	if typ == unix.RTM_NEWROUTE {
		msg = append(msg, rtmsg(128, Protocol, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST)...)
	} else {
		msg = append(msg, rtmsg(128, Protocol, unix.RT_SCOPE_NOWHERE, unix.RTN_UNSPEC)...)
	}
	dst := r.Addr.As16()
	msg = append(msg, attr(unix.RTA_DST, dst[:])...)
	if oif != 0 {
		msg = append(msg, attr(unix.RTA_OIF, u32(oif))...)
	}
	if typ == unix.RTM_NEWROUTE && r.Via.IsValid() {
		gw := r.Via.As16()
		msg = append(msg, attr(unix.RTA_GATEWAY, gw[:])...)
	}
	msg = append(msg, attr(unix.RTA_TABLE, u32(r.Table))...)
	setLen(msg)
	return msg
}

// parseRoute reads an RTM_NEWROUTE body: ok only for a /128 of our protocol; it returns the
// destination and the table.
func parseRoute(body []byte) (addr netip.Addr, table uint32, ok bool) {
	if len(body) < unix.SizeofRtMsg || body[0] != unix.AF_INET6 || body[1] != 128 || body[5] != Protocol {
		return netip.Addr{}, 0, false
	}
	table = uint32(body[4])
	var dst [16]byte
	have := false
	rest := body[unix.SizeofRtMsg:]
	for len(rest) >= 4 {
		l := int(native.Uint16(rest[0:]))
		typ := native.Uint16(rest[2:])
		if l < 4 || l > len(rest) {
			break
		}
		data := rest[4:l]
		switch typ {
		case unix.RTA_DST:
			if len(data) == 16 {
				copy(dst[:], data)
				have = true
			}
		case unix.RTA_TABLE:
			if len(data) == 4 {
				table = native.Uint32(data)
			}
		}
		if align(l) >= len(rest) {
			break
		}
		rest = rest[align(l):]
	}
	if !have {
		return netip.Addr{}, 0, false
	}
	return netip.AddrFrom16(dst), table, true
}

func request(msg []byte) error {
	return exchange(msg, func(uint16, []byte) {})
}

// exchange sends msg on a fresh netlink socket and feeds every reply message to each until the ACK or
// the end of the dump. A kernel error comes back as the errno.
func exchange(msg []byte, each func(typ uint16, body []byte)) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("netlink socket: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	tv := unix.Timeval{Sec: recvTimeout}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return fmt.Errorf("netlink socket: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("netlink bind: %w", err)
	}
	for {
		err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("netlink send: %w", err)
		}
		break
	}
	buf := make([]byte, 1<<17)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("netlink receive: %w", err)
		}
		rest := buf[:n]
		for len(rest) >= unix.SizeofNlMsghdr {
			l := int(native.Uint32(rest[0:]))
			typ := native.Uint16(rest[4:])
			if l < unix.SizeofNlMsghdr || l > len(rest) {
				return errors.New("netlink: malformed reply")
			}
			body := rest[unix.SizeofNlMsghdr:l]
			switch typ {
			case unix.NLMSG_DONE:
				return nil
			case unix.NLMSG_ERROR:
				if len(body) < 4 {
					return errors.New("netlink: short error reply")
				}
				if code := int32(native.Uint32(body)); code != 0 {
					return unix.Errno(-code)
				}
				return nil
			default:
				each(typ, body)
			}
			if align(l) >= len(rest) {
				break
			}
			rest = rest[align(l):]
		}
	}
}
