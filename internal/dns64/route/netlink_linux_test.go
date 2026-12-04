//go:build linux

package route

import (
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

func TestEncodeRouteRoundTrip(t *testing.T) {
	r := Route{Addr: netip.MustParseAddr("2001:db8:1::1"), Table: 4000000000, Dev: "tun0", Via: netip.MustParseAddr("2001:db8::fe")}
	msg := encodeRoute(unix.RTM_NEWROUTE, unix.NLM_F_REQUEST|unix.NLM_F_ACK, r, 7)
	if got := int(native.Uint32(msg)); got != len(msg) || len(msg)%4 != 0 {
		t.Fatalf("length field %d, message %d bytes", got, len(msg))
	}
	addr, table, ok := parseRoute(msg[unix.SizeofNlMsghdr:])
	if !ok || addr != r.Addr || table != r.Table {
		t.Errorf("parseRoute = %v %d %v, want %v %d", addr, table, ok, r.Addr, r.Table)
	}
}

func TestParseRouteIgnoresForeignRoutes(t *testing.T) {
	r := Route{Addr: netip.MustParseAddr("2001:db8:1::1"), Table: 100, Dev: "tun0"}
	msg := encodeRoute(unix.RTM_NEWROUTE, unix.NLM_F_REQUEST, r, 7)
	body := append([]byte(nil), msg[unix.SizeofNlMsghdr:]...)
	body[5] = unix.RTPROT_STATIC // rtm_protocol
	if _, _, ok := parseRoute(body); ok {
		t.Error("route of another protocol accepted")
	}
	body[5] = Protocol
	body[1] = 64 // dst_len
	if _, _, ok := parseRoute(body); ok {
		t.Error("non-/128 route accepted")
	}
}
