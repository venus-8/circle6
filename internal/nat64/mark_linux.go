package nat64

import (
	"context"
	"fmt"
	"net"
	"os"
	"syscall"
)

// setMark sets SO_MARK on one socket (needs CAP_NET_ADMIN).
func setMark(fd int, mark uint32) error {
	// int32 keeps the bit pattern of marks above 0x7fffffff; the kernel reads the option as u32.
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, int(int32(mark))); err != nil {
		return fmt.Errorf("setsockopt SO_MARK %#x: %w", mark, err)
	}
	return nil
}

func markControl(mark uint32) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) { serr = setMark(int(fd), mark) }); err != nil {
			return err
		}
		return serr
	}
}

// listenMarked opens one ICMPv4 echo socket with SO_MARK set before bind. It mirrors
// icmp.ListenPacket(network, "") on linux, where icmp.PacketConn's ReadFrom and WriteTo are those
// of the plain net.PacketConn returned here.
func listenMarked(ctx context.Context, network string, mark uint32) (net.PacketConn, error) {
	switch network {
	case "ip4:icmp":
		lc := net.ListenConfig{Control: markControl(mark)}
		return lc.ListenPacket(ctx, network, "")
	case "udp4":
		s, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMP)
		if err != nil {
			return nil, os.NewSyscallError("socket", err)
		}
		if err := setMark(s, mark); err != nil {
			_ = syscall.Close(s)
			return nil, err
		}
		if err := syscall.Bind(s, &syscall.SockaddrInet4{}); err != nil {
			_ = syscall.Close(s)
			return nil, os.NewSyscallError("bind", err)
		}
		f := os.NewFile(uintptr(s), "datagram-oriented icmp")
		c, err := net.FilePacketConn(f)
		_ = f.Close()
		return c, err
	}
	return nil, fmt.Errorf("marked icmp socket: unknown network %q", network)
}
