package nat64

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// TUN glue: the only code without tests (it needs root). Keep it thin.

const (
	// MTU of the TUN device and the netstack link.
	MTU = 1500
	// tunOffset is the headroom in front of each packet: darwin's 4-byte utun header and linux's
	// 10-byte virtio-net header are written there by wireguard-go (which uses 16 itself).
	tunOffset = 16
	// maxPacket bounds one packet read from or written to the device.
	maxPacket = 65535
	// linkQueue is the outbound queue length of the in-memory endpoint between netstack and TUN.
	linkQueue = 1024
)

// OpenTUN creates the TUN device. name "" lets the OS number it (darwin utunN, linux tunN).
func OpenTUN(name string) (tun.Device, error) {
	if name == "" && runtime.GOOS == "darwin" {
		name = "utun"
	}
	dev, err := tun.CreateTUN(name, MTU)
	if err != nil {
		return nil, fmt.Errorf("open tun %q: %w (needs root: sudo on macOS, CAP_NET_ADMIN on linux)", name, err)
	}
	return dev, nil
}

// TUNLink joins a TUN device and the in-memory endpoint the Proxy runs on.
type TUNLink struct {
	dev tun.Device
	ep  *channel.Endpoint
	log *slog.Logger

	readWarn, writeWarn warnLimiter
}

// warnInterval is the minimum gap between two warnings of one kind from the TUN loops, which can
// fail once per packet.
const warnInterval = 10 * time.Second

// warnLimiter lets one event through per warnInterval.
type warnLimiter struct{ last atomic.Int64 } // unix nanoseconds of the last allowed event

func (w *warnLimiter) allow(now time.Time) bool {
	prev := w.last.Load()
	return (prev == 0 || now.UnixNano()-prev >= int64(warnInterval)) && w.last.CompareAndSwap(prev, now.UnixNano())
}

// NewTUNLink returns the link; pass Endpoint() to New and start Run.
func NewTUNLink(dev tun.Device, log *slog.Logger) *TUNLink {
	return &TUNLink{dev: dev, ep: channel.New(linkQueue, MTU, ""), log: log}
}

// Endpoint is the link endpoint for New.
func (l *TUNLink) Endpoint() stack.LinkEndpoint { return l.ep }

// Run pumps packets both ways. It returns nil once the device is closed and ctx ended or the
// endpoint closed (Proxy.Close closes it), or at once with the error of a failed device read; the
// caller then closes both. It never closes the device.
func (l *TUNLink) Run(ctx context.Context) error {
	errc := make(chan error, 2)
	go func() { errc <- l.fromTUN() }()
	go func() { errc <- l.toTUN(ctx) }()
	if err := <-errc; err != nil {
		return err
	}
	return <-errc
}

func (l *TUNLink) fromTUN() error {
	batch := l.dev.BatchSize()
	bufs := make([][]byte, batch)
	for i := range bufs {
		bufs[i] = make([]byte, tunOffset+maxPacket)
	}
	sizes := make([]int, batch)
	for {
		n, err := l.dev.Read(bufs, sizes, tunOffset)
		if errors.Is(err, tun.ErrTooManySegments) {
			// wireguard-go returns the index of the last buffer it filled, not the count: the
			// segmentation overflowed all len(bufs) buffers and sizes[n] is valid too.
			n = min(n+1, len(bufs))
			if l.readWarn.allow(time.Now()) {
				l.log.Warn("tun read: segmentation overflowed the batch, segments past it are lost", "injected", n)
			}
		}
		for i := range n {
			l.inject(bufs[i][tunOffset : tunOffset+sizes[i]])
		}
		switch {
		case err == nil, errors.Is(err, tun.ErrTooManySegments):
		case errors.Is(err, os.ErrClosed):
			return nil
		default:
			return fmt.Errorf("tun read: %w", err)
		}
	}
}

func (l *TUNLink) inject(b []byte) {
	if len(b) == 0 || header.IPVersion(b) != header.IPv6Version {
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	l.ep.InjectInbound(header.IPv6ProtocolNumber, pkt)
	pkt.DecRef()
}

// toTUN writes netstack output to the device in batches; it ends when ctx ends or the endpoint
// is closed. A failed write is logged and skipped, as wireguard-go does.
func (l *TUNLink) toTUN(ctx context.Context) error {
	batch := l.dev.BatchSize()
	bufs := make([][]byte, batch)
	for i := range bufs {
		bufs[i] = make([]byte, tunOffset+maxPacket)
	}
	out := make([][]byte, 0, batch)
	for {
		pkt := l.ep.ReadContext(ctx)
		if pkt == nil {
			return nil
		}
		out = out[:0]
		for pkt != nil {
			v := pkt.ToView()
			pkt.DecRef()
			if v.Size() <= maxPacket {
				b := bufs[len(out)][:tunOffset+v.Size()]
				copy(b[tunOffset:], v.AsSlice())
				out = append(out, b)
			}
			v.Release()
			if len(out) == batch {
				break
			}
			pkt = l.ep.Read()
		}
		if len(out) == 0 {
			continue
		}
		if _, err := l.dev.Write(out, tunOffset); err != nil {
			if errors.Is(err, os.ErrClosed) {
				return nil
			}
			if l.writeWarn.allow(time.Now()) {
				l.log.Warn("tun write failed", "error", err)
			}
		}
	}
}
