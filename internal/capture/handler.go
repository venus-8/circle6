package capture

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/venus-8/circle6/internal/api"
)

// sendBuf caps the TCP send buffer on a capture connection. The kernel default
// holds megabytes, so a client that stops reading never blocks a write and the
// 5s deadline never runs.
const sendBuf = 16 << 10

// Handler is GET /v1/capture. The API server already enforces the JWT and GET.
// client=<ip> limits this subscriber to that address; a bad value is 400.
// The fifth subscriber is 503. Recording stops when this request's context ends.
func (h *Hub) Handler() http.Handler {
	return http.HandlerFunc(h.serveHTTP)
}

func (h *Hub) serveHTTP(w http.ResponseWriter, r *http.Request) {
	filter, filtered, ok := clientFilter(r)
	if !ok {
		writeCaptureError(w, http.StatusBadRequest, "bad client")
		return
	}
	s, err := h.subscribe(filter, filtered)
	if err != nil {
		writeCaptureError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	defer h.unsubscribe(s)
	h.armKeepAlive(r.Context())
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		return
	}
	// net/http accepts the body into its buffer and Flush returns, so a client that
	// stops reading never blocks this goroutine and the 5s deadline never runs.
	// After the 200, hijack and write the chunks on that conn only. In-memory
	// writers have no Hijacker and stay on the ResponseWriter path.
	if hj, ok := w.(http.Hijacker); ok {
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		if rw != nil {
			_ = rw.Flush()
		}
		h.serveHijacked(r.Context(), conn, s)
		return
	}
	h.stream(r.Context(), s, func(format string, args ...any) bool {
		return h.writeTimed(r.Context(), rc, w, format, args...)
	})
}

// clientFilter parses client=. An empty value means every row. ok is false when the value does not parse.
func clientFilter(r *http.Request) (filter netip.Addr, filtered, ok bool) {
	raw := r.URL.Query().Get("client")
	if raw == "" {
		return netip.Addr{}, false, true
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false, false
	}
	return addr.Unmap().WithZone(""), true, true
}

// armKeepAlive enables TCP keepalive on this subscriber's conn only.
// New does not set it. A missing conn (in-process tests) is left alone.
// The send buffer is capped so a client that stops reading blocks a write.
func (h *Hub) armKeepAlive(ctx context.Context) {
	tcp := tcpConnOf(api.Conn(ctx))
	if tcp == nil {
		return
	}
	_ = tcp.SetWriteBuffer(sendBuf)
	_ = tcp.SetKeepAliveConfig(h.ka)
}

func tcpConnOf(c net.Conn) *net.TCPConn {
	if c == nil {
		return nil
	}
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	tcp, _ := c.(*net.TCPConn)
	return tcp
}

// serveHijacked owns conn. A read error (peer close, or keepalive after the peer
// stops acknowledging) cancels only this stream. The 5s watch closes this conn
// if a chunk write is still blocked; other subscribers are other conns.
func (h *Hub) serveHijacked(ctx context.Context, conn net.Conn, s *sub) {
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		buf := make([]byte, 256)
		for {
			n, err := conn.Read(buf)
			if err != nil || n == 0 {
				cancel()
				return
			}
		}
	}()
	h.stream(ctx, s, func(format string, args ...any) bool {
		return h.writeChunk(conn, format, args...)
	})
}

func (h *Hub) stream(ctx context.Context, s *sub, write func(string, ...any) bool) {
	ping := h.ping
	if ping <= 0 {
		ping = pingEvery
	}
	tick := time.NewTicker(ping)
	defer tick.Stop()
	var reported uint64
	deliver := func(row row) bool {
		if d := s.dropped.Load(); d != reported {
			reported = d
			if !write("event: dropped\ndata: %d\n\n", d) {
				return false
			}
		}
		payload, err := row.payload()
		if err != nil || !write("data: %s\n\n", payload) {
			return false
		}
		return true
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.done:
			for {
				select {
				case row := <-s.ch:
					if !deliver(row) {
						return
					}
				default:
					return
				}
			}
		case <-tick.C:
			if !write(": ping\n\n") {
				return
			}
		case row := <-s.ch:
			if !deliver(row) {
				return
			}
		}
	}
}

// writeTimed bounds one ping or event write, then clears the deadline so an idle live client is not killed.
// A writer with no deadlines (ErrNotSupported) is still written.
// A full window still ACKs, so the deadline does not return from that write. When the request has a
// connection, the timer closes that connection if the write is still blocked at writeWait.
// A nil conn (in-memory tests) starts no timer.
func (h *Hub) writeTimed(ctx context.Context, rc *http.ResponseController, w io.Writer, format string, args ...any) bool {
	if err := rc.SetWriteDeadline(time.Now().Add(writeWait)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return false
	}
	stop := func() {}
	if conn := api.Conn(ctx); conn != nil {
		stop = armWriteWatch(conn)
	}
	defer stop()
	if _, err := fmt.Fprintf(w, format, args...); err != nil {
		return false
	}
	if err := rc.Flush(); err != nil {
		return false
	}
	if err := rc.SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return false
	}
	return true
}

// writeChunk is one SSE frame on the hijacked conn, in the chunked framing the 200 already promised.
func (h *Hub) writeChunk(conn net.Conn, format string, args ...any) bool {
	body := fmt.Appendf(nil, format, args...)
	frame := fmt.Appendf(nil, "%x\r\n", len(body))
	frame = append(frame, body...)
	frame = append(frame, "\r\n"...)
	stop := armWriteWatch(conn)
	defer stop()
	if err := conn.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
		return false
	}
	if _, err := conn.Write(frame); err != nil {
		return false
	}
	if err := conn.SetWriteDeadline(time.Time{}); err != nil {
		return false
	}
	return true
}

// armWriteWatch closes conn if the write is still running at writeWait.
// stop must run when the write returns. A write that finished first does not close the conn.
func armWriteWatch(conn net.Conn) func() {
	timer := time.NewTimer(writeWait)
	stopped := make(chan struct{})
	go func() {
		select {
		case <-timer.C:
			_ = conn.Close()
		case <-stopped:
		}
	}()
	return func() {
		if timer.Stop() {
			close(stopped)
		}
	}
}

func (r row) payload() ([]byte, error) {
	return json.Marshal(struct {
		Time   string `json:"time"`
		Client string `json:"client"`
		QName  string `json:"qname"`
		QType  string `json:"qtype"`
		RCode  string `json:"rcode"`
	}{
		Time:   r.Time.UTC().Format(time.RFC3339Nano),
		Client: r.Client.String(),
		QName:  r.QName,
		QType:  r.QType,
		RCode:  r.RCode,
	})
}

func writeCaptureError(w http.ResponseWriter, code int, msg string) {
	b, err := json.Marshal(struct {
		Error string `json:"error"`
	}{Error: msg})
	if err != nil {
		code = http.StatusInternalServerError
		b = []byte(`{"error":"internal error"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(append(b, '\n'))
}
