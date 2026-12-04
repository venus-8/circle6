package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// MaxLogStreams is the limit of concurrent /v1/logs streams.
	MaxLogStreams = 4
	// logQueue is the per-client queue capacity in lines.
	logQueue = 256
	// logPing is the interval of the `: ping` comment.
	logPing = 15 * time.Second
)

var (
	errTooManyStreams = errors.New("too many log streams")
	errHubClosed      = errors.New("shutting down")
)

// LogHub copies every line written to it to the connected /v1/logs clients. It is an io.Writer for
// the logger: Write never blocks and never fails. No history; each client has a fixed queue and a
// full queue drops the line for that client only.
type LogHub struct {
	ping time.Duration

	mu      sync.Mutex
	clients map[*logClient]struct{}
	closed  bool
}

type logClient struct {
	ch      chan string
	dropped atomic.Uint64
	done    chan struct{} // closed by Close
}

// NewLogHub returns a hub with no clients.
func NewLogHub() *LogHub {
	return &LogHub{ping: logPing, clients: map[*logClient]struct{}{}}
}

// Write splits p on newlines, drops empty pieces and sends each line to every client without waiting.
// The bytes are copied: slog reuses its buffer.
func (h *LogHub) Write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.clients) == 0 {
		return len(p), nil
	}
	for _, line := range strings.Split(string(p), "\n") {
		if line == "" {
			continue
		}
		for c := range h.clients {
			select {
			case c.ch <- line:
			default:
				c.dropped.Add(1)
			}
		}
	}
	return len(p), nil
}

func (h *LogHub) subscribe() (*logClient, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, errHubClosed
	}
	if len(h.clients) >= MaxLogStreams {
		return nil, errTooManyStreams
	}
	c := &logClient{ch: make(chan string, logQueue), done: make(chan struct{})}
	h.clients[c] = struct{}{}
	return c, nil
}

func (h *LogHub) unsubscribe(c *logClient) {
	h.mu.Lock()
	delete(h.clients, c)
	h.mu.Unlock()
}

func (h *LogHub) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.clients)
}

// Close ends every stream and refuses new ones.
func (h *LogHub) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.closed = true
	for c := range h.clients {
		close(c.done)
	}
	h.clients = map[*logClient]struct{}{}
}

// HandleLogs registers /v1/logs backed by h and closes h when the server shuts down.
func (s *Server) HandleLogs(h *LogHub) {
	s.http.RegisterOnShutdown(h.Close)
	s.Handle("logs", h.handler())
}

func (h *LogHub) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := h.subscribe()
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		defer h.unsubscribe(c)
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Time{})
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		if rc.Flush() != nil {
			return
		}
		h.stream(r.Context(), w, rc.Flush, c)
	})
}

// stream writes events until ctx ends, the hub closes or a write fails. Before a delivered line it
// reports the connection's dropped total when that grew since the last report.
func (h *LogHub) stream(ctx context.Context, w io.Writer, flush func() error, c *logClient) {
	tick := time.NewTicker(h.ping)
	defer tick.Stop()
	var reported uint64
	send := func(format string, args ...any) bool {
		if _, err := fmt.Fprintf(w, format, args...); err != nil {
			return false
		}
		return flush() == nil
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.done:
			for { // shutdown: flush what is already queued, such as the last log line
				select {
				case line := <-c.ch:
					if !send("data: %s\n\n", line) {
						return
					}
				default:
					return
				}
			}
		case <-tick.C:
			if !send(": ping\n\n") {
				return
			}
		case line := <-c.ch:
			if d := c.dropped.Load(); d != reported {
				reported = d
				if !send("event: dropped\ndata: %d\n\n", d) {
					return
				}
			}
			if !send("data: %s\n\n", line) {
				return
			}
		}
	}
}
