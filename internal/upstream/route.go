package upstream

import (
	"context"
	"sync"
)

// Values of Route's source.
const (
	SourceCache    = "cache"
	SourceUpstream = "upstream"
)

// Route records how one query was answered: from the cache, or from which upstream. The server puts
// one in the query's context (WithRoute); the cache and the chain fill it (SetRoute). With several
// exchanges per query (DNS64 sub-queries) SourceUpstream wins: once any exchange reached an upstream,
// a later cache hit changes nothing; otherwise the last one wins, and upstream is the last upstream
// that answered. Empty source: no exchange was recorded.
type Route struct {
	mu       sync.Mutex
	source   string
	upstream string
}

type routeKey struct{}

// WithRoute returns ctx carrying a fresh Route.
func WithRoute(ctx context.Context) (context.Context, *Route) {
	r := &Route{}
	return context.WithValue(ctx, routeKey{}, r), r
}

// SetRoute records the source (and, for SourceUpstream, the upstream's String()) in ctx's Route;
// it does nothing when ctx carries none.
func SetRoute(ctx context.Context, source, upstream string) {
	r, ok := ctx.Value(routeKey{}).(*Route)
	if !ok {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if source == SourceCache && r.source == SourceUpstream {
		return
	}
	r.source, r.upstream = source, upstream
}

// Get returns the recorded source and upstream; both are empty when nothing was recorded.
func (r *Route) Get() (source, upstream string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.source, r.upstream
}
