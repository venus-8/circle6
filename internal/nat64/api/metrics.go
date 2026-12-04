package api

import "net/http"

// Values of Metric.Type.
const (
	MetricCounter = "counter" // monotonic since start
	MetricGauge   = "gauge"   // current value
	MetricRatio   = "ratio"   // 0..1
)

// Metric is one entry of /v1/metrics.
type Metric struct {
	Name  string  `json:"name"`
	Value float64 `json:"value"`
	Type  string  `json:"type"`
}

// Metrics serves {"metrics":[...]} from fn, in the order fn returns. Register it with
// Server.Handle("metrics", ...); circle6-nat64 does.
func Metrics(fn func() []Metric) http.Handler {
	return provider(func() any { return map[string][]Metric{"metrics": fn()} })
}
