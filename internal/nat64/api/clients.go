package api

import "net/http"

// FlowClientEntry is one client of /v1/clients. There is no ddr key. Live and the byte
// counters are always present, including zero.
type FlowClientEntry struct {
	Address       string           `json:"address"`
	Transports    map[string]int64 `json:"transports"`
	Total         int64            `json:"total"`
	LastSeen      string           `json:"last_seen"`
	Live          int64            `json:"live"`
	BytesToIPv4   int64            `json:"bytes_to_ipv4"`
	BytesFromIPv4 int64            `json:"bytes_from_ipv4"`
	Refused       int64            `json:"refused"`
}

// FlowClientOther aggregates the clients beyond the per-client cap. No ddr key.
type FlowClientOther struct {
	Clients       int64            `json:"clients"`
	Transports    map[string]int64 `json:"transports"`
	Total         int64            `json:"total"`
	Live          int64            `json:"live"`
	BytesToIPv4   int64            `json:"bytes_to_ipv4"`
	BytesFromIPv4 int64            `json:"bytes_from_ipv4"`
	Refused       int64            `json:"refused"`
}

// FlowClientList is the body of /v1/clients. Since is RFC 3339.
type FlowClientList struct {
	Since   string            `json:"since"`
	Clients []FlowClientEntry `json:"clients"`
	Other   FlowClientOther   `json:"other"`
}

// FlowClients serves fn() as the /v1/clients body. clients and every transports object are
// never null. There is no ddr key. Register it with Server.Handle("clients", ...) behind WhenMetrics.
func FlowClients(fn func() FlowClientList) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		l := fn()
		if l.Clients == nil {
			l.Clients = []FlowClientEntry{}
		}
		for i := range l.Clients {
			if l.Clients[i].Transports == nil {
				l.Clients[i].Transports = map[string]int64{}
			}
		}
		if l.Other.Transports == nil {
			l.Other.Transports = map[string]int64{}
		}
		writeJSON(w, http.StatusOK, l)
	})
}
