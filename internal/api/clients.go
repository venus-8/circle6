package api

import "net/http"

// ClientEntry is one client of /v1/clients.
type ClientEntry struct {
	Address    string           `json:"address"`
	Transports map[string]int64 `json:"transports"`
	DDR        int64            `json:"ddr"`
	Total      int64            `json:"total"`
	LastSeen   string           `json:"last_seen"`
}

// ClientOther aggregates the clients beyond the per-client cap.
type ClientOther struct {
	Clients    int64            `json:"clients"`
	Transports map[string]int64 `json:"transports"`
	DDR        int64            `json:"ddr"`
	Total      int64            `json:"total"`
}

// ClientList is the body of /v1/clients; Since is RFC 3339.
type ClientList struct {
	Since   string        `json:"since"`
	Clients []ClientEntry `json:"clients"`
	Other   ClientOther   `json:"other"`
}

// Clients serves fn() as the /v1/clients body; clients and every transports object are never null.
// Register it with Server.Handle("clients", ...); dns64 does, and only with client stats on.
func Clients(fn func() ClientList) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l := fn()
		if l.Clients == nil {
			l.Clients = []ClientEntry{}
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
