package api

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// ListsName is the route of the runtime domain lists: GET /v1/lists, PUT and DELETE /v1/lists/<name>.
const ListsName = "lists"

// ListRule is one rule that names a list.
type ListRule struct {
	Listener string `json:"listener"`
	Prefix   string `json:"prefix"`
}

// ListItem is the state of one list: an item of GET /v1/lists and the body of a DELETE. LoadedAt is
// null while the list is not loaded.
type ListItem struct {
	Name     string     `json:"name"`
	Domains  int        `json:"domains"`
	Exact    int        `json:"exact"`
	LoadedAt *time.Time `json:"loaded_at"`
	Rules    []ListRule `json:"rules"`
}

// ListLoaded is the body of a successful PUT.
type ListLoaded struct {
	Name     string         `json:"name"`
	Domains  int            `json:"domains"`
	Exact    int            `json:"exact"`
	Skipped  map[string]int `json:"skipped"`
	LoadedAt time.Time      `json:"loaded_at"`
}

// ListEntries is the body of GET /v1/lists/<name>: Entries is sorted, suffix entries plain and exact ones
// "full:"-prefixed, so they joined with newlines are a valid PUT body; never null.
type ListEntries struct {
	Name     string     `json:"name"`
	Domains  int        `json:"domains"`
	Exact    int        `json:"exact"`
	LoadedAt *time.Time `json:"loaded_at"`
	Entries  []string   `json:"entries"`
}

// ListAdded is the body of a successful POST /v1/lists/<name>/domains. Added counts new entries only;
// Skipped counts the lines that were not domains per reason.
type ListAdded struct {
	Name     string         `json:"name"`
	Domains  int            `json:"domains"`
	Exact    int            `json:"exact"`
	Added    int            `json:"added"`
	Skipped  map[string]int `json:"skipped"`
	LoadedAt time.Time      `json:"loaded_at"`
}

// ListError is a refused request: Status is the HTTP status (400, 404, 413 or 422), Skipped is sent when non-nil.
type ListError struct {
	Status  int
	Msg     string
	Skipped map[string]int
}

func (e *ListError) Error() string { return e.Msg }

// ListControl wires the lists route to a binary. Load takes the body text and replaces the list whole
// or returns the refusal; the route reads at most MaxBody bytes (413 above).
type ListControl struct {
	MaxBody int64
	Has     func(name string) bool
	List    func() []ListItem
	Load    func(name string, body []byte) (ListLoaded, *ListError)
	Clear   func(name string) ListItem
	// Entries reads one list (GET /v1/lists/<name>).
	Entries func(name string) ListEntries
	// Add adds the entries of a body (POST /v1/lists/<name>/domains).
	Add func(name string, body []byte) (ListAdded, *ListError)
	// Remove removes one entry as written in the path (DELETE /v1/lists/<name>/domains/<entry>).
	Remove func(name, entry string) (ListItem, *ListError)
}

// listAllow is the Allow header of a route under /v1/lists/: item is the non-empty path after "lists/".
// ok is false for a path that is no route (more than name, "domains" and an entry).
func listAllow(item string) (allow string, ok bool) {
	name, rest, more := strings.Cut(item, "/")
	if name == "" {
		return "", false
	}
	if !more {
		return "GET, PUT, DELETE", true
	}
	coll, entry, hasEntry := strings.Cut(rest, "/")
	switch {
	case coll != "domains" || strings.Contains(entry, "/"):
		return "", false
	case !hasEntry:
		return http.MethodPost, true
	case entry == "":
		return "", false
	}
	return http.MethodDelete, true
}

// Lists serves GET /v1/lists; GET, PUT (body = list text) and DELETE on /v1/lists/<name>; POST (body = list
// text) on /v1/lists/<name>/domains; DELETE on /v1/lists/<name>/domains/<entry>. Register it with
// Server.Handle(ListsName, ...); the server lets only those methods through.
func Lists(c ListControl) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, item := strings.CutPrefix(strings.TrimPrefix(r.URL.Path, prefix+ListsName), "/")
		if !item { // /v1/lists
			items := c.List()
			if items == nil {
				items = []ListItem{}
			}
			writeJSON(w, http.StatusOK, map[string]any{"lists": items})
			return
		}
		name, rest, _ := strings.Cut(path, "/")
		if !c.Has(name) {
			writeError(w, http.StatusNotFound, "unknown list")
			return
		}
		switch {
		case rest == "": // /v1/lists/<name>
			switch r.Method {
			case http.MethodGet:
				writeJSON(w, http.StatusOK, c.Entries(name))
			case http.MethodDelete:
				writeJSON(w, http.StatusOK, c.Clear(name))
			default:
				c.put(w, r, name)
			}
		case r.Method == http.MethodDelete: // /v1/lists/<name>/domains/<entry>
			entry := strings.TrimPrefix(rest, "domains/")
			it, lerr := c.Remove(name, entry)
			if lerr != nil {
				writeError(w, lerr.Status, lerr.Msg)
				return
			}
			writeJSON(w, http.StatusOK, it)
		default: // POST /v1/lists/<name>/domains
			body, ok := readBody(w, r, c.MaxBody)
			if !ok {
				return
			}
			added, lerr := c.Add(name, body)
			writeListResult(w, added, lerr)
		}
	})
}

func (c ListControl) put(w http.ResponseWriter, r *http.Request, name string) {
	body, ok := readBody(w, r, c.MaxBody)
	if !ok {
		return
	}
	loaded, lerr := c.Load(name, body)
	writeListResult(w, loaded, lerr)
}

// readBody reads at most limit bytes; on failure it has written the 413 or 400.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "body too large")
		} else {
			writeError(w, http.StatusBadRequest, "cannot read body")
		}
		return nil, false
	}
	return body, true
}

func writeListResult(w http.ResponseWriter, ok any, lerr *ListError) {
	switch {
	case lerr == nil:
		writeJSON(w, http.StatusOK, ok)
	case lerr.Skipped != nil:
		writeJSON(w, lerr.Status, map[string]any{"error": lerr.Msg, "skipped": lerr.Skipped})
	default:
		writeError(w, lerr.Status, lerr.Msg)
	}
}
