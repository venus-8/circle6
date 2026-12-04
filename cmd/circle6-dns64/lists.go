package main

import (
	"errors"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"time"

	"github.com/venus-8/circle6/internal/api"
	"github.com/venus-8/circle6/internal/config"
	"github.com/venus-8/circle6/internal/dns64"
)

// listNames is every list name a rule of an active listener references, in first-seen order.
func listNames(listeners []config.Listener) []string {
	var names []string
	seen := map[string]bool{}
	for _, l := range listeners {
		for _, r := range l.Rules {
			for _, n := range r.Lists {
				if !seen[n] {
					seen[n] = true
					names = append(names, n)
				}
			}
		}
	}
	return names
}

func listItem(in dns64.ListInfo) api.ListItem {
	it := api.ListItem{Name: in.Name, Domains: in.Domains, Exact: in.Exact, Rules: make([]api.ListRule, 0, len(in.Rules))}
	if !in.LoadedAt.IsZero() {
		t := in.LoadedAt.UTC().Truncate(time.Second)
		it.LoadedAt = &t
	}
	for _, r := range in.Rules {
		it.Rules = append(it.Rules, api.ListRule{Listener: r.Listener, Prefix: r.Prefix.String()})
	}
	return it
}

// listRefusal maps a parse or change error to the API refusal.
func listRefusal(err error) *api.ListError {
	var rej *dns64.RejectedError
	switch {
	case errors.Is(err, dns64.ErrTooManyDomains):
		return &api.ListError{Status: http.StatusRequestEntityTooLarge, Msg: err.Error()}
	case errors.As(err, &rej):
		return &api.ListError{Status: http.StatusUnprocessableEntity, Msg: rej.Msg, Skipped: rej.Skipped}
	case errors.Is(err, dns64.ErrUnknownList):
		return &api.ListError{Status: http.StatusNotFound, Msg: "unknown list"}
	case errors.Is(err, dns64.ErrNotInList):
		return &api.ListError{Status: http.StatusNotFound, Msg: "not in list"}
	}
	return &api.ListError{Status: http.StatusInternalServerError, Msg: "internal error"}
}

func skippedTotal(skipped map[string]int) int {
	total := 0
	for _, n := range skipped {
		total += n
	}
	return total
}

// listControl is the lists route over the registry. API changes are memory only.
// A configured file seeds the list at startup and is never written.
func listControl(lists *dns64.Lists, log *slog.Logger) api.ListControl {
	return api.ListControl{
		MaxBody: dns64.MaxListBody,
		Has:     lists.Has,
		List: func() []api.ListItem {
			all := lists.All()
			out := make([]api.ListItem, 0, len(all))
			for _, in := range all {
				out = append(out, listItem(in))
			}
			return out
		},
		Entries: func(name string) api.ListEntries {
			in, entries, _ := lists.Entries(name)
			it := listItem(in)
			return api.ListEntries{Name: name, Domains: in.Domains, Exact: in.Exact, LoadedAt: it.LoadedAt, Entries: entries}
		},
		Add: func(name string, body []byte) (api.ListAdded, *api.ListError) {
			set, skipped, err := dns64.ParseAdd(body, dns64.MaxListDomains)
			if err != nil {
				return api.ListAdded{}, listRefusal(err)
			}
			in, added, err := lists.Add(name, set, time.Now(), dns64.MaxListDomains)
			if err != nil {
				return api.ListAdded{}, listRefusal(err)
			}
			log.Info("list domains added", "name", name, "added", added, "skipped", skippedTotal(skipped))
			return api.ListAdded{Name: name, Domains: in.Domains, Exact: in.Exact, Added: added, Skipped: skipped, LoadedAt: in.LoadedAt.UTC().Truncate(time.Second)}, nil
		},
		Remove: func(name, entry string) (api.ListItem, *api.ListError) {
			n, exact, ok := dns64.ParseEntry(entry)
			if !ok {
				return api.ListItem{}, &api.ListError{Status: http.StatusBadRequest, Msg: "bad entry"}
			}
			in, err := lists.Remove(name, n, exact)
			if err != nil {
				return api.ListItem{}, listRefusal(err)
			}
			log.Info("list domain removed", "name", name, "entry", entry)
			return listItem(in), nil
		},
		Load: func(name string, body []byte) (api.ListLoaded, *api.ListError) {
			set, skipped, err := dns64.ParseList(body, dns64.MaxListDomains)
			if err != nil {
				return api.ListLoaded{}, listRefusal(err)
			}
			in, ok := lists.Load(name, set, time.Now())
			if !ok {
				return api.ListLoaded{}, &api.ListError{Status: http.StatusNotFound, Msg: "unknown list"}
			}
			total := skippedTotal(skipped)
			log.Info("list loaded", "name", name, "domains", in.Domains, "exact", in.Exact, "skipped", total)
			return api.ListLoaded{Name: name, Domains: in.Domains, Exact: in.Exact, Skipped: skipped, LoadedAt: in.LoadedAt.UTC().Truncate(time.Second)}, nil
		},
		Clear: func(name string) api.ListItem {
			in, _ := lists.Clear(name)
			log.Info("list cleared", "name", name)
			return listItem(in)
		},
	}
}

// listFiles is dns64.lists as name -> path, nil when the section is absent.
func listFiles(cfg *config.Config) map[string]string {
	if len(cfg.DNS64.ListFiles) == 0 {
		return nil
	}
	out := make(map[string]string, len(cfg.DNS64.ListFiles))
	for n, f := range cfg.DNS64.ListFiles {
		out[n] = f.File
	}
	return out
}

// seedLists reads each dns64.lists file into the registry before listeners open.
// A relative path is resolved against the directory of configPath. API changes
// afterwards stay in memory; this does not write the files.
func seedLists(lists *dns64.Lists, cfg *config.Config, configPath string, log *slog.Logger) error {
	files := listFiles(cfg)
	if len(files) == 0 {
		return nil
	}
	dir := ""
	if configPath != "" {
		dir = filepath.Dir(configPath)
	}
	if err := dns64.LoadListFiles(lists, files, dir, time.Now()); err != nil {
		return err
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		in, _ := lists.Info(n)
		log.Info("list seeded", "name", n, "domains", in.Domains, "exact", in.Exact)
	}
	return nil
}
