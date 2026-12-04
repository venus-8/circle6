package dns64

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// MaxListBody is the largest list text the API accepts, in bytes.
	MaxListBody = 8 << 20
	// MaxListDomains is the largest number of unique entries (suffix and exact) one list may hold.
	MaxListDomains = 500_000
)

// ListSet is one loaded list: immutable once published. Keys are lower-case FQDNs with the trailing dot.
type ListSet struct {
	suffix   map[string]struct{} // the name and everything under it
	exact    map[string]struct{} // only the name itself (full: entries)
	loadedAt time.Time
}

// Domains is the number of unique suffix entries.
func (s *ListSet) Domains() int { return len(s.suffix) }

// Exact is the number of unique exact entries.
func (s *ListSet) Exact() int { return len(s.exact) }

// ListRuleRef is one rule that names a list: the listener it applies on and the rule's prefix.
type ListRuleRef struct {
	Listener string
	Prefix   netip.Prefix
}

// ListInfo is the state of one list. A zero LoadedAt means not loaded.
type ListInfo struct {
	Name     string
	Domains  int
	Exact    int
	LoadedAt time.Time
	Rules    []ListRuleRef
}

// List is one named slot; its content is swapped whole, so a query sees the old or the new set, never a mix.
type List struct {
	name  string
	mu    sync.Mutex              // serializes writers; readers use cur only
	cur   atomic.Pointer[ListSet] // nil: not loaded
	rules []ListRuleRef
	owner *Lists // the registry; its change hook runs after a swap that changed the content
}

// ErrNotInList is returned by Remove for an entry the list does not hold.
var ErrNotInList = errors.New("not in list")

// ErrUnknownList is returned for a name that is not in the registry.
var ErrUnknownList = errors.New("unknown list")

// swap is the only writer of a list: under the list's mutex it hands the current set (nil when not
// loaded) to f, which returns the next set, and publishes it; the set is never modified after that (copy
// on write). f returns the current set itself to change nothing (no store). f returning an error leaves
// the list as it was. It returns the published set (nil: not loaded), which is the state this call made.
// Every change of a list content, a future hook on list changes included, goes through this one place.
// After a change is published and the mutex is released, the registry's change hook (SetOnChange) runs
// on the caller's goroutine, so it has finished when Load, Clear, Add or Remove returns.
func (e *List) swap(f func(cur *ListSet) (*ListSet, error)) (*ListSet, error) {
	e.mu.Lock()
	cur := e.cur.Load()
	next, err := f(cur)
	if err != nil {
		e.mu.Unlock()
		return cur, err
	}
	changed := next != cur
	if changed {
		e.cur.Store(next)
	}
	e.mu.Unlock()
	if changed && e.owner != nil && e.owner.onChange != nil {
		e.owner.onChange()
	}
	return next, nil
}

// clone copies s (nil: an empty set stamped loadedAt) for a change.
func clone(s *ListSet, loadedAt time.Time) *ListSet {
	n := &ListSet{suffix: map[string]struct{}{}, exact: map[string]struct{}{}, loadedAt: loadedAt}
	if s == nil {
		return n
	}
	n.loadedAt = s.loadedAt
	maps.Copy(n.suffix, s.suffix)
	maps.Copy(n.exact, s.exact)
	return n
}

// Entries returns the entries sorted: suffix entries as "example.org", exact ones as "full:example.org"
// (no trailing dot), so the lines joined with newlines are a valid list body.
func (s *ListSet) Entries() []string {
	out := make([]string, 0, len(s.suffix)+len(s.exact))
	for n := range s.suffix {
		out = append(out, strings.TrimSuffix(n, "."))
	}
	for n := range s.exact {
		out = append(out, "full:"+strings.TrimSuffix(n, "."))
	}
	sort.Strings(out)
	return out
}

// Lists is the registry of every list name a rule references. The names and rule references are fixed
// before the first query (NewLists, AddRule); only the content of a list changes afterwards.
type Lists struct {
	m        map[string]*List
	onChange func()
}

// SetOnChange sets f to run after every change of any list content (Load, Clear, Add, Remove), once the
// new content is published. Call it before the registry is used by other goroutines.
func (l *Lists) SetOnChange(f func()) { l.onChange = f }

// NewLists returns a registry with one empty slot per name.
func NewLists(names []string) *Lists {
	l := &Lists{m: make(map[string]*List, len(names))}
	for _, n := range names {
		if l.m[n] == nil {
			l.m[n] = &List{name: n, owner: l}
		}
	}
	return l
}

// AddRule records that a rule with prefix applies on listener and names the list; a name that is not in
// the registry is ignored. Call it before the registry is used by other goroutines.
func (l *Lists) AddRule(name, listener string, prefix netip.Prefix) {
	if e := l.m[name]; e != nil {
		e.rules = append(e.rules, ListRuleRef{Listener: listener, Prefix: prefix})
	}
}

// get returns the slot of name, nil when absent (also on a nil registry).
func (l *Lists) get(name string) *List {
	if l == nil {
		return nil
	}
	return l.m[name]
}

// Has reports whether name is a registered list.
func (l *Lists) Has(name string) bool { return l.get(name) != nil }

func (e *List) info() ListInfo { return e.infoOf(e.cur.Load()) }

// infoOf is the state of the list with content s (nil: not loaded).
func (e *List) infoOf(s *ListSet) ListInfo {
	in := ListInfo{Name: e.name, Rules: e.rules}
	if s != nil {
		in.Domains, in.Exact, in.LoadedAt = s.Domains(), s.Exact(), s.loadedAt
	}
	return in
}

// Info returns the state of one list.
func (l *Lists) Info(name string) (ListInfo, bool) {
	if !l.Has(name) {
		return ListInfo{}, false
	}
	return l.m[name].info(), true
}

// All returns every list, sorted by name.
func (l *Lists) All() []ListInfo {
	if l == nil {
		return nil
	}
	out := make([]ListInfo, 0, len(l.m))
	for _, e := range l.m {
		out = append(out, e.info())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Load replaces the content of name with set, stamped now, and returns the new state. set must not be
// used by the caller afterwards.
func (l *Lists) Load(name string, set *ListSet, now time.Time) (ListInfo, bool) {
	if !l.Has(name) {
		return ListInfo{}, false
	}
	set.loadedAt = now
	e := l.m[name]
	s, _ := e.swap(func(*ListSet) (*ListSet, error) { return set, nil })
	return e.infoOf(s), true
}

// Clear empties name and returns the new state.
func (l *Lists) Clear(name string) (ListInfo, bool) {
	if !l.Has(name) {
		return ListInfo{}, false
	}
	e := l.m[name]
	s, _ := e.swap(func(*ListSet) (*ListSet, error) { return nil, nil })
	return e.infoOf(s), true
}

// Entries returns the state of name and its sorted entries (see ListSet.Entries); a list that is not
// loaded has none.
func (l *Lists) Entries(name string) (ListInfo, []string, bool) {
	if !l.Has(name) {
		return ListInfo{}, nil, false
	}
	e := l.m[name]
	s := e.cur.Load()
	if s == nil {
		return e.infoOf(nil), []string{}, true
	}
	return e.infoOf(s), s.Entries(), true
}

// Add adds the entries of add to name and returns the new state and how many were new. A list that was
// not loaded becomes loaded, stamped now; a loaded one keeps its loaded_at. More than maxDomains unique
// entries in all is ErrTooManyDomains and changes nothing; an unknown name is ErrUnknownList. Adding
// nothing new changes nothing. add is only read.
func (l *Lists) Add(name string, add *ListSet, now time.Time, maxDomains int) (ListInfo, int, error) {
	if !l.Has(name) {
		return ListInfo{}, 0, ErrUnknownList
	}
	e := l.m[name]
	added := 0
	s, err := e.swap(func(cur *ListSet) (*ListSet, error) {
		added = 0
		next := clone(cur, now)
		for n := range add.suffix {
			if _, ok := next.suffix[n]; !ok {
				next.suffix[n] = struct{}{}
				added++
			}
		}
		for n := range add.exact {
			if _, ok := next.exact[n]; !ok {
				next.exact[n] = struct{}{}
				added++
			}
		}
		if len(next.suffix)+len(next.exact) > maxDomains {
			return nil, fmt.Errorf("%w: more than %d", ErrTooManyDomains, maxDomains)
		}
		if added == 0 && cur != nil {
			return cur, nil
		}
		return next, nil
	})
	if err != nil {
		return ListInfo{}, 0, err
	}
	return e.infoOf(s), added, nil
}

// Remove removes one entry (a normalized name with the trailing dot, exact for a full: entry) from name
// and returns the new state. A list emptied this way stays loaded with its loaded_at. An entry that is
// not there is ErrNotInList (also when the list is not loaded); an unknown name is ErrUnknownList.
func (l *Lists) Remove(name, entry string, exact bool) (ListInfo, error) {
	if !l.Has(name) {
		return ListInfo{}, ErrUnknownList
	}
	e := l.m[name]
	s, err := e.swap(func(cur *ListSet) (*ListSet, error) {
		if cur == nil {
			return nil, ErrNotInList
		}
		from := cur.suffix
		if exact {
			from = cur.exact
		}
		if _, ok := from[entry]; !ok {
			return nil, ErrNotInList
		}
		next := clone(cur, time.Time{})
		if exact {
			delete(next.exact, entry)
		} else {
			delete(next.suffix, entry)
		}
		return next, nil
	})
	if err != nil {
		return ListInfo{}, err
	}
	return e.infoOf(s), nil
}

// listRef ties a list to the first rule of one resolver that names it.
type listRef struct {
	list *List
	rule *Rule
}
