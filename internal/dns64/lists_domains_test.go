package dns64

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var addT = time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)

func mustAdd(t *testing.T, l *Lists, name, body string, now time.Time) (ListInfo, int) {
	t.Helper()
	set, _, err := ParseAdd([]byte(body), MaxListDomains)
	if err != nil {
		t.Fatal(err)
	}
	in, added, err := l.Add(name, set, now, MaxListDomains)
	if err != nil {
		t.Fatal(err)
	}
	return in, added
}

// What GET returns joined with newlines is a valid PUT body that gives the same set.
func TestListEntriesRoundTrip(t *testing.T) {
	l := NewLists([]string{listRU})
	loadAt(t, l, listRU, "YANDEX.ru.\ndomain:Mail.Yandex.ru\nfull:Exact.Example.ru\nbücher.example\nnftset=/Ads.Example.ru/4#inet#fw4#set\nDOMAIN-SUFFIX,clash.example,Proxy\n1.2.3.4\n")
	_, entries, ok := l.Entries(listRU)
	if !ok {
		t.Fatal("Entries: unknown list")
	}
	want := []string{"ads.example.ru", "clash.example", "full:exact.example.ru", "mail.yandex.ru", "xn--bcher-kva.example", "yandex.ru"}
	if !slices.Equal(entries, want) {
		t.Fatalf("entries = %v, want %v", entries, want)
	}
	again, _, err := ParseList([]byte(strings.Join(entries, "\n")+"\n"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	l2 := NewLists([]string{listRU})
	l2.Load(listRU, again, addT)
	_, entries2, _ := l2.Entries(listRU)
	if !slices.Equal(entries, entries2) {
		t.Errorf("round trip: %v != %v", entries2, entries)
	}
}

func TestListEntriesUnloadedAndUnknown(t *testing.T) {
	l := NewLists([]string{listRU})
	in, entries, ok := l.Entries(listRU)
	if !ok || entries == nil || len(entries) != 0 || !in.LoadedAt.IsZero() {
		t.Errorf("unloaded: %+v %v %v", in, entries, ok)
	}
	if _, _, ok := l.Entries("nope"); ok {
		t.Error("unknown list found")
	}
}

func TestParseEntry(t *testing.T) {
	for _, tc := range []struct {
		in    string
		name  string
		exact bool
		ok    bool
	}{
		{"Example.ORG", "example.org.", false, true},
		{"full:Example.org", "example.org.", true, true},
		{"domain:example.org", "example.org.", false, true},
		{"example.org.", "example.org.", false, true},
		{"bücher.example", "xn--bcher-kva.example.", false, true},
		{"", "", false, false},
		{"1.2.3.4", "", false, false},
		{"com", "", false, false},
		{"a.org\nb.org", "", false, false},
		{"a.org\n1.2.3.4", "", false, false},
		{"# a.org", "", false, false},
		{"*.example.org", "", false, false},
	} {
		name, exact, ok := ParseEntry(tc.in)
		if name != tc.name || exact != tc.exact || ok != tc.ok {
			t.Errorf("ParseEntry(%q) = %q %v %v, want %q %v %v", tc.in, name, exact, ok, tc.name, tc.exact, tc.ok)
		}
	}
}

func TestParseAddHasNoHalfRule(t *testing.T) {
	set, skipped, err := ParseAdd([]byte("a.ru\n1.1.1.1\n2.2.2.2\n3.3.3.3\n"), 10)
	if err != nil || set.Domains() != 1 || skipped["ip"] != 3 {
		t.Fatalf("ParseAdd: %v %v %v", set, skipped, err)
	}
	if _, _, err := ParseList([]byte("a.ru\n1.1.1.1\n2.2.2.2\n3.3.3.3\n"), 10); err == nil {
		t.Error("ParseList accepted a mostly skipped body")
	}
	var rej *RejectedError
	if _, _, err := ParseAdd([]byte("1.1.1.1\n"), 10); !errors.As(err, &rej) || rej.Skipped["ip"] != 1 {
		t.Errorf("no domain: %v", err)
	}
	if _, _, err := ParseAdd([]byte("a.ru\nb.ru\n"), 1); !errors.Is(err, ErrTooManyDomains) {
		t.Errorf("cap: %v", err)
	}
}

func TestListAddSemantics(t *testing.T) {
	l := NewLists([]string{listRU})
	// An unloaded list becomes loaded, stamped now.
	in, added := mustAdd(t, l, listRU, "a.ru\nfull:b.ru\na.ru\n", addT)
	if added != 2 || in.Domains != 1 || in.Exact != 1 || !in.LoadedAt.Equal(addT) {
		t.Fatalf("first add: %+v added %d", in, added)
	}
	// Duplicates add nothing and keep loaded_at.
	later := addT.Add(time.Hour)
	in, added = mustAdd(t, l, listRU, "A.ru\nfull:b.ru\n", later)
	if added != 0 || in.Domains != 1 || in.Exact != 1 || !in.LoadedAt.Equal(addT) {
		t.Fatalf("duplicate add: %+v added %d", in, added)
	}
	// The same name as suffix and as exact are two entries.
	in, added = mustAdd(t, l, listRU, "b.ru\nfull:a.ru\nc.ru\n", later)
	if added != 3 || in.Domains != 3 || in.Exact != 2 || !in.LoadedAt.Equal(addT) {
		t.Fatalf("mixed add: %+v added %d", in, added)
	}
	if _, _, err := l.Add("nope", &ListSet{}, addT, 10); !errors.Is(err, ErrUnknownList) {
		t.Errorf("unknown list: %v", err)
	}
}

func TestListAddCapChangesNothing(t *testing.T) {
	l := NewLists([]string{listRU})
	mustAdd(t, l, listRU, "a.ru\nb.ru\n", addT)
	set, _, _ := ParseAdd([]byte("b.ru\nc.ru\nd.ru\n"), 10)
	if _, _, err := l.Add(listRU, set, addT, 3); !errors.Is(err, ErrTooManyDomains) {
		t.Fatalf("over the cap: %v", err)
	}
	_, entries, _ := l.Entries(listRU)
	if !slices.Equal(entries, []string{"a.ru", "b.ru"}) {
		t.Errorf("list changed by a refused add: %v", entries)
	}
	if _, _, err := l.Add(listRU, set, addT, 4); err != nil {
		t.Errorf("at the cap: %v", err)
	}
}

func TestListRemoveSemantics(t *testing.T) {
	l := NewLists([]string{listRU})
	if _, err := l.Remove(listRU, "a.ru.", false); !errors.Is(err, ErrNotInList) {
		t.Errorf("unloaded list: %v", err)
	}
	mustAdd(t, l, listRU, "a.ru\nfull:b.ru\n", addT)
	if _, err := l.Remove(listRU, "b.ru.", false); !errors.Is(err, ErrNotInList) {
		t.Errorf("suffix removal of an exact entry: %v", err)
	}
	if _, err := l.Remove(listRU, "a.ru.", true); !errors.Is(err, ErrNotInList) {
		t.Errorf("exact removal of a suffix entry: %v", err)
	}
	if _, err := l.Remove("nope", "a.ru.", false); !errors.Is(err, ErrUnknownList) {
		t.Errorf("unknown list: %v", err)
	}
	in, err := l.Remove(listRU, "a.ru.", false)
	if err != nil || in.Domains != 0 || in.Exact != 1 {
		t.Fatalf("remove: %+v %v", in, err)
	}
	// The last entry goes: the list stays loaded and keeps its loaded_at.
	in, err = l.Remove(listRU, "b.ru.", true)
	if err != nil || in.Domains != 0 || in.Exact != 0 || !in.LoadedAt.Equal(addT) {
		t.Fatalf("remove last: %+v %v", in, err)
	}
	if got, _ := l.Info(listRU); !got.LoadedAt.Equal(addT) {
		t.Errorf("Info after emptying: %+v", got)
	}
	if _, err := l.Remove(listRU, "b.ru.", true); !errors.Is(err, ErrNotInList) {
		t.Errorf("remove again: %v", err)
	}
}

// A published set is never modified: a reader holding the old one still sees it after every kind of change.
func TestListChangesAreCopyOnWrite(t *testing.T) {
	l := NewLists([]string{listRU})
	mustAdd(t, l, listRU, "a.ru\n", addT)
	old := l.m[listRU].cur.Load()
	mustAdd(t, l, listRU, "b.ru\n", addT)
	if _, err := l.Remove(listRU, "a.ru.", false); err != nil {
		t.Fatal(err)
	}
	if got := old.Entries(); !slices.Equal(got, []string{"a.ru"}) {
		t.Errorf("published set changed: %v", got)
	}
}

// Writers that run together lose no update.
func TestListConcurrentAdds(t *testing.T) {
	const n = 64
	l := NewLists([]string{listRU})
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			set, _, err := ParseAdd([]byte(fmt.Sprintf("d%d.example.ru\n", i)), 10)
			if err != nil {
				t.Error(err)
				return
			}
			if _, _, err := l.Add(listRU, set, addT, MaxListDomains); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	in, _ := l.Info(listRU)
	if in.Domains != n {
		t.Fatalf("after %d concurrent adds the list has %d", n, in.Domains)
	}
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := l.Remove(listRU, fmt.Sprintf("d%d.example.ru.", i), false); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if in, _ = l.Info(listRU); in.Domains != 0 || in.LoadedAt.IsZero() {
		t.Errorf("after the removals: %+v", in)
	}
}
