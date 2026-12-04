package dns64

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func exampleListZone(names ...string) *fakeUp {
	z := zone{}
	for _, n := range names {
		name := n
		z[name+"./A"] = func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aRR(q.Question[0].Name, "93.184.216.34", 120)})
		}
		z[name+"./AAAA"] = func(q *dns.Msg) *dns.Msg { return nodata(q) }
	}
	return z.up()
}

func writeListFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestListFileAnswersFromFile(t *testing.T) {
	dir := t.TempDir()
	path := writeListFile(t, dir, "seed.txt", "example.test\nfull:exact.example.test\n")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lists := NewLists([]string{"direct", "open"})
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	if err := LoadListFiles(lists, map[string]string{"direct": path}, dir, now); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil || string(after) != string(before) {
		t.Fatalf("file changed: %q", after)
	}
	r := NewWithLists(exampleListZone("example.test", "sub.example.test", "exact.example.test", "outside.test"), wkp, false, []Rule{
		{Lists: []string{"direct"}, Prefix: rulePrefA},
		{Lists: []string{"open"}, Prefix: rulePrefB},
	}, lists)
	for _, n := range []string{"example.test", "sub.example.test", "exact.example.test"} {
		if got := answer(t, r, n); got != synthD {
			t.Errorf("seeded %s = %s, want %s", n, got, synthD)
		}
	}
	// outside.test does not end in example.test, so the seeded suffix does not cover it.
	if got := answer(t, r, "outside.test"); got != synthT {
		t.Errorf("name outside the file = %s, want the listener prefix %s", got, synthT)
	}
	open, ok := lists.Info("open")
	if !ok || !open.LoadedAt.IsZero() || open.Domains != 0 || open.Exact != 0 {
		t.Errorf("list with no file = %+v", open)
	}
	in, _ := lists.Info("direct")
	if !in.LoadedAt.Equal(now) || in.Domains != 1 || in.Exact != 1 {
		t.Errorf("seeded info = %+v", in)
	}
	// A later API replace stays in memory and does not touch the file.
	if _, ok := lists.Load("direct", mustSet(t, "outside.test\n"), now); !ok {
		t.Fatal("replace")
	}
	if got := answer(t, r, "example.test"); got != synthT {
		t.Errorf("after replace example.test = %s, want %s", got, synthT)
	}
	if got := answer(t, r, "outside.test"); got != synthD {
		t.Errorf("after replace outside.test = %s, want %s", got, synthD)
	}
	if again, err := os.ReadFile(path); err != nil || string(again) != string(before) {
		t.Fatalf("replace wrote the file: %q", again)
	}
}

func TestListFileRelativeToConfigDir(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	other := filepath.Join(root, "other")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	writeListFile(t, cfgDir, "seed.txt", "example.test\n")
	writeListFile(t, other, "seed.txt", "other.example.test\n")
	lists := NewLists([]string{"direct"})
	if err := LoadListFiles(lists, map[string]string{"direct": "seed.txt"}, cfgDir, time.Now()); err != nil {
		t.Fatal(err)
	}
	_, entries, ok := lists.Entries("direct")
	if !ok || strings.Join(entries, ",") != "example.test" {
		t.Fatalf("entries = %v, want the file next to the config", entries)
	}
	abs := filepath.Join(other, "seed.txt")
	lists = NewLists([]string{"direct"})
	if err := LoadListFiles(lists, map[string]string{"direct": abs}, cfgDir, time.Now()); err != nil {
		t.Fatal(err)
	}
	_, entries, ok = lists.Entries("direct")
	if !ok || strings.Join(entries, ",") != "other.example.test" {
		t.Fatalf("absolute path entries = %v, want the file outside the config dir", entries)
	}
}

func TestListFileStartupRefusals(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.txt")
	bad := writeListFile(t, dir, "bad.txt", "example.test\nnot-a-domain\n!!!\n")
	dirPath := filepath.Join(dir, "adir")
	if err := os.Mkdir(dirPath, 0o755); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(dir, "big.txt")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(int64(MaxListBody) + 1); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		file string
		want string
	}{
		{"missing", missing, "no such file"},
		{"bad line", bad, "not domains"},
		{"unreadable", dirPath, "directory"},
		{"over cap", big, "exceeds"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lists := NewLists([]string{"direct"})
			err := LoadListFiles(lists, map[string]string{"direct": tc.file}, dir, time.Now())
			if err == nil {
				t.Fatal("err = nil, want a startup error")
			}
			msg := err.Error()
			if !strings.Contains(msg, "dns64.lists.direct") || !strings.Contains(msg, tc.file) || !strings.Contains(msg, tc.want) {
				t.Fatalf("err = %v, want the key, the path and %q", err, tc.want)
			}
			in, _ := lists.Info("direct")
			if !in.LoadedAt.IsZero() {
				t.Fatalf("refused file left the list loaded: %+v", in)
			}
		})
	}
}

func TestListFileSkippedLineStillLoads(t *testing.T) {
	dir := t.TempDir()
	path := writeListFile(t, dir, "seed.txt", "example.test\n1.2.3.4\n")
	lists := NewLists([]string{"direct"})
	if err := LoadListFiles(lists, map[string]string{"direct": path}, dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	_, entries, _ := lists.Entries("direct")
	if strings.Join(entries, ",") != "example.test" {
		t.Fatalf("entries = %v", entries)
	}
}

func TestListFileUnreferencedName(t *testing.T) {
	dir := t.TempDir()
	path := writeListFile(t, dir, "seed.txt", "example.test\n")
	err := LoadListFiles(NewLists([]string{"open"}), map[string]string{"direct": path}, dir, time.Now())
	if err == nil || !strings.Contains(err.Error(), "dns64.lists.direct") || !strings.Contains(err.Error(), "no rule names this list") {
		t.Fatalf("err = %v", err)
	}
}

func TestListFileRelativeNeedsConfigDir(t *testing.T) {
	err := LoadListFiles(NewLists([]string{"direct"}), map[string]string{"direct": "seed.txt"}, "", time.Now())
	if err == nil || !strings.Contains(err.Error(), "dns64.lists.direct") || !strings.Contains(err.Error(), "seed.txt") {
		t.Fatalf("err = %v", err)
	}
}

func TestListFileTooManyDomains(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "many.txt")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriterSize(f, 1<<20)
	for i := 0; i <= MaxListDomains; i++ {
		if _, err := fmt.Fprintf(w, "%d.e\n", i); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() > MaxListBody {
		t.Fatalf("fixture is %d bytes, over the body cap", st.Size())
	}
	lists := NewLists([]string{"direct"})
	err = LoadListFiles(lists, map[string]string{"direct": path}, dir, time.Now())
	if err == nil || !errors.Is(err, ErrTooManyDomains) || !strings.Contains(err.Error(), "dns64.lists.direct") || !strings.Contains(err.Error(), path) {
		t.Fatalf("err = %v", err)
	}
	in, _ := lists.Info("direct")
	if !in.LoadedAt.IsZero() {
		t.Fatalf("over-cap file left the list loaded: %+v", in)
	}
}

func TestListFileEmptyMap(t *testing.T) {
	if err := LoadListFiles(NewLists(nil), nil, "", time.Now()); err != nil {
		t.Fatal(err)
	}
}
