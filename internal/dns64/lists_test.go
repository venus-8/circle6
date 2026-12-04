package dns64

import (
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const (
	synthT = "64:ff9b::5db8:d822"    // listener prefix (wkp)
	synthD = "2001:db8:a::5db8:d822" // rule prefix A
	synthB = "2001:db8:b::5db8:d822" // rule prefix B
	t0     = "2026-11-25T10:00:00Z"  // fixed load time
	listRU = "ru-direct"
)

func listZone() *fakeUp {
	z := zone{}
	for _, n := range []string{"yandex.ru", "mail.yandex.ru", "static.yandex.ru", "example.ru", "ads.example.ru", "other.net"} {
		z[n+"./A"] = func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aRR(q.Question[0].Name, "93.184.216.34", 120)})
		}
		z[n+"./AAAA"] = func(q *dns.Msg) *dns.Msg { return nodata(q) }
	}
	return z.up()
}

func mustSet(t *testing.T, body string) *ListSet {
	t.Helper()
	set, _, err := ParseList([]byte(body), 1000)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func loadAt(t *testing.T, l *Lists, name, body string) {
	t.Helper()
	at, _ := time.Parse(time.RFC3339, t0)
	if _, ok := l.Load(name, mustSet(t, body), at); !ok {
		t.Fatalf("Load %s: unknown list", name)
	}
}

func answer(t *testing.T, r *Resolver, name string) string {
	t.Helper()
	resp, _ := resolveWith(t, r, name, dns.TypeAAAA)
	got := aaaaStrings(resp)
	if len(got) != 1 {
		t.Fatalf("%s: answers %v", name, got)
	}
	return got[0]
}

func TestListsSwitchPrefixOnLoadAndDelete(t *testing.T) {
	lists := NewLists([]string{listRU})
	r := NewWithLists(listZone(), wkp, false, []Rule{{Lists: []string{listRU}, Prefix: rulePrefA}}, lists)
	for _, n := range []string{"yandex.ru", "mail.yandex.ru"} {
		if got := answer(t, r, n); got != synthT {
			t.Errorf("before load %s = %s, want %s", n, got, synthT)
		}
	}
	loadAt(t, lists, listRU, "yandex.ru\n")
	for _, n := range []string{"yandex.ru", "mail.yandex.ru", "YANDEX.ru"} {
		if got := answer(t, r, n); got != synthD {
			t.Errorf("after load %s = %s, want %s", n, got, synthD)
		}
	}
	if got := answer(t, r, "other.net"); got != synthT {
		t.Errorf("unlisted name = %s, want %s", got, synthT)
	}
	if _, ok := lists.Clear(listRU); !ok {
		t.Fatal("Clear: unknown list")
	}
	for _, n := range []string{"yandex.ru", "mail.yandex.ru"} {
		if got := answer(t, r, n); got != synthT {
			t.Errorf("after delete %s = %s, want %s", n, got, synthT)
		}
	}
}

func TestListsReplaceIsWhole(t *testing.T) {
	lists := NewLists([]string{listRU})
	r := NewWithLists(listZone(), wkp, false, []Rule{{Lists: []string{listRU}, Prefix: rulePrefA}}, lists)
	loadAt(t, lists, listRU, "yandex.ru\n")
	loadAt(t, lists, listRU, "example.ru\n")
	if got := answer(t, r, "yandex.ru"); got != synthT {
		t.Errorf("yandex.ru after replace = %s, want the old content gone", got)
	}
	if got := answer(t, r, "ads.example.ru"); got != synthD {
		t.Errorf("ads.example.ru after replace = %s", got)
	}
}

func TestListsFullEntryMatchesExactNameOnly(t *testing.T) {
	lists := NewLists([]string{listRU})
	r := NewWithLists(listZone(), wkp, false, []Rule{{Lists: []string{listRU}, Prefix: rulePrefA}}, lists)
	loadAt(t, lists, listRU, "full:yandex.ru @ads\n")
	if got := answer(t, r, "yandex.ru"); got != synthD {
		t.Errorf("yandex.ru = %s, want %s", got, synthD)
	}
	if got := answer(t, r, "mail.yandex.ru"); got != synthT {
		t.Errorf("mail.yandex.ru = %s, want the listener prefix: full: is not a suffix", got)
	}
}

func TestListsLongestMatchAcrossStaticAndLists(t *testing.T) {
	lists := NewLists([]string{listRU, "ads"})
	rules := []Rule{
		{Lists: []string{listRU}, Prefix: rulePrefA},
		{Domains: []string{"static.yandex.ru"}, Lists: []string{"ads"}, Prefix: rulePrefB},
	}
	r := NewWithLists(listZone(), wkp, false, rules, lists)
	loadAt(t, lists, listRU, "yandex.ru\n")
	loadAt(t, lists, "ads", "ads.example.ru\n")
	for name, want := range map[string]string{
		"mail.yandex.ru":   synthD, // list suffix
		"static.yandex.ru": synthB, // longer static domain beats the shorter list entry
		"ads.example.ru":   synthB, // the second rule's list
		"example.ru":       synthT,
	} {
		if got := answer(t, r, name); got != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
	}
	// Equal length: the static domain wins even though the list belongs to the first rule.
	loadAt(t, lists, listRU, "static.yandex.ru\n")
	loadAt(t, lists, "ads", "yandex.ru\n")
	if got := answer(t, r, "static.yandex.ru"); got != synthB {
		t.Errorf("equal length: static %s, want the static rule's %s", got, synthB)
	}
	if got := answer(t, r, "mail.yandex.ru"); got != synthB {
		t.Errorf("mail.yandex.ru = %s, want %s (ads list, rule 2)", got, synthB)
	}
}

func TestListsStaticDomainBeatsListAtEqualLength(t *testing.T) {
	lists := NewLists([]string{listRU})
	rules := []Rule{
		{Lists: []string{listRU}, Prefix: rulePrefA},
		{Domains: []string{"yandex.ru"}, Prefix: rulePrefB},
	}
	r := NewWithLists(listZone(), wkp, false, rules, lists)
	loadAt(t, lists, listRU, "yandex.ru\n")
	if got := answer(t, r, "mail.yandex.ru"); got != synthB {
		t.Errorf("static vs list at equal length = %s, want the static rule's %s", got, synthB)
	}
}

func TestListsRuleOrderAtEqualLength(t *testing.T) {
	lists := NewLists([]string{"one", "two"})
	rules := []Rule{
		{Lists: []string{"one"}, Prefix: rulePrefA},
		{Lists: []string{"two"}, Prefix: rulePrefB},
	}
	r := NewWithLists(listZone(), wkp, false, rules, lists)
	loadAt(t, lists, "one", "yandex.ru\n")
	loadAt(t, lists, "two", "yandex.ru\n")
	if got := answer(t, r, "yandex.ru"); got != synthD {
		t.Errorf("rule order = %s, want the first rule's %s", got, synthD)
	}
}

func TestListsExactBeatsSuffixAtEqualLength(t *testing.T) {
	lists := NewLists([]string{"one", "two"})
	rules := []Rule{
		{Lists: []string{"one"}, Prefix: rulePrefA},
		{Domains: []string{"yandex.ru"}, Lists: []string{"two"}, Prefix: rulePrefB},
	}
	r := NewWithLists(listZone(), wkp, false, rules, lists)
	loadAt(t, lists, "one", "yandex.ru\n")
	loadAt(t, lists, "two", "full:yandex.ru\n")
	if got := answer(t, r, "yandex.ru"); got != synthB {
		t.Errorf("exact entry = %s, want %s", got, synthB)
	}
}

func TestListsUnknownNameMatchesNothing(t *testing.T) {
	r := NewWithLists(listZone(), wkp, false, []Rule{{Lists: []string{"nope"}, Prefix: rulePrefA}}, NewLists(nil))
	if got := answer(t, r, "yandex.ru"); got != synthT {
		t.Errorf("= %s, want %s", got, synthT)
	}
	r = NewWithLists(listZone(), wkp, false, []Rule{{Lists: []string{"nope"}, Prefix: rulePrefA}}, nil)
	if got := answer(t, r, "yandex.ru"); got != synthT {
		t.Errorf("nil registry = %s, want %s", got, synthT)
	}
}

func TestListsOneListTwoResolvers(t *testing.T) {
	lists := NewLists([]string{listRU})
	a := NewWithLists(listZone(), wkp, false, []Rule{{Lists: []string{listRU}, Prefix: rulePrefA}}, lists)
	b := NewWithLists(listZone(), wkp, false, []Rule{{Lists: []string{listRU}, Prefix: rulePrefB}}, lists)
	loadAt(t, lists, listRU, "yandex.ru\n")
	if got := answer(t, a, "yandex.ru"); got != synthD {
		t.Errorf("a = %s", got)
	}
	if got := answer(t, b, "yandex.ru"); got != synthB {
		t.Errorf("b = %s", got)
	}
}

func TestListsRegistryInfo(t *testing.T) {
	lists := NewLists([]string{"b", "a", "a"})
	lists.AddRule("a", "[::1]:5300", rulePrefA)
	lists.AddRule("a", "[::1]:5301", rulePrefB)
	lists.AddRule("zzz", "[::1]:5300", rulePrefB) // unknown: ignored
	all := lists.All()
	if len(all) != 2 || all[0].Name != "a" || all[1].Name != "b" {
		t.Fatalf("All = %+v, want a then b", all)
	}
	if !all[0].LoadedAt.IsZero() || all[0].Domains != 0 || len(all[0].Rules) != 2 || all[0].Rules[1].Listener != "[::1]:5301" {
		t.Errorf("unloaded a = %+v", all[0])
	}
	loadAt(t, lists, "a", "yandex.ru\nfull:mail.ru\n")
	in, ok := lists.Info("a")
	if !ok || in.Domains != 1 || in.Exact != 1 || in.LoadedAt.Format(time.RFC3339) != t0 {
		t.Errorf("Info a = %+v ok=%v", in, ok)
	}
	if _, ok := lists.Info("zzz"); ok {
		t.Error("Info of an unknown name = ok")
	}
	if _, ok := lists.Load("zzz", mustSet(t, "a.ru\n"), time.Now()); ok {
		t.Error("Load of an unknown name = ok")
	}
	in, _ = lists.Clear("a")
	if in.Domains != 0 || in.Exact != 0 || !in.LoadedAt.IsZero() {
		t.Errorf("after Clear = %+v", in)
	}
}

// A query during a swap sees the old set or the new one whole: the name is in both, so it must always
// get the rule's prefix; run under -race.
func TestListsConcurrentSwap(t *testing.T) {
	lists := NewLists([]string{listRU})
	r := NewWithLists(listZone(), wkp, false, []Rule{{Lists: []string{listRU}, Prefix: rulePrefA}}, lists)
	loadAt(t, lists, listRU, "yandex.ru\nexample.ru\n")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if got, _ := r.modeFor("mail.yandex.ru."); got != rulePrefA {
					t.Errorf("prefix during swap = %s, want %s", got, rulePrefA)
					return
				}
			}
		}()
	}
	for i := 0; i < 300; i++ {
		if i%2 == 0 {
			loadAt(t, lists, listRU, "yandex.ru\nexample.ru\n")
		} else {
			loadAt(t, lists, listRU, "yandex.ru\n")
		}
	}
	close(stop)
	wg.Wait()
}
