package dns64

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestParseListLineTable(t *testing.T) {
	for _, tc := range []struct {
		line   string
		name   string // lower-case FQDN, empty when skipped
		exact  bool
		reason string
	}{
		{line: "yandex.ru", name: "yandex.ru."},
		{line: "Yandex.RU", name: "yandex.ru."},
		{line: ".yandex.ru", name: "yandex.ru."},
		{line: "yandex.ru.", name: "yandex.ru."},
		{line: "domain:yandex.ru", name: "yandex.ru."},
		{line: "domain:yandex.ru @cn", name: "yandex.ru."},
		{line: "domain:yandex.ru:@cn", name: "yandex.ru."},
		{line: "full:mail.ru @ads", name: "mail.ru.", exact: true},
		{line: "full:mail.ru", name: "mail.ru.", exact: true},
		{line: "yandex.ru @ads", name: "yandex.ru."},
		{line: "nftset=/example.ru/4#inet#fw4#vpn_domains", name: "example.ru."},
		{line: "ipset=/example.ru/s", name: "example.ru."},
		{line: "server=/example.ru/2001:db8::1", name: "example.ru."},
		{line: "DOMAIN-SUFFIX,example.ru", name: "example.ru."},
		{line: "DOMAIN-SUFFIX,example.ru,DIRECT", name: "example.ru."},
		{line: "пример.рф", name: "xn--e1afmkfd.xn--p1ai."},
		{line: "a_b.example.ru", name: "a_b.example.ru."},
		{line: "include:geosite-ru", reason: "include"},
		{line: "regexp:^.+\\.ru$", reason: "regexp"},
		{line: "keyword:google", reason: "keyword"},
		{line: "DOMAIN-KEYWORD,google", reason: "keyword"},
		{line: "1.2.3.4", reason: "ip"},
		{line: "2001:db8::1", reason: "ip"},
		{line: "10.0.0.0/8", reason: "cidr"},
		{line: "2001:db8::/32", reason: "cidr"},
		{line: "*://*.example.ru/*", reason: "wildcard"},
		{line: "*.example.ru", reason: "wildcard"},
		{line: "/ip dns static add name=example.ru address=1.2.3.4", reason: "mikrotik"},
		{line: "ru", reason: "tld"},
		{line: ".ua", reason: "tld"},
		{line: "\"certr.ru", reason: "invalid"},
		{line: "bad name.ru", reason: "invalid"},
		{line: "-a.ru", reason: "invalid"},
		{line: "a..ru", reason: "invalid"},
		{line: "1.2.3", reason: "invalid"},
		{line: "http://example.ru/path", reason: "invalid"},
		{line: strings.Repeat("a", 64) + ".ru", reason: "invalid"},
		{line: "domain:", reason: "invalid"},
	} {
		name, exact, reason := parseListLine(tc.line)
		if name != tc.name || exact != tc.exact || reason != tc.reason {
			t.Errorf("%q: got (%q, exact=%v, %q), want (%q, exact=%v, %q)", tc.line, name, exact, reason, tc.name, tc.exact, tc.reason)
		}
	}
}

func TestParseListBody(t *testing.T) {
	body := "\xef\xbb\xbf# header\n" +
		"\n" +
		"yandex.ru   # trailing comment\n" +
		"yandex.ru\n" + // duplicate
		"domain:mail.ru\n" +
		"full:exact.example.ru @ads\r\n" +
		"nftset=/set.example.ru/4#inet#fw4#vpn_domains\n" +
		"  \t# indented comment\n" +
		"10.0.0.0/8\n" +
		"ru\n" +
		"\"certr.ru\n"
	set, skipped, err := ParseList([]byte(body), 100)
	if err != nil {
		t.Fatal(err)
	}
	if set.Domains() != 3 || set.Exact() != 1 {
		t.Errorf("domains=%d exact=%d, want 3 and 1", set.Domains(), set.Exact())
	}
	for _, n := range []string{"yandex.ru.", "mail.ru.", "set.example.ru."} {
		if _, ok := set.suffix[n]; !ok {
			t.Errorf("suffix lacks %s: %v", n, set.suffix)
		}
	}
	if _, ok := set.exact["exact.example.ru."]; !ok {
		t.Errorf("exact lacks exact.example.ru.: %v", set.exact)
	}
	want := map[string]int{"cidr": 1, "tld": 1, "invalid": 1}
	if !reflect.DeepEqual(skipped, want) {
		t.Errorf("skipped = %v, want %v", skipped, want)
	}
}

func TestParseListNoTrailingNewline(t *testing.T) {
	set, _, err := ParseList([]byte("a.ru\nb.ru"), 10)
	if err != nil || set.Domains() != 2 {
		t.Fatalf("set=%v err=%v", set, err)
	}
}

func TestParseListZeroDomainsRejected(t *testing.T) {
	for _, body := range []string{"", "# only a comment\n\n", "ru\n10.0.0.0/8\n"} {
		_, skipped, err := ParseList([]byte(body), 10)
		var rej *RejectedError
		if !errors.As(err, &rej) {
			t.Fatalf("%q: err = %v, want *RejectedError", body, err)
		}
		if skipped == nil || rej.Skipped == nil {
			t.Errorf("%q: skipped map is nil", body)
		}
	}
}

func TestParseListMostlySkippedRejected(t *testing.T) {
	// 3 domains and 4 skipped: 4*2 > 7.
	body := "a.ru\nb.ru\nc.ru\n1.1.1.1\n2.2.2.2\n3.3.3.3\n10.0.0.0/8\n"
	_, skipped, err := ParseList([]byte(body), 10)
	var rej *RejectedError
	if !errors.As(err, &rej) {
		t.Fatalf("err = %v, want *RejectedError", err)
	}
	if skipped["ip"] != 3 || skipped["cidr"] != 1 || rej.Skipped["ip"] != 3 {
		t.Errorf("skipped = %v", skipped)
	}
	// Exactly half skipped is accepted.
	if _, _, err := ParseList([]byte("a.ru\nb.ru\n1.1.1.1\n2.2.2.2\n"), 10); err != nil {
		t.Errorf("half skipped: %v", err)
	}
	// Comments and blank lines do not count towards the half.
	if _, _, err := ParseList([]byte("# c\n# c\n# c\n# c\n\n\na.ru\nb.ru\nc.ru\n1.1.1.1\n"), 10); err != nil {
		t.Errorf("comments counted: %v", err)
	}
}

func TestParseListDomainCap(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&b, "d%d.example.ru\n", i)
	}
	if _, _, err := ParseList([]byte(b.String()), 5); err != nil {
		t.Errorf("at the cap: %v", err)
	}
	if _, _, err := ParseList([]byte(b.String()), 4); !errors.Is(err, ErrTooManyDomains) {
		t.Errorf("over the cap: err = %v, want ErrTooManyDomains", err)
	}
	// Duplicates do not count; exact entries do.
	if _, _, err := ParseList([]byte("a.ru\na.ru\na.ru\nfull:a.ru\n"), 2); err != nil {
		t.Errorf("duplicates counted: %v", err)
	}
	if _, _, err := ParseList([]byte("a.ru\nfull:a.ru\nb.ru\n"), 2); !errors.Is(err, ErrTooManyDomains) {
		t.Errorf("exact not counted: %v", err)
	}
}
