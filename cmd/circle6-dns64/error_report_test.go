package main

import (
	"testing"

	"github.com/venus-8/circle6/internal/stats"
)

// TestErrorReportCopiesAttemptsTotal does not listen: stats.New and errorReport only.
func TestErrorReportCopiesAttemptsTotal(t *testing.T) {
	c := stats.New()
	c.NoteAttempt("udp://[2001:db8::1]:53", stats.KindTimeout)
	c.NoteAttempt("udp://[2001:db8::1]:53", "nxdomain")
	c.NoteAttempt("", stats.KindTransport)
	c.NoteAttempt("udp://[2001:db8::2]:53", stats.KindServfail)
	got := errorReport(c)
	if got.AttemptsTotal != 2 {
		t.Fatalf("attempts_total = %d, want 2 (unknown kind and empty name do not count)", got.AttemptsTotal)
	}
}
