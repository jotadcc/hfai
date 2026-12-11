package progress

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestSpinner(t *testing.T) {
	var out bytes.Buffer
	clock := time.Unix(0, 0)
	ticks := make(chan time.Time)
	s := NewSpinner(&out, true)
	s.now = func() time.Time { return clock }
	s.newTicker = func() (<-chan time.Time, func()) { return ticks, func() {} }
	s.Start("A longer stage")
	clock = clock.Add(12 * time.Second)
	s.Start("Next")
	s.Stop()
	got := out.String()
	if !strings.Contains(got, "| A longer stage... 0s") || !strings.Contains(got, "| Next... 12s") || !strings.HasSuffix(got, "\r") {
		t.Fatalf("unexpected output: %q", got)
	}
}

func TestSpinnerNonLive(t *testing.T) {
	var out bytes.Buffer
	s := NewSpinner(&out, false)
	s.Start("Reading")
	s.Stop()
	if out.Len() != 0 {
		t.Fatalf("unexpected output: %q", out.String())
	}
}
