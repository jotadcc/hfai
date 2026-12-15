package progress

import (
	"bytes"
	"fmt"
	"io"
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

func TestSpinnerWidthAndResize(t *testing.T) {
	for _, initial := range []int{10, 20, 30} {
		t.Run(fmt.Sprint(initial), func(t *testing.T) {
			var out bytes.Buffer
			width := initial
			s := NewSpinner(&out, true)
			s.detectWidth = func(io.Writer) int { return width }
			s.newTicker = func() (<-chan time.Time, func()) { return make(chan time.Time), func() {} }
			s.Start("Matching packages against advisories")
			line := strings.TrimPrefix(out.String(), "\r")
			if len(line) > width-1 || strings.ContainsAny(line, "\n\r\x1b") || strings.Contains(line, "0s") {
				t.Fatalf("draw: %q", line)
			}
			previous := len(line)
			out.Reset()
			width = 5
			s.Start("Next stage")
			rows := (previous + width - 1) / width
			want := "\r\x1b[2K" + strings.Repeat("\x1b[1A\r\x1b[2K", rows-1) + "\r\r"
			if !strings.HasPrefix(out.String(), want) || len(strings.TrimPrefix(out.String(), want)) > width-1 {
				t.Fatalf("redraw: %q", out.String())
			}
			out.Reset()
			width = 2
			rows = (s.previous + width - 1) / width
			s.Stop()
			want = "\r\x1b[2K" + strings.Repeat("\x1b[1A\r\x1b[2K", rows-1) + "\r"
			if out.String() != want {
				t.Fatalf("stop: got %q, want %q", out.String(), want)
			}
		})
	}
}
