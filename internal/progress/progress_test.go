package progress

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"
)

func TestBar(t *testing.T) {
	var out bytes.Buffer
	now := time.Unix(0, 0)
	b := New(&out, true)
	b.now = func() time.Time { return now }
	b.Start("download", "bytes", 100)
	initial := out.Len()
	b.Update(10, 100)
	if out.Len() != initial {
		t.Fatal("redraw was not throttled")
	}
	now = now.Add(2 * time.Second)
	b.Update(50, 100)
	if !strings.Contains(out.String(), "ETA 0:02") {
		t.Fatal(out.String())
	}
	b.Start("x", "steps", 1)
	b.Abort()
	if !strings.HasSuffix(out.String(), "\r") {
		t.Fatal("line not cleared")
	}
}
func TestNonLive(t *testing.T) {
	var out bytes.Buffer
	b := New(&out, false)
	b.Start("feed", "bytes", 10)
	b.Update(5, 10)
	if out.Len() != 0 {
		t.Fatal(out.String())
	}
	b.Update(10, 10)
	b.Finish()
	if strings.Contains(out.String(), "\r") || strings.Count(out.String(), "\n") != 1 {
		t.Fatal(out.String())
	}
}
func TestLiveDumb(t *testing.T) {
	t.Setenv("TERM", "dumb")
	if Live(func() bool { return true }) {
		t.Fatal("dumb terminal treated as live")
	}
}

func TestETAAndLineShrinking(t *testing.T) {
	var out bytes.Buffer
	clock := time.Unix(100, 0)
	b := New(&out, true)
	b.now = func() time.Time { return clock }
	b.Start("download", "bytes", 1000000)
	b.Update(1, 1000000)
	if !strings.Contains(b.line(), "ETA --:--") {
		t.Fatal(b.line())
	}
	clock = clock.Add(2 * time.Second)
	b.Update(500000, 1000000)
	if !strings.Contains(b.line(), "ETA 0:02") {
		t.Fatal(b.line())
	}
	b.SetETA(-time.Second)
	if !strings.Contains(b.line(), "ETA 0:00") {
		t.Fatal(b.line())
	}
	b.label = "x"
	clock = clock.Add(time.Second)
	old := b.previous
	b.Update(1000000, 1000000)
	if !strings.HasSuffix(out.String(), strings.Repeat(" ", old-len(b.line()))) {
		t.Fatal("shorter line was not padded")
	}
	b.Finish()
	if !strings.HasSuffix(out.String(), "\r") {
		t.Fatal("finish did not clear")
	}
}

func TestAbortAndPlainOutput(t *testing.T) {
	var out bytes.Buffer
	b := New(&out, false)
	b.Start("feed", "bytes", 10)
	b.Abort()
	if out.Len() != 0 {
		t.Fatal(out.String())
	}
	b.Start("feed", "bytes", 10)
	b.Update(10, 10)
	b.Finish()
	if strings.ContainsAny(out.String(), "\r\x1b") {
		t.Fatal(out.String())
	}
}

func TestTerminalWidth(t *testing.T) {
	for _, tc := range []struct {
		detected int
		columns  string
		want     int
	}{
		{100, "20", 100}, {0, "20", 20}, {-1, "0", 80}, {0, "", 80}, {0, "invalid", 80},
	} {
		got := terminalWidth(io.Discard, func(io.Writer) int { return tc.detected }, tc.columns)
		if got != tc.want {
			t.Fatalf("%+v: got %d", tc, got)
		}
	}
}

func TestWidthAndClear(t *testing.T) {
	for _, width := range []int{10, 20, 39, 40, 80, 200} {
		var out bytes.Buffer
		b := New(&out, true)
		b.width = width
		b.Start("NVD yearly download", "bytes", 1000000)
		b.Update(500000, 1000000)
		if len(b.line()) > width-1 {
			t.Fatalf("width %d: %q", width, b.line())
		}
		previous := b.previous
		b.Clear()
		if !strings.HasSuffix(out.String(), "\r"+strings.Repeat(" ", previous)+"\r") {
			t.Fatalf("width %d: %q", width, out.String())
		}
	}
}
