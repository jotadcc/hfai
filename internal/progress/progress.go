// Package progress renders compact terminal progress lines.
package progress

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// Live reports whether terminal animation is appropriate.
func Live(isTerminal func() bool) bool { return os.Getenv("TERM") != "dumb" && isTerminal() }

// Bar displays a byte or step count. A non-live bar emits only its final line.
type Bar struct {
	out             io.Writer
	live            bool
	width, previous int
	previousWidth   int
	detectWidth     func(io.Writer) int
	now             func() time.Time
	start, last     time.Time
	label           string
	done, total     int64
	unit            string
	active          bool
	etaOverride     *time.Duration
}

func New(out io.Writer, live bool) *Bar {
	return &Bar{out: out, live: live, width: terminalWidth(out, ioctlWidth, os.Getenv("COLUMNS")), detectWidth: ioctlWidth, now: time.Now}
}

// terminalWidth prefers the terminal size, then COLUMNS, then a default.
func terminalWidth(out io.Writer, detect func(io.Writer) int, columns string) int {
	if width := detect(out); width > 0 {
		return width
	}
	if width, err := strconv.Atoi(columns); err == nil && width > 0 {
		return width
	}
	return 80
}

func (b *Bar) Start(label, unit string, total int64) {
	b.Clear()
	b.label, b.unit, b.total, b.done = label, unit, total, 0
	b.start = b.now()
	b.etaOverride = nil
	b.last = time.Time{}
	b.active = true
	b.draw(true)
}
func (b *Bar) Update(done, total int64) {
	if !b.active {
		return
	}
	if done < b.done {
		done = b.done
	}
	b.done, b.total = done, total
	b.draw(false)
}
func (b *Bar) SetETA(d time.Duration) {
	if d < 0 {
		d = 0
	}
	b.etaOverride = &d
}
func (b *Bar) refreshWidth() {
	b.width = terminalWidth(b.out, b.detectWidth, os.Getenv("COLUMNS"))
}

func (b *Bar) clearLine() {
	if !b.live || b.previous == 0 {
		return
	}
	clearRows(b.out, b.previous, b.previousWidth, b.width)
	b.previous = 0
}

// clearRows removes a line that may have reflowed after a resize.
func clearRows(out io.Writer, previous, previousWidth, width int) {
	rows := (previous + previousWidth - 1) / previousWidth
	if resized := (previous + width - 1) / width; resized > rows {
		rows = resized
	}
	fmt.Fprint(out, "\r\x1b[2K")
	for i := 1; i < rows; i++ {
		fmt.Fprint(out, "\x1b[1A\r\x1b[2K")
	}
	fmt.Fprint(out, "\r")
}

func (b *Bar) Clear() {
	if b.live {
		b.refreshWidth()
	}
	b.clearLine()
	b.last = time.Time{}
}
func (b *Bar) Finish() {
	if !b.active {
		return
	}
	if b.live {
		b.draw(true)
		b.Clear()
	} else {
		fmt.Fprintln(b.out, b.line())
	}
	b.active = false
}
func (b *Bar) Abort() { b.Clear(); b.active = false }
func (b *Bar) draw(force bool) {
	if !b.live {
		return
	}
	now := b.now()
	if !force && !b.last.IsZero() && now.Sub(b.last) < 100*time.Millisecond {
		return
	}
	b.refreshWidth()
	b.clearLine()
	line := b.line()
	fmt.Fprint(b.out, "\r", line)
	b.previous = len(line)
	b.previousWidth = b.width
	b.last = now
}
func (b *Bar) line() string {
	suffix := ""
	eta := "ETA --:--"
	if b.total > 0 {
		pct := b.done * 100 / b.total
		if pct > 100 {
			pct = 100
		}
		if pct < 0 {
			pct = 0
		}
		suffix = fmt.Sprintf(" %d%%", pct)
		filled := int(pct / 10)
		suffix = " [" + strings.Repeat("#", filled) + strings.Repeat(".", 10-filled) + "]" + suffix
		elapsed := b.now().Sub(b.start)
		if b.etaOverride != nil || (b.done > 0 && elapsed >= time.Second && b.done <= b.total) {
			seconds := 0.0
			if b.etaOverride != nil {
				seconds = b.etaOverride.Seconds()
			} else {
				seconds = elapsed.Seconds() * float64(b.total-b.done) / float64(b.done)
			}
			if seconds >= 0 && seconds < 86400*30 {
				n := int64(seconds)
				if n >= 3600 {
					eta = fmt.Sprintf("ETA %d:%02d:%02d", n/3600, n/60%60, n%60)
				} else {
					eta = fmt.Sprintf("ETA %d:%02d", n/60, n%60)
				}
			}
		}
	}
	if b.unit == "bytes" {
		suffix += " " + size(b.done)
		if b.total > 0 {
			suffix += "/" + size(b.total)
		}
	} else {
		suffix += fmt.Sprintf(" %d/%d", b.done, b.total)
	}
	if b.total > 0 {
		suffix += " " + eta
	}
	limit := b.width - 1
	if limit <= 0 {
		return ""
	}
	label := b.label
	// Drop optional details before shortening the bar and label.
	line := label + suffix
	if len(line) > limit && b.total > 0 {
		suffix = strings.TrimSuffix(suffix, " "+eta)
		line = label + suffix
	}
	if len(line) > limit {
		if b.unit == "bytes" {
			counts := " " + size(b.done)
			if b.total > 0 {
				counts += "/" + size(b.total)
			}
			suffix = strings.TrimSuffix(suffix, counts)
		} else {
			suffix = strings.TrimSuffix(suffix, fmt.Sprintf(" %d/%d", b.done, b.total))
		}
		line = label + suffix
	}
	if len(line) > limit && b.total > 0 {
		pct := b.done * 100 / b.total
		if pct < 0 {
			pct = 0
		}
		if pct > 100 {
			pct = 100
		}
		suffix = fmt.Sprintf(" %d%%", pct)
		line = label + suffix
	}
	if len(line) > limit {
		available := limit - len(suffix)
		if available < 0 {
			available = 0
		}
		if len(label) > available {
			label = label[:available]
		}
		line = label + suffix
	}
	if len(line) > limit {
		line = line[:limit]
	}
	return line
}
func size(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	if n < 1024*1024 {
		return fmt.Sprintf("%.1f KiB", float64(n)/1024)
	}
	return fmt.Sprintf("%.1f MiB", float64(n)/(1024*1024))
}
