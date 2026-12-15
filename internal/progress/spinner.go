package progress

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Spinner displays the current activity until it is stopped.
type Spinner struct {
	out             io.Writer
	live            bool
	now             func() time.Time
	newTicker       func() (<-chan time.Time, func())
	mu              sync.Mutex
	stage           string
	start           time.Time
	previous, frame int
	previousWidth   int
	detectWidth     func(io.Writer) int
	done            chan struct{}
	finished        chan struct{}
}

func NewSpinner(out io.Writer, live bool) *Spinner {
	return &Spinner{out: out, live: live, now: time.Now, detectWidth: ioctlWidth, newTicker: func() (<-chan time.Time, func()) {
		t := time.NewTicker(125 * time.Millisecond)
		return t.C, t.Stop
	}}
}

// Start begins an activity, or changes the stage of an active activity.
func (s *Spinner) Start(stage string) {
	if !s.live {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stage = stage
	if s.done == nil {
		s.start = s.now()
		s.done, s.finished = make(chan struct{}), make(chan struct{})
		ticks, stop := s.newTicker()
		done, finished := s.done, s.finished
		go func() {
			defer close(finished)
			defer stop()
			for {
				select {
				case <-ticks:
					s.mu.Lock()
					s.frame++
					s.draw()
					s.mu.Unlock()
				case <-done:
					return
				}
			}
		}()
	}
	s.draw()
}

func (s *Spinner) draw() {
	elapsed := s.now().Sub(s.start)
	if elapsed < 0 {
		elapsed = 0
	}
	width := terminalWidth(s.out, s.detectWidth, os.Getenv("COLUMNS"))
	s.clear(width)
	stage := strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return '?'
		}
		return r
	}, s.stage)
	base := fmt.Sprintf("%c %s...", "|/-\\"[s.frame%4], stage)
	line := fmt.Sprintf("%s %ds", base, int64(elapsed/time.Second))
	limit := width - 1
	if len(line) > limit {
		line = base
	}
	if len(line) > limit {
		line = line[:limit]
	}
	fmt.Fprint(s.out, "\r", line)
	s.previous, s.previousWidth = len(line), width
}

func (s *Spinner) clear(width int) {
	if s.previous > 0 {
		clearRows(s.out, s.previous, s.previousWidth, width)
		s.previous = 0
	}
}

// Stop waits for animation to end and clears its line.
func (s *Spinner) Stop() {
	if !s.live {
		return
	}
	s.mu.Lock()
	if s.done == nil {
		s.mu.Unlock()
		return
	}
	close(s.done)
	finished := s.finished
	s.mu.Unlock()
	<-finished
	s.mu.Lock()
	s.clear(terminalWidth(s.out, s.detectWidth, os.Getenv("COLUMNS")))
	s.done = nil
	s.mu.Unlock()
}
