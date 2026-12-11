package progress

import (
	"fmt"
	"io"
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
	done            chan struct{}
	finished        chan struct{}
}

func NewSpinner(out io.Writer, live bool) *Spinner {
	return &Spinner{out: out, live: live, now: time.Now, newTicker: func() (<-chan time.Time, func()) {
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
	line := fmt.Sprintf("%c %s... %ds", "|/-\\"[s.frame%4], s.stage, int64(elapsed/time.Second))
	padding := s.previous - len(line)
	if padding < 0 {
		padding = 0
	}
	fmt.Fprintf(s.out, "\r%s%s", line, strings.Repeat(" ", padding))
	s.previous = len(line)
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
	fmt.Fprintf(s.out, "\r%s\r", strings.Repeat(" ", s.previous))
	s.previous = 0
	s.done = nil
	s.mu.Unlock()
}
