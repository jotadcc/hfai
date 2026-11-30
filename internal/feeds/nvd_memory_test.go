package feeds

import (
	"io"
	"os"
	"runtime"
	"strings"
	"testing"
)

type nvdGeneratedReader struct {
	remaining int
	part      io.Reader
	peak      uint64
}

func (r *nvdGeneratedReader) Read(p []byte) (int, error) {
	for {
		if r.part != nil {
			n, err := r.part.Read(p)
			if n > 0 {
				return n, nil
			}
			if err != io.EOF {
				return n, err
			}
		}
		if r.remaining == 0 {
			return 0, io.EOF
		}
		r.remaining--
		var m runtime.MemStats
		if r.remaining%1000 == 0 {
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > r.peak {
				r.peak = m.HeapAlloc
			}
		}
		r.part = strings.NewReader(`,{"cve":{"id":"CVE-2025-1234","descriptions":[{"value":"` + strings.Repeat("x", 4096) + `"}]}}`)
	}
}

func TestNVDStreamingMemory(t *testing.T) {
	if os.Getenv("HFAI_NVD_MEASURE") == "" {
		t.Skip("opt-in measurement: set HFAI_NVD_MEASURE")
	}
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	generated := &nvdGeneratedReader{remaining: 50000}
	input := io.MultiReader(strings.NewReader(`{"vulnerabilities":[{}`), generated, strings.NewReader(`]}`))
	if _, err := ParseNVDSelected(input, map[string]bool{}); err != nil {
		t.Fatal(err)
	}
	if generated.peak > before.HeapAlloc+60<<20 {
		t.Fatalf("peak heap grew by %d bytes", generated.peak-before.HeapAlloc)
	}
}
