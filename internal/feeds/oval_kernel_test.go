package feeds

import (
	"os"
	"testing"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
)

func TestOVALKernelRealDefinition(t *testing.T) {
	f, err := os.Open("../../testdata/feeds/oval/noble-cve-oval-trimmed.xml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := parseOVAL(f, "noble")
	if err != nil {
		t.Fatal(err)
	}
	id := "oval:com.ubuntu.noble:def:2020123510000000"
	d := m.Definitions[id]
	m.Definitions = map[string]*correlate.OVALDefinition{id: d, "oval:com.ubuntu.noble:def:100": m.Definitions["oval:com.ubuntu.noble:def:100"]}
	// SYNTHETIC running releases exercise the real definition's boundaries.
	for _, tc := range []struct {
		running, truth string
		exposure       correlate.ExposureState
	}{
		{"6.8.0-34-generic", "true", correlate.VulnerableFixAvailable},
		{"6.8.0-35-generic", "false", ""}, {"6.8.0-36-generic", "false", ""},
		{"6.8.0-34-other", "false", ""}, {"", "unknown", correlate.Unknown}, {"malformed", "unknown", correlate.Unknown},
	} {
		t.Run(tc.running, func(t *testing.T) {
			inv := inventory.Inventory{Release: system.OSRelease{VersionCodename: "noble"}}
			inv.Kernel.Running = tc.running
			inv.Kernel.ResolvedSourcePackage = "linux"
			inv.Kernel.ResolvedSourceVersion = "6.8.0-34.34"
			if got := m.OVALDefinitionTruth(id, inv); got != tc.truth {
				t.Fatalf("truth %s, want %s", got, tc.truth)
			}
			r := correlate.Correlate(inv, correlate.FeedSet{OVALModel: m, OSV: correlate.SourceStatus{Available: true}, OVAL: correlate.SourceStatus{Available: true}})
			if tc.exposure == "" {
				if len(r.Findings) != 0 {
					t.Fatalf("unexpected findings: %+v", r.Findings)
				}
				return
			}
			if len(r.Findings) != 1 || r.Findings[0].Exposure != tc.exposure || r.Findings[0].FixedVersion != "" {
				t.Fatalf("findings: %+v", r.Findings)
			}
		})
	}
}
