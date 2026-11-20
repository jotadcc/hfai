package feeds

import (
	"os"
	"testing"

	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
)

// TestOVALSyntheticNegateFixture parses testdata/feeds/oval/synthetic-negate.xml
// (SYNTHETIC: a negated criteria over one dpkginfo "less than 2.0" test on a
// package named "sample") and checks that negation flips True and False and
// keeps Unknown unknown. Package names and versions below are SYNTHETIC.
func TestOVALSyntheticNegateFixture(t *testing.T) {
	f, err := os.Open("../../testdata/feeds/oval/synthetic-negate.xml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := parseOVAL(f, "noble")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if m.Definitions["d"] == nil {
		t.Fatal("definition d not parsed")
	}
	inv := func(version string) inventory.Inventory {
		i := inventory.Inventory{Release: system.OSRelease{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble"}, Arch: "amd64"}
		if version != "" {
			i.Packages = []dpkg.ResolvedPackage{{BinaryPackage: "sample", BinaryVersion: version, SourcePackage: "sample", SourceVersion: version}}
		}
		return i
	}
	tests := []struct {
		name, installed, want string
	}{
		{"installed below threshold: test true, negated false", "1.0", "false"},
		{"installed above threshold: test false, negated true", "3.0", "true"},
		{"installed equal to threshold: test false, negated true", "2.0", "true"},
		{"invalid installed version: unknown stays unknown", "1_0", "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := m.OVALDefinitionTruth("d", inv(tt.installed)); got != tt.want {
				t.Fatalf("truth = %q, want %q", got, tt.want)
			}
		})
	}
}
