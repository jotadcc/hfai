package correlate

import (
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"testing"
)

// SYNTHETIC cases exercise uncertainty and recursive criteria.
func TestOVALEvaluation(t *testing.T) {
	m := &OVALModel{Tests: map[string]OVALTest{"pkg": {Kind: "dpkginfo_test", ObjectRef: "o", StateRefs: []string{"s"}}, "unsupported": {Kind: "variable_test"}}, Objects: map[string]OVALObject{"o": {Name: "sample"}}, States: map[string]OVALState{"s": {Operation: "less than", EVR: "2.0"}}, Definitions: map[string]*OVALDefinition{"cycle": {Criteria: &OVALNode{Kind: "extend_definition", DefRef: "cycle"}}}}
	inv := inventory.Inventory{Packages: []dpkg.ResolvedPackage{{BinaryPackage: "sample", BinaryVersion: "1.0"}}}
	leaf := &OVALNode{Kind: "criterion", TestRef: "pkg"}
	cases := []struct {
		name string
		node *OVALNode
		want ovalTruth
	}{
		{"less than", leaf, ovalTrue}, {"negate", &OVALNode{Kind: "criterion", TestRef: "pkg", Negate: true}, ovalFalse}, {"unsupported", &OVALNode{Kind: "criterion", TestRef: "unsupported"}, ovalUnknown}, {"negated unknown", &OVALNode{Kind: "criterion", TestRef: "unsupported", Negate: true}, ovalUnknown}, {"negated false", &OVALNode{Kind: "criteria", Operator: "OR", Negate: true}, ovalTrue}, {"cycle", &OVALNode{Kind: "extend_definition", DefRef: "cycle"}, ovalUnknown}, {"or true", &OVALNode{Kind: "criteria", Operator: "OR", Children: []*OVALNode{leaf, {Kind: "criterion", TestRef: "unsupported"}}}, ovalTrue}, {"and unknown", &OVALNode{Kind: "criteria", Children: []*OVALNode{leaf, {Kind: "criterion", TestRef: "unsupported"}}}, ovalUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := m.eval(tc.node, inv, map[string]bool{}, 0); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

// SYNTHETIC inventory and definitions exercise attribution of uncertain groups.
func TestOVALUnknownGroupAttribution(t *testing.T) {
	m := &OVALModel{Tests: map[string]OVALTest{"pkg": {Kind: "dpkginfo_test", ObjectRef: "o", StateRefs: []string{"s"}}, "unsupported": {Kind: "variable_test"}}, Objects: map[string]OVALObject{"o": {Name: "sample"}}, States: map[string]OVALState{"s": {Operation: "less than", EVR: "2.0"}}, Definitions: map[string]*OVALDefinition{}}
	m.Definitions["d"] = &OVALDefinition{ID: "d", Class: "vulnerability", CVEs: []string{"CVE-SYNTHETIC"}, Criteria: &OVALNode{Kind: "criteria", Operator: "OR", Children: []*OVALNode{{Kind: "criteria", Operator: "AND", Children: []*OVALNode{{Kind: "criterion", TestRef: "unsupported"}, {Kind: "criterion", TestRef: "pkg"}}}}}}
	for _, version := range []string{"1.0", "2.0"} {
		inv := inventory.Inventory{Packages: []dpkg.ResolvedPackage{{BinaryPackage: "sample", BinaryVersion: version, SourcePackage: "source", SourceVersion: version}}}
		result := Correlate(inv, FeedSet{OVALModel: m, OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}})
		if len(result.Findings) != 2 || result.Findings[1].Exposure != Unknown {
			t.Fatalf("version %s: %+v", version, result.Findings)
		}
	}
}
