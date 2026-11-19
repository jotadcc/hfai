package correlate

import (
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"testing"
)

// SYNTHETIC inventories and advisory data exercise regression cases.
func TestRegressionBlocker1_PrimaryOutageNotAssessable(t *testing.T) {
	for _, tc := range []struct {
		name      string
		osv, oval bool
	}{{"OSV", false, true}, {"OVAL", true, false}, {"both", false, false}} {
		t.Run(tc.name, func(t *testing.T) {
			r := Correlate(inventory.Inventory{}, FeedSet{OSV: SourceStatus{Available: tc.osv}, OVAL: SourceStatus{Available: tc.oval}})
			if r.Assessable || len(r.Coverage) == 0 {
				t.Fatalf("outage must prevent assessment: %+v", r)
			}
		})
	}
}

func TestRegressionBlocker3_OVALBinaryNameJoinedToInventory(t *testing.T) {
	m := &OVALModel{Definitions: map[string]*OVALDefinition{"d": {ID: "d", Class: "vulnerability", CVEs: []string{"CVE-SYNTHETIC"}, Criteria: &OVALNode{Kind: "criterion", TestRef: "t"}}}, Tests: map[string]OVALTest{"t": {Kind: "dpkginfo_test", ObjectRef: "o", StateRefs: []string{"s"}}}, Objects: map[string]OVALObject{"o": {Name: "binary"}}, States: map[string]OVALState{"s": {Operation: "less than", EVR: "2.0"}}}
	inv := inventory.Inventory{Packages: []dpkg.ResolvedPackage{{BinaryPackage: "binary", BinaryVersion: "1.0", SourcePackage: "source", SourceVersion: "1.0"}}}
	r := Correlate(inv, FeedSet{OVALModel: m, OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}})
	f := findingFor(t, r, "CVE-SYNTHETIC", "source", "1.0")
	if f.Exposure != VulnerableFixAvailable {
		t.Fatalf("unexpected finding: %+v", f)
	}
}

func TestRegressionBlocker5_OSVFullRangeEvaluation(t *testing.T) {
	inv := inventory.Inventory{Packages: []dpkg.ResolvedPackage{{SourcePackage: "sample", SourceVersion: "3.0"}}}
	a := Advisory{CVE: "CVE-SYNTHETIC", SourcePackage: "sample", Status: "released", Source: "osv", FixedVersion: "2.0", Ranges: []OSVRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "2.0"}, {"introduced": "3.0"}, {"fixed": "4.0"}}}}}
	r := Correlate(inv, FeedSet{OSV: SourceStatus{Available: true}, OVAL: SourceStatus{Available: true}, Advisories: map[string][]Advisory{"sample": {a}}})
	f := findingFor(t, r, "CVE-SYNTHETIC", "sample", "3.0")
	if f.Exposure != VulnerableFixAvailable {
		t.Fatalf("unexpected finding: %+v", f)
	}
}
