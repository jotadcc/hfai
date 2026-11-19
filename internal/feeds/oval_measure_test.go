package feeds

import (
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
)

// TestOVALMeasureRealInventory is an opt-in measurement, not a unit test. It
// evaluates every definition of a full decompressed noble CVE OVAL file
// against an inventory in dpkg-query pipeline format
// (source|sourceVersion|binary|version|arch|status) and logs outcome counts.
//
//	HFAI_OVAL_FILE=/path/com.ubuntu.noble.cve.oval.xml \
//	HFAI_INVENTORY_FILE=/path/inventory.txt \
//	HFAI_RUNNING_KERNEL=6.8.0-147-generic \
//	go test -run TestOVALMeasureRealInventory -v ./internal/feeds
//
// See hack/oval-measure/README.md for how the inventory was built.
func TestOVALMeasureRealInventory(t *testing.T) {
	ovalPath, invPath := os.Getenv("HFAI_OVAL_FILE"), os.Getenv("HFAI_INVENTORY_FILE")
	if testing.Short() || ovalPath == "" || invPath == "" {
		t.Skip("opt-in measurement: set HFAI_OVAL_FILE and HFAI_INVENTORY_FILE")
	}
	of, err := os.Open(ovalPath)
	if err != nil {
		t.Skipf("OVAL file not available: %v", err)
	}
	defer of.Close()
	inf, err := os.Open(invPath)
	if err != nil {
		t.Skipf("inventory file not available: %v", err)
	}
	defer inf.Close()
	pkgs, err := dpkg.Parse(inf)
	if err != nil {
		t.Fatal(err)
	}
	inv := inventory.Inventory{
		Release:  system.OSRelease{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble"},
		Arch:     "amd64",
		Packages: pkgs,
	}
	if k := os.Getenv("HFAI_RUNNING_KERNEL"); k != "" {
		inv.Kernel = dpkg.ResolveKernel(k, pkgs)
	}
	m, err := parseOVAL(of, "noble")
	if err != nil {
		t.Fatal(err)
	}

	installed := map[string]bool{}
	for _, p := range pkgs {
		installed[p.BinaryPackage] = true
	}
	truth := map[string]int{}
	unknownReasons := map[string]int{}
	for id, d := range m.Definitions {
		if d.Class != "vulnerability" {
			continue
		}
		v := m.OVALDefinitionTruth(id, inv)
		truth[v]++
		if v == "unknown" {
			unknownReasons[unknownReason(m, d.Criteria, installed)]++
		}
	}
	t.Logf("packages=%d definitions(vulnerability)=%d true=%d false=%d unknown=%d",
		len(pkgs), truth["true"]+truth["false"]+truth["unknown"], truth["true"], truth["false"], truth["unknown"])
	logSorted(t, "unknown definitions by first unresolved construct", unknownReasons)

	res := correlate.Correlate(inv, correlate.FeedSet{OVALModel: m, OSV: correlate.SourceStatus{Available: true}, OVAL: correlate.SourceStatus{Available: true}})
	byState := map[string]int{}
	byDetail := map[string]int{}
	byPackage := map[string]int{}
	cves := map[string]bool{}
	for _, f := range res.Findings {
		byState[string(f.Exposure)]++
		if f.Exposure == correlate.Unknown {
			byDetail[f.ExposureDetail]++
		}
		if f.Exposure != correlate.NotExposed {
			cves[f.CVE] = true
			byPackage[string(f.Exposure)+" "+f.SourcePackage]++
		}
	}
	gapKinds := map[string]int{}
	for _, g := range res.Coverage {
		r := g.Reason
		if i := strings.Index(r, " oval:"); i >= 0 {
			r = r[:i]
		}
		gapKinds[g.Source+": "+r]++
	}
	t.Logf("findings=%d distinct non-clean CVEs=%d coverage gaps=%d assessable=%v", len(res.Findings), len(cves), len(res.Coverage), res.Assessable)
	logSorted(t, "findings by exposure state", byState)
	logSorted(t, "UNKNOWN findings by detail", byDetail)
	logSorted(t, "coverage gaps by reason", gapKinds)
	logSorted(t, "non-clean findings by state and source package", byPackage)
}

// unknownReason names the first construct under n that the evaluator does
// not resolve, for reporting only.
func unknownReason(m *correlate.OVALModel, n *correlate.OVALNode, installed map[string]bool) string {
	if n == nil {
		return "missing criteria"
	}
	switch n.Kind {
	case "criteria":
		for _, c := range n.Children {
			if r := unknownReason(m, c, installed); r != "" {
				return r
			}
		}
		return ""
	case "extend_definition":
		if m.Definitions[n.DefRef] == nil {
			return "unresolved extend_definition"
		}
		return ""
	case "criterion":
		tst, ok := m.Tests[n.TestRef]
		if !ok {
			return "unresolved test_ref"
		}
		if tst.Kind != "dpkginfo_test" {
			return "test kind " + tst.Kind
		}
		if len(tst.StateRefs) == 1 {
			s := m.States[tst.StateRefs[0]]
			if s.Operation != "less than" {
				return "dpkginfo state operation " + s.Operation
			}
		}
		return ""
	}
	return "node kind " + n.Kind
}

func logSorted(t *testing.T, title string, m map[string]int) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return m[keys[i]] > m[keys[j]] })
	t.Logf("%s:", title)
	for i, k := range keys {
		if i == 15 {
			t.Logf("  ... %d more", len(keys)-15)
			break
		}
		t.Logf("  %6d  %s", m[k], k)
	}
}
