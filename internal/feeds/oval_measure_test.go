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

	osvPath := os.Getenv("HFAI_OSV_FILE")
	if osvPath == "" {
		t.Log("HFAI_OSV_FILE not set; skipping the combined OSV+OVAL measurement")
		return
	}
	xf, err := os.Open(osvPath)
	if err != nil {
		t.Logf("OSV file not available: %v", err)
		return
	}
	defer xf.Close()
	osvAdv, _, err := ParseOSVAllReport(xf, "noble")
	if err != nil {
		t.Fatal(err)
	}
	up := correlate.SourceStatus{Available: true}
	osvOnly := correlate.Correlate(inv, correlate.FeedSet{Advisories: osvAdv, OSV: up, OVAL: up})
	combined := correlate.Correlate(inv, correlate.FeedSet{Advisories: osvAdv, OVALModel: m, OSV: up, OVAL: up})
	measureCombined(t, osvOnly, res, combined)
}

type findingKey struct{ cve, pkg, ver string }

func indexFindings(r correlate.Result) map[findingKey]correlate.Finding {
	out := make(map[findingKey]correlate.Finding, len(r.Findings))
	for _, f := range r.Findings {
		out[findingKey{f.CVE, f.SourcePackage, f.InstalledVersion}] = f
	}
	return out
}

// measureCombined compares OSV-only, OVAL-only and combined correlation
// results for the same inventory and logs overlap and disagreement counts.
func measureCombined(t *testing.T, osvRes, ovalRes, combined correlate.Result) {
	osvIdx, ovalIdx := indexFindings(osvRes), indexFindings(ovalRes)
	t.Logf("combined: findings=%d coverage gaps=%d assessable=%v (osv-only findings=%d, oval-only findings=%d)",
		len(combined.Findings), len(combined.Coverage), combined.Assessable, len(osvRes.Findings), len(ovalRes.Findings))

	cveState := map[string]correlate.ExposureState{}
	rank := map[correlate.ExposureState]int{correlate.NotExposed: 0, correlate.Unknown: 1, correlate.Pending: 2, correlate.IgnoredNoFix: 3,
		correlate.VulnerableDeferred: 4, correlate.VulnerableNoFix: 5, correlate.VulnerableFixAvailable: 6}
	byState := map[string]int{}
	byStatePkg := map[string]int{}
	for _, f := range combined.Findings {
		byState[string(f.Exposure)]++
		if f.Exposure != correlate.NotExposed {
			byStatePkg[string(f.Exposure)+" "+f.SourcePackage+" ["+f.Source+"]"]++
		}
		if cur, ok := cveState[f.CVE]; !ok || rank[f.Exposure] > rank[cur] {
			cveState[f.CVE] = f.Exposure
		}
	}
	logSorted(t, "combined findings by exposure state", byState)
	logSorted(t, "combined non-clean findings by state, source package and feed", byStatePkg)
	uniq := map[string]int{}
	for _, s := range cveState {
		uniq[string(s)]++
	}
	logSorted(t, "combined unique CVEs by most severe state", uniq)

	keys := map[findingKey]bool{}
	for k := range osvIdx {
		keys[k] = true
	}
	for k := range ovalIdx {
		keys[k] = true
	}
	var onlyOSV, onlyOVAL, both, agree int
	cvesOSV, cvesOVAL := map[string]bool{}, map[string]bool{}
	disagree := map[string]int{}
	var examples []string
	for k := range keys {
		a, inA := osvIdx[k]
		b, inB := ovalIdx[k]
		if inA {
			cvesOSV[k.cve] = true
		}
		if inB {
			cvesOVAL[k.cve] = true
		}
		switch {
		case inA && !inB:
			onlyOSV++
		case inB && !inA:
			onlyOVAL++
		default:
			both++
			if a.Exposure == b.Exposure {
				agree++
				continue
			}
			pair := string(a.Exposure) + " (osv) vs " + string(b.Exposure) + " (oval)"
			disagree[pair]++
			if disagree[pair] <= 3 {
				examples = append(examples, k.cve+" "+k.pkg+" "+k.ver+": "+pair+" fixed osv="+a.FixedVersion+" oval="+b.FixedVersion+" combined="+string(indexFindings(combined)[k].Exposure))
			}
		}
	}
	var cOnlyOSV, cOnlyOVAL, cBoth int
	for c := range cvesOSV {
		if cvesOVAL[c] {
			cBoth++
		} else {
			cOnlyOSV++
		}
	}
	for c := range cvesOVAL {
		if !cvesOSV[c] {
			cOnlyOVAL++
		}
	}
	t.Logf("findings (cve,pkg,version): osv-only=%d oval-only=%d both=%d (agree=%d disagree=%d)", onlyOSV, onlyOVAL, both, agree, both-agree)
	t.Logf("CVEs: osv-only=%d oval-only=%d both=%d", cOnlyOSV, cOnlyOVAL, cBoth)
	logSorted(t, "state disagreements (same CVE+package+version)", disagree)
	sort.Strings(examples)
	for _, e := range examples {
		t.Logf("  example: %s", e)
	}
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
