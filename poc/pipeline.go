// Package poc wires the dpkgquery, cvetracker and classify packages
// together into the minimal correlation loop described in
// docs/feasibility.md: resolve an installed source package + version, look
// up its CVE Tracker status for a release codename, and classify.
//
// This is a throwaway Stage 0 proof of concept, not production code: it
// reads only pre-saved fixtures, skips the OSV/OVAL primary bulk sources
// entirely, and skips the remediation check (step 5 of the correlation
// strategy) altogether.
package poc

import (
	"github.com/jotadcc/hfai/poc/classify"
	"github.com/jotadcc/hfai/poc/cvetracker"
)

// Evaluate classifies one installed (source package, version) pair against
// cve's status for releaseCodename.
func Evaluate(cve *cvetracker.CVE, releaseCodename, sourcePackage, installedVersion string) classify.Result {
	st, ok := cve.StatusFor(sourcePackage, releaseCodename)
	if !ok {
		return classify.Result{State: classify.Unknown, Reason: "no " + releaseCodename + " status found for " + sourcePackage}
	}
	return classify.Classify(st.Status, st.Description, installedVersion)
}
