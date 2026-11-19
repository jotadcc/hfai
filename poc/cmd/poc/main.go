// Command poc prints the Stage 0 exposure classification for the five real
// CVE validation cases documented in docs/feasibility.md, reading only the
// saved fixtures under testdata/stage0 — no network calls.
//
// Usage (from the repo root):
//
//	go run ./poc/cmd/poc
//	go run ./poc/cmd/poc -testdata path/to/testdata/stage0
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/jotadcc/hfai/poc"
	"github.com/jotadcc/hfai/poc/cvetracker"
)

// case describes one of the five real validation cases. installedVersion
// is a host scenario, not an observed fact — see the inline note on each
// case for whether it is real (taken from a fixture/doc) or a clearly
// labelled synthetic/hypothetical placeholder.
type validationCase struct {
	label            string
	cveFixture       string
	sourcePackage    string
	installedVersion string
	note             string
}

var cases = []validationCase{
	{
		label:            "CVE-2024-11003 / needrestart",
		cveFixture:       "CVE-2024-11003.json",
		sourcePackage:    "needrestart",
		installedVersion: "3.6-7ubuntu4.3~test",
		note:             "installed version is SYNTHETIC: a tilde-suffixed variant of the real fixed version (no earlier real noble version exists in any fixture)",
	},
	{
		label:            "CVE-2026-124757 / needrestart",
		cveFixture:       "CVE-2026-124757.json",
		sourcePackage:    "needrestart",
		installedVersion: "3.6-7ubuntu4.5",
		note:             "installed version is REAL (feasibility.md's packages.ubuntu.com cache-staleness observation); status is a SNAPSHOT captured 2026-11-19, re-verify live before acting on it",
	},
	{
		label:            "CVE-2026-121876 / systemd",
		cveFixture:       "CVE-2026-121876.json",
		sourcePackage:    "systemd",
		installedVersion: "255.4-1ubuntu8.4",
		note:             "installed version is a HYPOTHETICAL placeholder; the deferred state does not depend on it",
	},
	{
		label:            "CVE-2024-3094 / xz-utils",
		cveFixture:       "CVE-2024-3094.json",
		sourcePackage:    "xz-utils",
		installedVersion: "5.4.5-0.3ubuntu0.2",
		note:             "installed version is a HYPOTHETICAL placeholder; not-affected does not depend on it",
	},
	{
		label:            "CVE-2026-97699 / mistune",
		cveFixture:       "CVE-2026-97699.json",
		sourcePackage:    "mistune",
		installedVersion: "3.0.2-1",
		note:             "installed version is a HYPOTHETICAL placeholder; needs-triage does not depend on it",
	},
}

func main() {
	testdataDir := flag.String("testdata", "testdata/stage0", "path to the Stage 0 testdata directory")
	flag.Parse()

	for _, c := range cases {
		path := *testdataDir + "/ubuntu-cve-tracker/" + c.cveFixture
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", c.label, err)
			os.Exit(1)
		}
		cve, err := cvetracker.Parse(f)
		f.Close()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", c.label, err)
			os.Exit(1)
		}

		result := poc.Evaluate(cve, "noble", c.sourcePackage, c.installedVersion)
		detail := ""
		if result.Detail != "" {
			detail = " (" + string(result.Detail) + ")"
		}
		fmt.Printf("%-28s installed=%-22s -> %s%s\n", c.label, c.installedVersion, result.State, detail)
		fmt.Printf("%-28s reason: %s\n", "", result.Reason)
		fmt.Printf("%-28s note:   %s\n", "", c.note)
	}
}
