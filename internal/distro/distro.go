// Package distro holds the static registry of distribution releases HFAI
// recognizes. Nothing here is inferred at runtime from a version number: a
// release is listed only after its feeds have been verified and a fixture
// test exists (docs/architecture.md still describes a single Ubuntu 24.04;
// this registry is the generalization that keeps that behaviour unchanged
// for 24.04 while recognizing later releases).
package distro

import (
	"fmt"
	"sort"
	"strings"
)

// Release is one release HFAI recognizes, supported or explicitly rejected.
// Family distinguishes feed providers (only "ubuntu" today); nothing else in
// this package assumes a single family.
type Release struct {
	// ID, VersionID and Codename mirror os-release's ID, VERSION_ID and
	// VERSION_CODENAME. All three must match exactly for Lookup to return
	// this row; ID_LIKE is never consulted.
	ID, VersionID, Codename string
	Family                  string

	// OSVEcosystem and OSVProEcosystem are the exact OSV ecosystem strings
	// Canonical publishes for this release's main archive and its Ubuntu
	// Pro/ESM stream. Matching is always exact, never a prefix or substring
	// match: interim releases carry no ":LTS" suffix, and at least one LTS
	// release has a handful of records under its bare "Ubuntu:X.Y" name
	// that must not be confused with the ":LTS" ecosystem. OSVProEcosystem
	// is "" when no Pro stream has been observed for this release.
	OSVEcosystem, OSVProEcosystem string

	// OVALFile is the OVAL bzip2 file name Canonical publishes for this
	// release's CVE feed, e.g. "com.ubuntu.noble.cve.oval.xml.bz2".
	OVALFile string

	// EndOfStandardSupport is the RFC3339 date standard security support
	// ended, or "" while the release is still within standard support. A
	// release with this set is still scanned normally, never rejected: it is
	// not a coverage gap. Instead every scan of such a release carries a
	// release-level notice and the end-of-life flag, which raise the score to
	// the MODERATE floor and show a generic share-card marker (see
	// internal/feeds and internal/score; maintainer decision 2026-11-29).
	EndOfStandardSupport string

	// Rejected releases are recognized by this registry (so Lookup finds
	// them and an error can name the real reason) but are never scanned:
	// Canonical no longer publishes usable feed data for them.
	Rejected     bool
	RejectReason string
}

// releases is the static table, in the order new rows should be reviewed:
// oldest to newest. Adding a future release is a new row here plus a
// fixture, reviewed like any other change; nothing is inferred from a
// version number.
var releases = []Release{
	{
		ID: "ubuntu", VersionID: "24.04", Codename: "noble", Family: "ubuntu",
		OSVEcosystem: "Ubuntu:24.04:LTS", OSVProEcosystem: "Ubuntu:Pro:24.04:LTS",
		OVALFile: "com.ubuntu.noble.cve.oval.xml.bz2",
	},
	{
		ID: "ubuntu", VersionID: "24.10", Codename: "oracular", Family: "ubuntu",
		OSVEcosystem: "Ubuntu:24.10",
		OVALFile:     "com.ubuntu.oracular.cve.oval.xml.bz2",
		Rejected:     true,
		RejectReason: "end of life, Canonical no longer publishes usable data",
	},
	{
		ID: "ubuntu", VersionID: "25.04", Codename: "plucky", Family: "ubuntu",
		OSVEcosystem: "Ubuntu:25.04",
		OVALFile:     "com.ubuntu.plucky.cve.oval.xml.bz2",
		Rejected:     true,
		RejectReason: "end of life, Canonical no longer publishes usable data",
	},
	{
		ID: "ubuntu", VersionID: "25.10", Codename: "questing", Family: "ubuntu",
		// Ubuntu:Pro:25.10 is real: 2 entries observed in osv-all.tar.xz on 2026-11-27.
		OSVEcosystem: "Ubuntu:25.10", OSVProEcosystem: "Ubuntu:Pro:25.10",
		OVALFile:             "com.ubuntu.questing.cve.oval.xml.bz2",
		EndOfStandardSupport: "2026-07-09",
	},
	{
		ID: "ubuntu", VersionID: "26.04", Codename: "resolute", Family: "ubuntu",
		OSVEcosystem: "Ubuntu:26.04:LTS", OSVProEcosystem: "Ubuntu:Pro:26.04:LTS",
		OVALFile: "com.ubuntu.resolute.cve.oval.xml.bz2",
	},
	{
		ID: "ubuntu", VersionID: "26.10", Codename: "stonking", Family: "ubuntu",
		OSVEcosystem: "Ubuntu:26.10",
		OVALFile:     "com.ubuntu.stonking.cve.oval.xml.bz2",
	},
	// Debian rows. The feed family is "debian": the provider selected for these
	// releases reads the Debian security-tracker JSON and the Debian OSV archive
	// (internal/feeds), not Canonical's OSV/OVAL. OVALFile is deliberately empty:
	// Debian OVAL is generated from the same tracker data and carries only DSAs
	// (no DLAs for bullseye), so it adds no independent evidence and is not used
	// (design §4). OSVEcosystem is the exact "Debian:<major>" string Debian
	// publishes; there is no Pro/ESM stream.
	{
		ID: "debian", VersionID: "11", Codename: "bullseye", Family: "debian",
		OSVEcosystem: "Debian:11",
		// Debian LTS for bullseye ended 2026-08-31 (Debian news 20260831). The
		// tracker JSON has dropped bullseye entirely, so only OSV Debian:11
		// records remain. This is NOT a coverage gap (maintainer decision
		// 2026-11-29): bullseye is scanned normally from OSV alone, and this date
		// drives the end-of-life notice and the MODERATE score floor (§6).
		EndOfStandardSupport: "2026-08-31",
	},
	{
		ID: "debian", VersionID: "12", Codename: "bookworm", Family: "debian",
		OSVEcosystem: "Debian:12",
	},
	{
		ID: "debian", VersionID: "13", Codename: "trixie", Family: "debian",
		OSVEcosystem: "Debian:13",
	},
}

// All returns every registry row, supported and rejected alike, in registry
// order.
func All() []Release {
	return append([]Release(nil), releases...)
}

// Lookup finds the registry row matching an os-release-like (ID, VERSION_ID,
// VERSION_CODENAME) triple. ID_LIKE is never consulted: a derivative ships
// its own packages and versions, so matching it against the parent
// distribution's feeds would produce wrong verdicts. All three fields must
// be non-empty and match exactly, including a rejected row, so a caller can
// distinguish "never heard of this release" from "recognized, but
// rejected" (Release.Rejected) and report the real reason.
func Lookup(id, versionID, codename string) (Release, bool) {
	if id == "" || versionID == "" || codename == "" {
		return Release{}, false
	}
	for _, r := range releases {
		if r.ID == id && r.VersionID == versionID && r.Codename == codename {
			return r, true
		}
	}
	return Release{}, false
}

// OSVEcosystems returns the OSV ecosystem strings (main archive, then Pro/ESM
// if observed) for the release with this codename, or nil if the codename is
// not in the registry. Returns a row's ecosystems even when Rejected, so an
// error message can still name what a rejected release used to publish
// under; internal/feeds/osv.go's loader additionally excludes a rejected row
// before matching a record against it (see osvEcosystems there).
func OSVEcosystems(codename string) []string {
	for _, r := range releases {
		if r.Codename != codename {
			continue
		}
		out := []string{r.OSVEcosystem}
		if r.OSVProEcosystem != "" {
			out = append(out, r.OSVProEcosystem)
		}
		return out
	}
	return nil
}

// AllCodenames returns every registry codename, supported and rejected
// alike, sorted for deterministic output (e.g. the share-card privacy
// pattern).
func AllCodenames() []string {
	out := make([]string, 0, len(releases))
	for _, r := range releases {
		out = append(out, r.Codename)
	}
	sort.Strings(out)
	return out
}

// SupportedList renders every supported (non-rejected) release as
// "id version (codename)", comma-joined, for an error message that can
// never drift from the registry.
func SupportedList() string {
	var parts []string
	for _, r := range releases {
		if r.Rejected {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s %s (%s)", r.ID, r.VersionID, r.Codename))
	}
	return strings.Join(parts, ", ")
}
