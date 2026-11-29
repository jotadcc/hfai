package distro

import (
	"strings"
	"testing"
)

// TestLookupSupportedReleases pins the exact fields of every supported
// (non-rejected) registry row against the verified facts from the design
// survey: ID/VersionID/Codename, the exact OSV ecosystem strings (main and
// Pro/ESM) and the OVAL file name. A change to any of these is a deliberate
// registry edit, not an accident.
func TestLookupSupportedReleases(t *testing.T) {
	for _, tc := range []struct {
		id, versionID, codename string
		osv, osvPro             string
		ovalFile                string
		eol                     string
	}{
		{"ubuntu", "24.04", "noble", "Ubuntu:24.04:LTS", "Ubuntu:Pro:24.04:LTS", "com.ubuntu.noble.cve.oval.xml.bz2", ""},
		{"ubuntu", "25.10", "questing", "Ubuntu:25.10", "Ubuntu:Pro:25.10", "com.ubuntu.questing.cve.oval.xml.bz2", "2026-07-09"},
		{"ubuntu", "26.04", "resolute", "Ubuntu:26.04:LTS", "Ubuntu:Pro:26.04:LTS", "com.ubuntu.resolute.cve.oval.xml.bz2", ""},
		{"ubuntu", "26.10", "stonking", "Ubuntu:26.10", "", "com.ubuntu.stonking.cve.oval.xml.bz2", ""},
	} {
		t.Run(tc.codename, func(t *testing.T) {
			rel, found := Lookup(tc.id, tc.versionID, tc.codename)
			if !found {
				t.Fatalf("Lookup(%q, %q, %q): not found", tc.id, tc.versionID, tc.codename)
			}
			if rel.Rejected {
				t.Fatalf("Lookup(%q, %q, %q): unexpectedly rejected: %s", tc.id, tc.versionID, tc.codename, rel.RejectReason)
			}
			if rel.Family != "ubuntu" {
				t.Errorf("Family = %q, want %q", rel.Family, "ubuntu")
			}
			if rel.OSVEcosystem != tc.osv || rel.OSVProEcosystem != tc.osvPro {
				t.Errorf("ecosystems = (%q, %q), want (%q, %q)", rel.OSVEcosystem, rel.OSVProEcosystem, tc.osv, tc.osvPro)
			}
			if rel.OVALFile != tc.ovalFile {
				t.Errorf("OVALFile = %q, want %q", rel.OVALFile, tc.ovalFile)
			}
			if rel.EndOfStandardSupport != tc.eol {
				t.Errorf("EndOfStandardSupport = %q, want %q", rel.EndOfStandardSupport, tc.eol)
			}
		})
	}
}

// TestLookupEndOfLifeCoverageGapFlag confirms exactly one release (25.10) is
// marked past standard support, so internal/feeds and internal/score can key
// the end-of-life notice and MODERATE score floor off this single field
// without a second "which releases are EOL-but-supported" list to keep in sync.
func TestLookupEndOfLifeCoverageGapFlag(t *testing.T) {
	var withGap []string
	for _, r := range All() {
		if r.Rejected {
			continue
		}
		if r.EndOfStandardSupport != "" {
			withGap = append(withGap, r.Codename)
		}
	}
	if len(withGap) != 1 || withGap[0] != "questing" {
		t.Fatalf("releases with an end-of-standard-support date = %v, want [questing]", withGap)
	}
}

// TestLookupRejectedReleases confirms oracular and plucky are recognized
// (so an error can name the real reason) but rejected, and that every
// rejected row carries a non-empty reason mentioning end of life.
func TestLookupRejectedReleases(t *testing.T) {
	for _, tc := range []struct{ id, versionID, codename string }{
		{"ubuntu", "24.10", "oracular"},
		{"ubuntu", "25.04", "plucky"},
	} {
		t.Run(tc.codename, func(t *testing.T) {
			rel, found := Lookup(tc.id, tc.versionID, tc.codename)
			if !found {
				t.Fatalf("Lookup(%q, %q, %q): not found", tc.id, tc.versionID, tc.codename)
			}
			if !rel.Rejected {
				t.Fatalf("Lookup(%q, %q, %q): expected Rejected", tc.id, tc.versionID, tc.codename)
			}
			if !strings.Contains(rel.RejectReason, "end of life") {
				t.Errorf("RejectReason = %q, want it to mention end of life", rel.RejectReason)
			}
		})
	}
}

// TestLookupMismatchedCodenameOrVersion confirms a VERSION_ID/VERSION_CODENAME
// pair that does not match any single registry row is "never heard of this
// release" (found=false), not a guess at the closest row: os-release facts
// must agree with the registry exactly (docs: "a mismatch is an
// unsupported-release error, not a guess").
func TestLookupMismatchedCodenameOrVersion(t *testing.T) {
	for _, tc := range []struct {
		name, id, versionID, codename string
	}{
		{"noble version with oracular codename", "ubuntu", "24.04", "oracular"},
		{"resolute version with noble codename", "ubuntu", "26.04", "noble"},
		{"questing codename with wrong version", "ubuntu", "24.04", "questing"},
		{"unregistered release entirely (jammy)", "ubuntu", "22.04", "jammy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, found := Lookup(tc.id, tc.versionID, tc.codename); found {
				t.Fatalf("Lookup(%q, %q, %q): expected not found", tc.id, tc.versionID, tc.codename)
			}
		})
	}
}

// TestLookupIDLikeIgnored confirms a derivative that ships its own ID (e.g.
// Linux Mint, which reports ID=linuxmint, ID_LIKE=ubuntu) is never matched
// by its upstream's VERSION_ID/VERSION_CODENAME: Lookup only ever takes
// (ID, VERSION_ID, VERSION_CODENAME) and never consults ID_LIKE, so a
// derivative always reads as "never heard of this release", exactly like
// any other unrecognized ID.
func TestLookupIDLikeIgnored(t *testing.T) {
	if _, found := Lookup("linuxmint", "24.04", "noble"); found {
		t.Fatal(`Lookup("linuxmint", "24.04", "noble"): expected not found; ID_LIKE=ubuntu must not make a derivative match noble's row`)
	}
}

// TestLookupMissingField confirms every field Lookup needs (ID, VERSION_ID,
// VERSION_CODENAME) is required: an empty one is a lookup miss, not a
// partial match, matching Debian testing/sid's missing VERSION_ID (no
// registry row to miss against yet, but the same empty-field guard applies
// to any distro).
func TestLookupMissingField(t *testing.T) {
	for _, tc := range []struct {
		name, id, versionID, codename string
	}{
		{"missing id", "", "24.04", "noble"},
		{"missing version id", "ubuntu", "", "noble"},
		{"missing codename", "ubuntu", "24.04", ""},
		{"all empty", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, found := Lookup(tc.id, tc.versionID, tc.codename); found {
				t.Fatalf("Lookup(%q, %q, %q): expected not found", tc.id, tc.versionID, tc.codename)
			}
		})
	}
}

// TestOSVEcosystems pins the ecosystem list OSVEcosystems returns (main
// archive first, then Pro/ESM if observed), and confirms an unrecognized
// codename returns nil rather than a guessed ecosystem string.
func TestOSVEcosystems(t *testing.T) {
	for _, tc := range []struct {
		codename string
		want     []string
	}{
		{"noble", []string{"Ubuntu:24.04:LTS", "Ubuntu:Pro:24.04:LTS"}},
		{"questing", []string{"Ubuntu:25.10", "Ubuntu:Pro:25.10"}},
		{"resolute", []string{"Ubuntu:26.04:LTS", "Ubuntu:Pro:26.04:LTS"}},
		{"stonking", []string{"Ubuntu:26.10"}},
		{"oracular", []string{"Ubuntu:24.10"}},
		{"sid", nil},
		{"", nil},
	} {
		t.Run(tc.codename, func(t *testing.T) {
			got := OSVEcosystems(tc.codename)
			if len(got) != len(tc.want) {
				t.Fatalf("OSVEcosystems(%q) = %v, want %v", tc.codename, got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("OSVEcosystems(%q) = %v, want %v", tc.codename, got, tc.want)
				}
			}
		})
	}
}

// TestAllCodenames confirms every registry row (supported and rejected
// alike) is represented exactly once, sorted.
func TestAllCodenames(t *testing.T) {
	got := AllCodenames()
	want := []string{"noble", "oracular", "plucky", "questing", "resolute", "stonking"}
	if len(got) != len(want) {
		t.Fatalf("AllCodenames() = %v, want %v", got, want)
	}
	sorted := append([]string(nil), got...)
	for i := 1; i < len(sorted); i++ {
		if sorted[i-1] > sorted[i] {
			t.Fatalf("AllCodenames() not sorted: %v", got)
		}
	}
	seen := map[string]bool{}
	for _, c := range got {
		seen[c] = true
	}
	for _, c := range want {
		if !seen[c] {
			t.Errorf("AllCodenames() missing %q", c)
		}
	}
}

// TestSupportedListExcludesRejected confirms the error-message helper names
// every supported release and never a rejected one, so an "unsupported
// distribution" error can never recommend a release with no usable data.
func TestSupportedListExcludesRejected(t *testing.T) {
	list := SupportedList()
	for _, codename := range []string{"noble", "questing", "resolute", "stonking"} {
		if !strings.Contains(list, codename) {
			t.Errorf("SupportedList() = %q, missing supported codename %q", list, codename)
		}
	}
	for _, codename := range []string{"oracular", "plucky"} {
		if strings.Contains(list, codename) {
			t.Errorf("SupportedList() = %q, must not list rejected codename %q", list, codename)
		}
	}
}

// TestAllIncludesRejected confirms All() is the full registry, not just the
// supported subset: a rejected row must still be visible to e.g. the
// share-card privacy pattern.
func TestAllIncludesRejected(t *testing.T) {
	var rejected int
	for _, r := range All() {
		if r.Rejected {
			rejected++
		}
	}
	if rejected != 2 {
		t.Fatalf("All() has %d rejected rows, want 2 (oracular, plucky)", rejected)
	}
}
