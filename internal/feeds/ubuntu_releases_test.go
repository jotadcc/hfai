package feeds

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/distro"
	"github.com/jotadcc/hfai/internal/inventory"
)

// TestOVALFixturesParsePerRelease confirms the real questing/resolute/stonking
// OVAL excerpts (hack/cut-fixtures/ubuntu-releases.py, testdata/feeds/ubuntu)
// parse like any other OVAL document: one usable vulnerability definition
// carrying the expected CVE.
func TestOVALFixturesParsePerRelease(t *testing.T) {
	for _, tc := range []struct{ codename, wantCVE string }{
		{"questing", "CVE-2025-52534"},
		{"resolute", "CVE-2026-63347"},
		{"stonking", "CVE-2026-124757"},
	} {
		t.Run(tc.codename, func(t *testing.T) {
			data := fixture(t, fmt.Sprintf("feeds/ubuntu/%s/com.ubuntu.%s.cve.oval.xml.bz2", tc.codename, tc.codename))
			m, err := ParseOVALBzip2(bytes.NewReader(data), tc.codename)
			if err != nil {
				t.Fatalf("parse OVAL: %v", err)
			}
			if len(m.Definitions) != 1 {
				t.Fatalf("definitions = %d, want 1", len(m.Definitions))
			}
			var found bool
			for _, d := range m.Definitions {
				if d.Class != "vulnerability" {
					t.Errorf("definition class = %q, want vulnerability", d.Class)
				}
				for _, cve := range d.CVEs {
					if cve == tc.wantCVE {
						found = true
					}
				}
			}
			if !found {
				t.Fatalf("expected a definition for %s, got %+v", tc.wantCVE, m.Definitions)
			}
		})
	}
}

// TestBuildFeedSetEndOfStandardSupportCoverageGap confirms BuildFeedSet always
// records the end-of-standard-support CoverageGap for a release past it
// (questing, 25.10), regardless of the primary feeds' own availability, and
// never records it for a release still within standard support (noble) --
// so an EOL-but-supported scan can never read clean (docs/architecture.md
// §Shared types CoverageGap; issue #35).
func TestBuildFeedSetEndOfStandardSupportCoverageGap(t *testing.T) {
	rel, found := distro.Lookup("ubuntu", "25.10", "questing")
	if !found || rel.EndOfStandardSupport == "" {
		t.Fatal("registry drift: questing must carry an end-of-standard-support date for this test to mean anything")
	}

	c := client(t, func(r *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("offline") // primary feeds' own availability is irrelevant here
	})
	c.OSVURL = "https://synthetic.invalid/osv"
	c.OVALBaseURL = "https://synthetic.invalid"

	fs := c.BuildFeedSet(context.Background(), BuildOptions{Codename: "questing", Release: rel})
	gap := releaseCoverageGap(fs.Coverage)
	if gap == nil {
		t.Fatalf("expected a %q coverage gap, got %+v", "release", fs.Coverage)
	}
	if !strings.Contains(gap.Reason, "2026-07-09") || !strings.Contains(gap.Reason, "end of standard security support") {
		t.Errorf("gap reason = %q, want it to name the end-of-standard-support date", gap.Reason)
	}

	res := correlate.Correlate(inventory.Inventory{}, fs)
	if res.Assessable {
		t.Fatalf("an end-of-life coverage gap must never leave a scan Assessable: %+v", res)
	}

	fsNoble := c.BuildFeedSet(context.Background(), BuildOptions{Codename: "noble"})
	if gap := releaseCoverageGap(fsNoble.Coverage); gap != nil {
		t.Fatalf("noble is still within standard support; unexpected release coverage gap: %+v", gap)
	}
}

func releaseCoverageGap(gaps []correlate.CoverageGap) *correlate.CoverageGap {
	for i := range gaps {
		if gaps[i].Source == "release" {
			return &gaps[i]
		}
	}
	return nil
}
