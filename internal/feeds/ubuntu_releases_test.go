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

// TestBuildFeedSetEndOfLifeNotice confirms BuildFeedSet marks a release past
// standard support (questing, 25.10) end-of-life and attaches a dated notice,
// rather than recording a blocking "release" coverage gap: an end-of-life
// release is scanned normally and stays assessable when its primary feeds are
// available (maintainer decision 2026-11-29). A release still within standard
// support (noble) is never marked.
func TestBuildFeedSetEndOfLifeNotice(t *testing.T) {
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
	if !fs.EndOfLife {
		t.Fatalf("expected EndOfLife set for questing, got %+v", fs)
	}
	if gap := releaseCoverageGap(fs.Coverage); gap != nil {
		t.Fatalf("an end-of-life release must not be a coverage gap: %+v", gap)
	}
	notice := eolNotice(fs.Notices)
	if notice == "" {
		t.Fatalf("expected an end-of-life notice, got %+v", fs.Notices)
	}
	if !strings.Contains(notice, "2026-07-09") || !strings.Contains(notice, "Unsupported release") {
		t.Errorf("notice = %q, want it to name the end-of-support date", notice)
	}

	// The end-of-life state does not, by itself, make the scan unassessable:
	// assessability still follows the primary feeds. Here both are offline, so
	// the scan is unavailable via the OSV/OVAL gaps, not via a release gap.
	res := correlate.Correlate(inventory.Inventory{}, fs)
	if !res.EndOfLife || eolNotice(res.Notices) == "" {
		t.Fatalf("Correlate must carry EndOfLife and the notice through to the Result: %+v", res)
	}

	fsNoble := c.BuildFeedSet(context.Background(), BuildOptions{Codename: "noble"})
	if fsNoble.EndOfLife || len(fsNoble.Notices) != 0 {
		t.Fatalf("noble is still within standard support; unexpected end-of-life state: %+v", fsNoble)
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

func eolNotice(notices []string) string {
	for _, n := range notices {
		if strings.Contains(n, "Unsupported release") {
			return n
		}
	}
	return ""
}
