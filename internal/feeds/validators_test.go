package feeds

// These pin the primary-feed validators (review item 1 / design §3): a primary
// is "available" only when its document decodes completely and actually carries
// a host-release row (tracker) or host-ecosystem record (OSV). Fixtures are the
// same real excerpts the parser tests use.

import (
	"testing"
)

// The OSV zip validator accepts an archive with a record for the host ecosystem
// and rejects one that has none, so an archive without host-ecosystem coverage
// is treated as an unavailable primary rather than mis-parsed as "no CVEs".
func TestDebianOSVZipValidator(t *testing.T) {
	zipBytes := debianOSVZip(t,
		fixture(t, "feeds/debian/dsa-5951-1.json"),            // Debian:12 (and 13)
		fixture(t, "feeds/debian/debian-cve-2022-45592.json"), // Debian:12
	)
	path := writeTemp(t, "osv-ok.zip", zipBytes)
	if err := debianOSVZipValidator("Debian:12")(path); err != nil {
		t.Fatalf("Debian:12 archive must validate: %v", err)
	}
	// No record names Debian:99: the host ecosystem is absent (coverage gap).
	if err := debianOSVZipValidator("Debian:99")(path); err == nil {
		t.Fatalf("archive with no Debian:99 records must fail validation")
	}
	// A non-zip blob fails (a truncated download is caught the same way).
	bad := writeTemp(t, "osv-bad.zip", []byte("not a zip at all"))
	if err := debianOSVZipValidator("Debian:12")(bad); err == nil {
		t.Fatalf("non-zip blob must fail validation")
	}
}

// The tracker validator accepts a complete document with a host-release row,
// and rejects a truncated document, a document with no row for the host
// codename, and a document whose codename appears only as a substring.
func TestDebianTrackerValidator(t *testing.T) {
	full := fixture(t, "feeds/debian/tracker-bookworm.json")
	okPath := writeTemp(t, "tracker-ok.json", full)
	if err := debianTrackerValidator("bookworm")(okPath); err != nil {
		t.Fatalf("complete bookworm tracker must validate: %v", err)
	}

	// Truncated: drop the trailing bytes so the closing delimiter is missing.
	truncPath := writeTemp(t, "tracker-trunc.json", full[:len(full)-50])
	if err := debianTrackerValidator("bookworm")(truncPath); err == nil {
		t.Fatalf("truncated tracker must fail validation")
	}

	// A valid but host-less document: trixie has no release rows in the bookworm
	// excerpt, so the primary is unavailable for a trixie host.
	if err := debianTrackerValidator("trixie")(okPath); err == nil {
		t.Fatalf("tracker without host-release rows must fail validation")
	}

	// A codename that appears only as free-text substring, never as a release
	// key, must not pass the (no longer substring-based) check.
	substr := writeTemp(t, "tracker-substr.json", []byte(`{"pkg":{"CVE-1":{"description":"affects sid and bookworm users","releases":{"sid":{"status":"open"}}}}}`))
	if err := debianTrackerValidator("bookworm")(substr); err == nil {
		t.Fatalf("substring-only codename must fail validation")
	}
}

func TestDebianTrackerValidatorDocumentShape(t *testing.T) {
	// Synthetic tracker documents exercise row types and document boundaries.
	for _, tc := range []struct {
		name, document string
		valid          bool
	}{
		{"object", `{"pkg":{"CVE-SYNTHETIC-1":{"releases":{"bookworm":{}}}}}`, true},
		{"null", `{"pkg":{"CVE-SYNTHETIC-1":{"releases":{"bookworm":null}}}}`, false},
		{"array", `{"pkg":{"CVE-SYNTHETIC-1":{"releases":{"bookworm":[]}}}}`, false},
		{"trailing", `{"pkg":{"CVE-SYNTHETIC-1":{"releases":{"bookworm":{}}}}} true`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := debianTrackerValidator("bookworm")(writeTemp(t, "tracker.json", []byte(tc.document)))
			if (err == nil) != tc.valid {
				t.Fatalf("validation error = %v, valid = %v", err, tc.valid)
			}
		})
	}
}
