package feeds

import (
	"os"
	"testing"
)

func TestOVALFullFile(t *testing.T) {
	if testing.Short() {
		t.Skip("full OVAL file is excluded in short mode")
	}
	path := os.Getenv("HFAI_OVAL_FILE")
	if path == "" {
		t.Skip("opt-in: set HFAI_OVAL_FILE to the full OVAL file path")
	}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		t.Skip("full OVAL file is not available")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := parseOVAL(f, "noble")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("definitions=%d tests=%d objects=%d states=%d variables=%d", len(m.Definitions), len(m.Tests), len(m.Objects), len(m.States), len(m.Variables))
}

func TestOVALTrimmedFixture(t *testing.T) {
	f, err := os.Open("../../testdata/feeds/oval/noble-cve-oval-trimmed.xml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := parseOVAL(f, "noble")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Definitions) != 7 {
		t.Fatalf("definitions: %d", len(m.Definitions))
	}
}
