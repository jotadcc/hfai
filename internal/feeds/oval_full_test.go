package feeds

import (
	"os"
	"testing"
)

func TestOVALFullFile(t *testing.T) {
	if testing.Short() {
		t.Skip("full OVAL file is excluded in short mode")
	}
	f, err := os.Open("/workspace/oval/com.ubuntu.noble.cve.oval.xml")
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
