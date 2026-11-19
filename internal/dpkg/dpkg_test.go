package dpkg

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestParseFixture(t *testing.T) {
	f, err := os.Open("../../testdata/cli/dpkg-query.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	pkgs, err := Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 6 {
		t.Fatalf("packages: %+v", pkgs)
	}
	for _, tt := range []struct {
		index           int
		source, version string
	}{{0, "example", "1.0-1"}, {1, "source", "2.0-1"}, {2, "gcc-defaults", "1.2"}, {5, "same", "1.0"}} {
		if pkgs[tt.index].SourcePackage != tt.source || pkgs[tt.index].SourceVersion != tt.version {
			t.Errorf("package: %+v", pkgs[tt.index])
		}
	}
	k := ResolveKernel("6.8.0-9-generic", pkgs)
	if k.RunningBinaryPackage != pkgs[3].BinaryPackage || k.ResolvedSourceVersion != pkgs[3].SourceVersion || k.InstalledNewestBinaryPackage != pkgs[4].BinaryPackage || k.LivepatchApplied != nil {
		t.Fatalf("kernel: %+v", k)
	}
	missing := ResolveKernel("missing", pkgs)
	if missing.RunningBinaryPackage != "" || missing.ResolvedSourcePackage != "" || missing.ResolvedSourceVersion != "" {
		t.Fatalf("unresolved: %+v", missing)
	}
}
func TestParseErrorsAndDuplicates(t *testing.T) {
	// All rows here are synthetic.
	for _, input := range []string{"bad|row", "src||bin|1|all|install ok installed", "|1|bin|1|all|install ok installed", "src|1||1|all|install ok installed"} {
		if _, err := Parse(strings.NewReader(input)); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
	row := "src|1|bin|1|all|install ok installed\n"
	p, err := Parse(strings.NewReader(row + row))
	if err != nil || len(p) != 1 {
		t.Fatalf("%+v %v", p, err)
	}
}
func TestQuery(t *testing.T) {
	sentinel := errors.New("failed")
	_, err := Query(context.Background(), func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "dpkg-query" || len(args) != 2 || args[0] != "-W" || args[1] != "-f="+queryFormat {
			t.Errorf("unexpected invocation: %s %v", name, args)
		}
		return nil, sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatal(err)
	}
}

func TestParseStatusesAndBlankLines(t *testing.T) {
	// These package rows and versions are synthetic.
	for _, tt := range []struct {
		name, input, wantError string
		wantCount              int
	}{
		{"not installed", "||removed||all|unknown ok not-installed", "", 0},
		{"config files", "||removed|||deinstall ok config-files", "", 0},
		{"installed missing version", "||example||all|install ok installed", "package example line 2", 0},
		{"blank lines", "\n \t\n||example|1|all|install ok installed\n\n", "", 1},
		{"malformed skipped status", "bad|row", "line 2", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pkgs, err := Parse(strings.NewReader("\n" + tt.input))
			if tt.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantError) {
					t.Fatalf("error = %v, want %q", err, tt.wantError)
				}
				return
			}
			if err != nil || len(pkgs) != tt.wantCount {
				t.Fatalf("packages = %v, error = %v", pkgs, err)
			}
		})
	}
}
