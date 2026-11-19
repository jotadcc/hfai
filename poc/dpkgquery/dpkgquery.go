// Package dpkgquery parses dpkg-query output and resolves it to the
// source-package/source-version pairs that are actually installed.
//
// Two line formats are supported (see docs/feasibility.md "Source↔binary
// mapping (dpkg-query)" and docs/data-sources.md "dpkg / Launchpad"):
//
//   - the fixture format captured during the Stage 0 assessment:
//     ${binary:Package}|${Version}|${Architecture}|${source:Package}|${source:Version}|${db:Status-Abbrev}
//     kept only when the trimmed Status-Abbrev is exactly "ii" (install ok
//     installed; dpkg's db:Status-Abbrev is a 3-char want/status/err code,
//     e.g. "ii " for installed, "rc " for removed-but-config-files-remain).
//
//   - the pipeline format recommended in docs/feasibility.md:
//     ${source:Package}|${source:Version}|${binary:Package}|${Version}|${Architecture}|${Status}
//     kept only when ${Status} is exactly "install ok installed".
//
// Both formats are always resolved to the source package + source version,
// never the binary package's own version: binNMU rebuilds (+b1 suffixes),
// epoch mismatches between binary and source, and fully decoupled
// binary/source version schemes (e.g. cpp/gcc-defaults) all make deriving
// the source version from the binary version unsafe.
package dpkgquery

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// InstalledPackage is one installed binary package row, resolved to its
// source package and source version.
type InstalledPackage struct {
	SourcePackage string
	SourceVersion string
	BinaryPackage string
	BinaryVersion string
	Architecture  string
}

// SourceVersion identifies one distinct installed version of a source
// package. A host can legitimately have more than one binary-package row
// map to the same (source package, source version) pair (e.g. multiple
// binaries built from one source upload), and can also have more than one
// distinct source version installed at once (e.g. several kernel ABIs) —
// both must be preserved rather than collapsed to "the" version.
type SourceVersion struct {
	SourcePackage string
	SourceVersion string
}

const installedStatusAbbrev = "ii"
const installedStatusFull = "install ok installed"

// Parse reads dpkg-query output and returns one InstalledPackage per row
// that is actually installed (status "ii" / "install ok installed").
// Rows for packages that are deinstalled, purged-but-config-remaining, or
// otherwise not present are dropped.
func Parse(r io.Reader) ([]InstalledPackage, error) {
	var out []InstalledPackage
	scanner := bufio.NewScanner(r)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimRight(scanner.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "|")
		if len(fields) != 6 {
			return nil, fmt.Errorf("dpkgquery: line %d: expected 6 fields separated by '|', got %d: %q", lineNo, len(fields), line)
		}
		for i := range fields {
			fields[i] = strings.TrimSpace(fields[i])
		}

		last := fields[5]
		var pkg InstalledPackage
		var installed bool
		switch {
		case strings.Contains(last, " "):
			// pipeline format: source|sourceVersion|binary|binVersion|arch|Status
			pkg = InstalledPackage{
				SourcePackage: fields[0],
				SourceVersion: fields[1],
				BinaryPackage: fields[2],
				BinaryVersion: fields[3],
				Architecture:  fields[4],
			}
			installed = last == installedStatusFull
		default:
			// fixture format: binary|binVersion|arch|source|sourceVersion|Status-Abbrev
			pkg = InstalledPackage{
				BinaryPackage: fields[0],
				BinaryVersion: fields[1],
				Architecture:  fields[2],
				SourcePackage: fields[3],
				SourceVersion: fields[4],
			}
			installed = last == installedStatusAbbrev
		}

		if !installed {
			continue
		}
		out = append(out, pkg)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("dpkgquery: %w", err)
	}
	return out, nil
}

// DistinctSourceVersions collapses installed packages to the distinct
// (source package, source version) pairs among them, preserving every
// distinct version per source package rather than keeping only one.
// Order is deterministic: first-seen order of the input.
func DistinctSourceVersions(pkgs []InstalledPackage) []SourceVersion {
	seen := make(map[SourceVersion]bool)
	var out []SourceVersion
	for _, p := range pkgs {
		key := SourceVersion{SourcePackage: p.SourcePackage, SourceVersion: p.SourceVersion}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	return out
}
