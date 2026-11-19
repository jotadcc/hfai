# HFAI Stage 0 PoC

Throwaway proof of concept, **not production code**. It exists to answer one
question from `docs/feasibility.md`: can a Go program mechanically classify
a host's exposure to a CVE using only Canonical's published Ubuntu security
data, with correct Debian version comparison and without collapsing
distinct statuses into a false "not exposed"?

The code makes **no network calls at runtime**: it only reads the fixtures
committed under `../testdata/stage0/`. Building and testing it is not fully
offline, though: it needs the Go toolchain declared in `../go.mod` and the
module `github.com/knqyf263/go-deb-version` in the local module cache.

## Run it

From the repository root, while online, prime the module cache once:

```sh
go mod download
```

After that, every build/test/vet run is offline:

```sh
GOFLAGS=-mod=mod GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local go run ./poc/cmd/poc
GOFLAGS=-mod=mod GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local go test ./...
GOFLAGS=-mod=mod GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local go vet ./...
gofmt -l .   # should print nothing
```

The dependency is not vendored; it is expected to already be in the module
cache (`go env GOMODCACHE`) from the `go mod download` step above.

The CLI prints the classification for the five real CVE validation cases
from `docs/feasibility.md`.

## What's covered

- `poc/dpkgquery` — parses `dpkg-query` output and keeps only installed
  rows, resolving every row to its source package + source version (never
  the binary package's own version). Supports both the fixture's
  `binary|Version|Arch|source|sourceVersion|db:Status-Abbrev` format and the
  pipeline format from `docs/feasibility.md`
  (`source|sourceVersion|binary|Version|Arch|Status`). Tested against the
  real `testdata/stage0/dpkg/dpkg-query-sample.txt` fixture (binNMU, epoch
  mismatch, fully decoupled source/binary versioning) plus synthetic
  non-installed rows that must be dropped.
- `poc/cvetracker` — parses the Ubuntu CVE Tracker per-CVE JSON fixtures and
  looks up the status row for a given release codename and source package.
- `poc/classify` — compares an installed version against a fixed version
  using `github.com/knqyf263/go-deb-version` (Debian Policy §5.6.12 EVR
  semantics) and maps CVE Tracker status to one of the distinct exposure
  states required by `docs/feasibility.md`'s "Recommended correlation
  strategy" step 4 (`NOT_EXPOSED`, `VULNERABLE_FIX_AVAILABLE`,
  `VULNERABLE_NO_FIX`, `VULNERABLE_DEFERRED`, `IGNORED_NO_FIX`, `PENDING`,
  `UNKNOWN`). `ignored`/`pending`/`deferred`/`needs-triage`/unrecognized
  statuses are never reported as clean. Exposure and remediation are kept
  separate: this PoC never asserts `apt upgrade` as a remedy. Both versions
  are validated against strict Debian Policy §5.6.12 syntax before being
  handed to the comparison library, which is more permissive than the
  policy (e.g. it accepts underscores and an empty revision like `"1-"`)
  and silently overflows on numeric runs longer than a machine int; either
  failure returns `UNKNOWN`, never a clean result.
- `poc/pipeline.go` (package `poc`) — wires the three packages above
  together; used by both the CLI and `poc/pipeline_test.go`.
- `poc/pipeline_test.go` — table-driven, end-to-end test for the five real
  validation cases (CVE-2024-11003, CVE-2026-124757, CVE-2026-121876,
  CVE-2024-3094, CVE-2026-97699), reading the real CVE Tracker fixtures.
  Where a case's "installed version" isn't itself present in any fixture,
  it is either a real version documented elsewhere in `docs/feasibility.md`
  (case 2) or a clearly labelled synthetic/hypothetical placeholder (cases
  1, 3, 4, 5) — see the comments on each case.
- `poc/classify/classify_test.go` also covers Debian EVR edge cases (epoch,
  tilde, backports, binNMU `+b1`, non-lexicographic `ubuntu4.10` >
  `ubuntu4.9`) and synthetic states not present in any real fixture
  (`needed`, `ignored`, `pending`, unrecognized status). It cross-checks a
  sample of version pairs against the real `dpkg --compare-versions` binary
  when available, skipping with a stated reason otherwise.

## What's out of scope

Everything after step 4 of the correlation strategy: host-specific
remediation checks (Launchpad/`apt-cache policy`), ESM/Pro detection, the
OSV/OVAL bulk sources, kernel-flavor resolution, and Livepatch. See
`docs/feasibility.md` for why those are separate concerns.
