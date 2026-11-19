# Handoff: correlation branch (`feat/correlation`)

Status as of 2026-11-19. Draft work for #6 (feed retrieval and cache) and #7 (state engine).

## Branch state

- Based on `main` at f68aed6 (after the CLI base merge). It uses `internal/inventory`, `internal/system` and `internal/dpkg` types directly.
- New packages: `internal/cache`, `internal/feeds`, `internal/correlate`. Fixtures are in `testdata/feeds/`, and the measurement helper is in `hack/oval-measure/`.
- `gofmt -l .` is clean, `go vet ./...` passes, and `go test -race -short ./...` passes.

## Done

- **Cache** (`internal/cache`):
  - XDG location, metadata sidecar with checksum, conditional GET (304 keeps the blob).
  - Retries and timeouts.
  - Corruption leads to a re-fetch, then the last-known-good copy marked stale.
  - Staleness: fresh under 48h, stale up to 14 days, unavailable after that.
- **Feeds** (`internal/feeds`):
  - OSV bulk tar.xz. Only the `Ubuntu:24.04:LTS` and `Ubuntu:Pro:24.04:LTS` ecosystems are used. Other ecosystems are skipped per entry and counted, and a malformed record becomes a coverage note instead of failing the whole feed.
  - OVAL bzip2, stream-parsed into a criteria model.
  - CVE Tracker as a paginated cross-check that fails soft.
  - Launchpad, CISA KEV and NVD.
- **Correlation** (`internal/correlate`):
  - Full Canonical status mapping. NOT_EXPOSED is produced only for not-affected, DNE, or a valid installed version at or above the fixed version.
  - Strict Debian version validation, plus the guard against very long numeric parts.
  - OVAL criteria are evaluated as true/false/unknown (AND/OR, negate, extend_definition with a cycle guard). This includes kernel `uname_test`/`variable_test` with `machine_class`.
  - Dedupe across sources, with the most conservative state winning.
  - Primary-feed outage gives a CoverageGap and `Assessable=false`.
  - Packages with an unresolved source package or version produce a coverage gap.
- **Resolved review items:**
  - `BuildFeedSet` keeps usable cached or last-known-good data when a refresh fails (it now checks `Freshness.Available`).
  - `BuildFeedSet` uses `FetchOSVReport` and passes OSV coverage notes into `FeedSet.Coverage`. `FetchOSV` and `ParseOSVAll` were removed.
  - Kernel double count: OSV reported kernel CVEs under `linux` and OVAL under `linux-signed`. `internal/correlate/kernel_component.go` now merges findings for the running kernel ABI into one finding per CVE. In the measurement, combined findings went from 14,950 to 11,693, and unique CVE counts are unchanged.

## Open review findings

1. **MAJOR: kernel fixed version.** In `internal/correlate/oval_eval.go` (`kernelCandidates`), `engine.go` (`remediationFor`) and `kernel.go` (`rebootRequired`), OVAL kernel findings carry the fixing ABI (for example `0:6.8.0-149`) only in `ExposureDetail`, and `FixedVersion` stays empty. As a result, remediation is `NO_VERIFIED_PATH` with no detail, and `RebootRequired` is nil for the largest group of findings.
   - Proposed fix: add a separate structured field for the kernel fix ABI and put it in `Remediation.Detail`.
   - Compute `RebootRequired` from `InstalledNewestBinaryPackage` against that ABI, returning nil when it can't be parsed.
   - Do not put the ABI into `FixedVersion`.
2. **MINOR:** the subtest named "published in enabled pocket => AVAILABLE_APT" in `internal/correlate/engine_test.go` actually asserts `NO_VERIFIED_PATH`; rename it. `AVAILABLE_APT` is unreachable until host `apt-cache policy` evidence is wired in at the CLI layer.
3. **MINOR:** `highestFixedVersion` in `internal/feeds/osv.go` falls back to the first fixed string when no version parses. This field is for display and remediation only; classification goes through `classifyOSVRanges`.
4. **Not wired:** Livepatch status is never used to claim mitigation, and no Livepatch data is collected yet.
5. **Contract freeze:** the shared Finding, exposure and coverage types live in `internal/correlate/types.go` until the contract-freeze change moves them.

## Real-data measurement (opt-in)

`TestOVALMeasureRealInventory` in `internal/feeds/oval_measure_test.go` makes no network calls. It is skipped under `-short` or when the input files are absent.

```sh
HFAI_OVAL_FILE=/path/com.ubuntu.noble.cve.oval.xml \
HFAI_OSV_FILE=/path/osv-all.tar.xz \
HFAI_INVENTORY_FILE=$PWD/testdata/feeds/inventory/noble-server-cloudimg-amd64.txt \
HFAI_RUNNING_KERNEL=6.8.0-147-generic \
go test -count=1 -run TestOVALMeasureRealInventory -v ./internal/feeds
```

Inputs:
- https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2 (decompress it first).
- https://security-metadata.canonical.com/osv/osv-all.tar.xz
- An inventory built by `hack/oval-measure/build_inventory.py` from the Ubuntu 24.04 cloud image manifest (see `testdata/feeds/README.md`).

Results on 2026-11-19 (664 packages, kernel 6.8.0-147-generic):

| | Count |
|---|---|
| Combined findings | 11,693 |
| NOT_EXPOSED | 7,829 |
| VULNERABLE_FIX_AVAILABLE | 2,269 |
| VULNERABLE_NO_FIX | 1,595 |
| UNKNOWN | 0 |
| Coverage gaps | 0 |
| Assessable | true |

- Unique CVEs at their most severe state: 2,269 fix available, 1,562 no fix.
- Where OSV and OVAL cover the same CVE, package and version, they agree in all 4,501 cases.
- The running kernel accounts for 2,234 fix-available and 1,067 no-fix findings, about 85% of non-clean findings. The 2,234 are fixed by a single kernel update to 6.8.0-149.

## Next steps

- **#8 scoring:**
  - Never score raw findings. Group per CVE, at the most severe state, and per component, with diminishing returns per component, so one outdated kernel doesn't dominate.
  - Treat the kernel as one component.
  - Present one pending update that fixes N CVEs as a single remediation action.
  - Weight no-fix (needed, pending, deferred) separately from fix-available.
  - Let Canonical priority and KEV drive the level rather than raw counts.
  - Keep the "could not assess" path strict.
- **#9:** wire `BuildFeedSet` and `Correlate` into `hfai scan`, add host candidate evidence (`apt-cache policy`) so `AVAILABLE_APT` becomes reachable, and add the `--recent` filter on `DisclosureDate`.
- **#10:** scan persistence for `hfai share`. The `Scan` record includes `FeedFreshness` and `Coverage`.
- **CI:** a workflow is prepared but not committed, because pushing workflow files needs a token with the `workflow` scope. It runs build, vet, gofmt and `go test -race -short`.
- **Share card (PR #21):** merged. Follow-up design changes are still pending.
- Before merging this branch, address open finding 1 and get an independent review of the code written in the last pass (`kernel_component.go`, `build.go` and the OSV report APIs).

## Process rules

- Work only on branches and pull requests. Never push to `main` and never merge; the maintainer merges.
- Commits and PRs are authored as `Julio <277810367+jotadcc@users.noreply.github.com>`.
- Commit messages, PR text, review comments and code contain no mention of automated assistants, tool names, "generated" wording or co-author trailers.
- Nobody reviews their own code. Critical logic (correlation, version comparison, scoring) gets an independent review before merge.
- Every PR gets a one-line comment: `Review summary: OK to merge.` or `Review summary: needs attention — <reason>`.
- Never print or commit secrets or `.env` files.
- Never fabricate CVEs, versions, endpoints or patch status. Synthetic fixtures are labeled as synthetic.
- Before opening a PR: `gofmt -l .`, `go vet ./...`, `go test -race ./...`.
- Repetitive work goes into scripts.

## Product rules

- HFAI is read-only: it installs, upgrades or changes nothing on the system. It is a health triage.
- Verdicts and all output are fully clean: no profanity, not even masked. Only the project name uses "How F#cked Am I?". Use "HFAI" in formal contexts.
- Feed outages or unresolvable data mean "could not assess", never clean.

## Design rules

Share card (`internal/share`):
- Vertical 1080x1350 (4:5), readable on a phone.
- Soft charcoal background (about `#1E1F24`, subtle gradient allowed), never pure black.
- Muted level colours: low `#6FCF8A`, moderate `#E3C766`, high `#E39A5C`, critical `#E36B77`. No glow, thin accents, modest number sizes.
- Header: `hfai_` with terminal icon, and `HOW F#CKED AM I?` over `CVE SECURITY CHECK`.
- Title: `My score`. Score as `NN / 100` with a level pill, thin progress bar, three tiles (Critical, High, Medium), verdict banner, small meta line (confidence, date, version), footer with the repo URL (plus `Example data` for fixtures).
- Never shown: OS, distro or release version, hostname, IPs, MACs, users, paths, package names or CVE ids. `Validate` enforces this.
- Pending proposals (not yet approved): a short card-only verdict without "below", and greyed tiles when a count is 0.

Terminal output of `hfai scan` (#9):
- Simple coloured summary: title, risk score `/100` with a level dot, Critical/High/Medium counts and the verdict, followed by the findings.

## CI

The workflow below was not pushed because the token lacked the `workflow` scope. Add it as `.github/workflows/ci.yml`:

```yaml
name: CI
on:
  push:
  pull_request:
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
      - run: go build ./...
      - run: go vet ./...
      - name: Check formatting
        run: test -z "$(gofmt -l .)"
      - run: go test -race ./...
```
