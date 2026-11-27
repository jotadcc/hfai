# Handoff

Status as of 2026-11-20. #6 and #7 (correlation) are merged (PR #22) and #8 (scoring) is merged (PR #23). The approved weight adjustment (option B) is on `feat/scoring-weights`.

## Scan and terminal output (`feat/scan-render`, #9)

Status: PR open, waiting for merge. Review round 1 asked for changes (8 findings, all resolved below). Review round 2 (independent) is done: the 8 resolutions were verified against the diff and their tests, and no regressions were found.

Review round 2 changes:

- Continuation lines of wrapped entries (score contributions and their modifier lines, remediation actions, findings) are now indented two spaces deeper than the entry, so they are distinguishable from new entries at narrow widths. Lines that fit are unchanged. Goldens regenerated (`summary`, `summary_narrow`, `summary_recent`).
- The finding 5 decision (a date-only value is eligible when any part of its UTC day falls inside the window) was confirmed as documented and tested, and was not changed.

Review round 1 findings (all resolved):

1. **MAJOR** `internal/render/render.go` (actions): "kernel ABI X or later" does not say it only holds within the validated kernel series, and when an action has both a kernel ABI and a fixed version the `switch` hides the version, although both are required. Show the scope and every requirement; add a test with both fields. Resolved: the action now says the ABI holds within the validated kernel series and lists the ABI and the fixed version together; test with both fields.
2. **MAJOR** `internal/render/render.go` (width): at 40 and 50 columns truncation drops information (the exposure state is cut to `vulnerabl…`, the weighted points disappear, the remediation ABI is cut). Use continuation lines instead of truncating, and test that state, points, modifiers and fix target survive at 40 and 50 columns. Resolved: rows wrap onto continuation lines instead of truncating; tests check state, points, modifiers and fix target at 40 and 50 columns.
3. **MINOR** `cmd/hfai/main.go`: `--recent=106752d` / `--recent=2562048h` pass `ParseUint` but overflow `time.Duration` (negative, so the filter silently turns off). Validate the limit before multiplying; test the largest valid value and the first invalid one for each unit. Resolved: the limit is checked against the maximum `time.Duration` before multiplying; tests cover the largest valid value and the first invalid one per unit.
4. **MINOR** `internal/render/render.go`: the disclosure date per (CVE, component) is "last non-nil wins", so `linux` and `linux-signed` findings can change eligibility with input order, and an invalid date can overwrite a valid one. Use a deterministic rule (for example the earliest valid date) and test both orders. Resolved: the earliest valid disclosure date across the component findings is used, invalid dates are ignored; tests in both input orders.
5. **MINOR** `internal/render/render.go`: date-only values are midnight UTC, so with `--recent=3h` at 12:00 UTC a finding dated today is excluded. Decide and document how day-precision dates behave when the cutoff falls inside that day; test with a fixed clock. Decision: a date-only value is eligible when any part of its UTC day falls inside the window; compare the end of that day with the cutoff. Resolved with that decision; tested with a fixed clock.
6. **MINOR** `internal/render/render.go`: some lines exceed the width (the `--recent` notice is 68 columns, and `wrap` leaves a word longer than the line untouched, such as a URL in a gap reason). Extend `TestWidthIsRespected` to the filter and to a long token. Resolved: the `--recent` notice and long tokens (URLs) are wrapped or split to the width; `TestWidthIsRespected` covers the filter and a long token.
7. **MINOR** `internal/render/render.go`: the counter says "showing N" before the 15-row limit is applied (20 matches say 20 but print 15), and "the score above is unchanged" is printed even when there is no score. Test with more than 15 matches and with an unavailable result. Resolved: the count reflects the rows actually shown (15 limit) and the unchanged-score note is omitted when there is no score; tests for more than 15 matches and for an unavailable result.
8. **Tests missing in `cmd/hfai`:** one primary feed down with partial findings (exit 3, no score), a failing writer (exit 4), and comparing the whole summary before the findings list with and without `--recent`. Resolved: `cmd/hfai` tests for a primary feed down with partial findings (exit 3), a failing writer (exit 4), and the summary being identical with and without `--recent`.

- `internal/render`: prints the score and level (or "not available"), confidence, counts, verdict, gaps and data-quality notes, the ranked contributions behind the score (modifiers and the KEV floor shown), remediation actions separate from exposure, and the findings list. `NO_COLOR` is honored (also in `cmd/hfai`: any non-empty value, and only a terminal is colored), width comes from `COLUMNS` (default 80, minimum 40), and lines never exceed it. Goldens in `internal/render/testdata/` are generated from synthetic findings (`go test ./internal/render -run Golden -update`).
- `--recent 7d|3h` is a view filter on the findings list only: the score, level and explanation do not change, and findings without a usable disclosure date are counted but not shown.
- `hfai scan` runs inventory, feeds (`BuildFeedSet`, with KEV), `Correlate`, `Score` and the summary. Exit codes: 0 scored, 2 inventory detection failed, 3 assessment unavailable (no score printed), 4 internal error. Tests use a fake feed set and make no network calls.
- **Not done yet in #9:**
  - Host candidate evidence (`apt-cache policy`), so `AVAILABLE_APT` stays unreachable and remediation reads "fix path not verified" for most findings.
  - Launchpad and CVE Tracker enrichment (disabled), and NVD per-CVE enrichment (disabled; CVSS only comes from the feeds).
  - `hfai share` and scan persistence (#10) — now implemented on `feat/share-card`; see "Share card and persistence" below.

## Share card and persistence (`feat/share-card`, #10)

Status: implemented, with commits on top of `main`. This section records what was done, the decisions taken, the tests, review round 1 with its resolutions, and review round 2 (independent) below.

What was done:

- `internal/scanstore` persists the most recent scan to `$XDG_STATE_HOME/hfai/scan.json` (falling back to `~/.local/state/hfai`): a 0700 directory with a single 0600 file, written atomically (temp file + rename), schema-versioned, capped at 8 MiB.
- The stored record is **card-sized**. `Save` zeroes `Result.Explain`, `Result.Components` and `Result.Actions` (the only fields that hold package names and CVE ids) before writing, keeping `Score`, `Level`, `Verdict`, `Confidence`, `Unavailable`, `Gaps`, `Notes`, `Resolved`, `Checked` and `Counts`. No host `Inventory` is ever stored.
- `hfai share` renders a 1080x1350 PNG from the stored scan without touching the network. Flags: `--rescan` (ignore the store and re-assess) and `-o`/`--output PATH` (default `./hfai-card.png`). Exit codes match `scan`: 0 scored, 2 inventory detection failed, 3 assessment unavailable (card still written), 4 internal/write error, 1 usage error. A save failure during a scan is only a warning.
- `hfai scan` (and the default command) persists the scan it just produced; `hfai share` reuses it. `--rescan` never calls `Load`, so a broken state directory cannot block a fresh scan.

Decisions:

- **Freshness is not re-evaluated at share time.** The card shows the scan's date and the confidence as of that scan. A stored scan dated more than 5 minutes in the future is treated as corrupt and re-scanned; one older than 24h still renders, with a staleness warning on stderr (`saved scan is from <date> UTC; run hfai share --rescan for a fresh one`).
- **Overwrite safety.** `hfai share -o PATH` refuses (exit 4, message starting `share:`) to write over a directory, a symlink, any non-regular file, the saved scan (by `os.SameFile` identity or cleaned absolute path), or an existing regular file that is not a PNG (checked by the 8-byte signature). Overwriting a previous card (a PNG) is allowed.
- **Directory/file safety in the store.** `Save` never follows a symlink in place of the state directory and tightens a too-wide directory back to 0700. `Load` rejects a symlink or non-regular file (FIFO, device, directory) in place of the scan as `ErrCorrupt` without opening it, and validates the parsed record (RunAt is RFC3339; level/score/confidence/counts/version are sane) before returning it.
- **Invalid stored scan in the CLI.** If `share.Card.Validate` rejects a stored scan, share treats it as corrupt and re-scans rather than exiting 4.

Tests:

- `internal/scanstore`: card-sized round-trip (explain/components/actions emptied, rest equal, package/CVE strings absent from the JSON), symlinked state dir refused, wide-perm dir tightened, FIFO and symlinked scan file rejected, parsed-but-insane records rejected, unavailable record accepted, 8 MiB cap.
- `cmd/hfai`: `safeOutputTarget` for each case (new file, prior PNG, non-PNG, directory, symlink, FIFO, scan path, scan hard-link alias); `-o --rescan` rejected (exit 1); failing stdout writer on the "Wrote" line (exit 4, card still written); future scan re-scans; stale scan warns but renders; a card that fails validation re-scans; the stored JSON leaks neither a distinctive package name nor a CVE id for a non-clean finding, and the card decodes at 1080x1350.
- `internal/share`: every fixture card's rendered text contains no package-like names, CVE ids, IPs or OS/distro names (alongside the existing allow-list and denylist tests).

Review round 1 findings (all resolved):

1. **BLOCKING** `hfai share -o PATH` could overwrite any file. Resolved: `safeOutputTarget` refuses a directory, symlink, non-regular file, the saved scan (same-file or cleaned-abs-path), or a non-PNG regular file; a prior PNG is allowed; tested per case.
2. **MAJOR** the store persisted package names/CVE ids via `Explain`/`Components`/`Actions`. Resolved: `Save` strips those three fields and enforces the 8 MiB cap before replacing; documented; round-trip and no-leak tests.
3. **MAJOR** directory safety. Resolved: `Save` refuses a symlinked state dir and tightens wide permissions; `Load` rejects a symlink or non-regular file without opening it; tests with a symlinked dir, a FIFO and a wide-perm dir.
4. **MAJOR** `--rescan` still called `Load`, so a broken state dir blocked a fresh scan. Resolved: `--rescan` skips the store entirely.
5. **MAJOR** stale/invalid stored scans. Resolved with the freshness decision above (5-minute future cutoff re-scans; 24h warns); tests with an injectable clock.
6. **MAJOR** malformed-but-valid JSON. Resolved: `Load` validates RunAt and the Result's internal sanity; the CLI re-scans when `Card.Validate` rejects a stored scan; tests for each malformed record.
7. **MINOR** `-o`/`--output` separate form accepted a value starting with `-`. Resolved: the separate form rejects a leading-`-` value (usage, exit 1); `--output=...` still allows any non-empty value; tested with `share -o --rescan`.
8. **MINOR** the "Wrote share card to ..." write error was ignored. Resolved: the write is checked and exits 4 on failure; tested with a failing writer.
9. **MINOR** the privacy test was weak. Resolved: a non-clean synthetic finding with a distinctive package name and CVE id asserts neither reaches the stored JSON and the PNG decodes at 1080x1350; an `internal/share` test checks every fixture's texts.
10. **MINOR** docs were stale. Resolved: `docs/handoff.md` and `docs/architecture.md` describe the implemented store, flags, exit codes, safety rules and staleness decision.

Review round 2 (independent) — 4 findings:

1. **Output overwrite race / existing PNG.** `hfai share -o PATH` (or the default `./hfai-card.png`) replaces an existing PNG at that path. Documented as a decision: replacing an existing PNG is intended — regenerating a card overwrites the previous card — while a non-PNG target, a non-regular target (directory, symlink, FIFO, device) and the saved scan are refused (exit 4). The same-user TOCTOU between the `safeOutputTarget` check and the write is not a threat for a CLI that only ever acts on the invoking user's own paths; the check already refuses symlinks and non-regular files. See `docs/architecture.md` §Security and privacy and §Share card and persistence. No code change.
2. **Cache writes during a share that has to scan.** When no stored scan exists, `--rescan` is given, or the store is corrupt, `hfai share` runs the same pipeline as `hfai scan`, which writes its feed cache under the XDG cache dir (`docs/architecture.md` §Offline cache) and persists the scan it produced. Documented: these are existing `scan` writes, not a `share`-specific side effect; from a stored scan, `share` writes only the PNG. No code change.
3. **fd-based no-follow checks.** `Save`/`Load` and `safeOutputTarget` guard against symlinks and non-regular files with an `Lstat`-then-open sequence rather than fd-based (`O_NOFOLLOW` / `fstat`) checks. For a CLI acting only on the invoking user's own paths this is not a threat. Documented as a decision; fd-based no-follow hardening is a possible future change. No code change.
4. **Malformed records loaded as zero values.** `scanstore.Load` accepted a record with missing fields as zero values (e.g. level "LOW", confidence "HIGH", no score or counts), rendering a zero-risk card. Fixed: `Load` now decodes into a pointer-field shadow and rejects with `ErrCorrupt` any schema-emitted field that is absent or null (top level `schema_version`, `run_at`, `hfai_version`, `result`; in `result` `score`, `verdict`, `confidence`, `unavailable`, `resolved`, `checked`, `counts`; in `counts` `critical`, `high`, `medium`; `level` stays optional only when `unavailable` is true), and rejects trailing data; the existing relational checks are kept. Tests cover each missing field, each null field, the exact example above, trailing garbage, and that a record produced by `Save` (including the unavailable path) still loads.

Resolution summary: finding 4 is fixed with tests; findings 1–3 are documented as decisions above. fd-based no-follow hardening (finding 3) is noted as a possible future change.

## Scoring (#8)

- `internal/score` implements `docs/scoring.md` exactly (bases, multipliers, cap, rank weights, tail, KEV floor, levels, confidence). `docs/scoring.md` is unchanged. Where it leaves a detail open, the implementation does this:
  - Unit of scoring: findings grouped per (CVE, component), keeping the reading with the most points; on a tie the `UNKNOWN` reading wins. The ranking then takes one contribution per component (its highest); the others are listed unranked: `ranked_as_rank` always gives the rank of the component's representative, and `ranked_as` its CVE when it has one. A kernel's unsigned source, signed image and metapackage are one component (`linux`, `linux-signed`, `linux-meta` → `linux`; `linux-signed-hwe-6.14` → `linux-hwe-6.14`). The same CVE in two unrelated packages counts in each.
  - An exposure state outside the seven known values counts as `UNKNOWN`.
  - `resolved_ratio` is computed over every finding checked (each correlation finding), not over the groups. A primary feed with no freshness record, or one with an empty fetch time, is not confirmed (Confidence at most `MEDIUM`).
  - Exact integer arithmetic (percent multipliers and weights); step 5 rounds half up. Priorities match case-insensitively; an unrecognized priority, or a CVSS below 0.1 or above 10.0, counts as unavailable.
  - Unavailable: `Score` is `-1` (`NoScore`), never `0`; the explanation is marked partial and has no final score.
  - Counts for the share card: unique non-clean CVEs by tier (priority, else CVSS band), `UNKNOWN` included.
- Output: score, level, verdict, confidence, gaps, freshness notes, counts for the share card, a full explanation of every contribution, a per-component summary, and remediation actions grouped per component and fix target (one kernel update covering N CVEs is one action).
- The scorer owns the terminal verdict lines; the share card has its own, shorter ones. A test builds a share card from a score result at every level (and unavailable) and checks it validates, and another checks every output string against the denylist.
- **Weight adjustment (option B, approved by the maintainer).** Findings with no fix yet (`VULNERABLE_NO_FIX`, `VULNERABLE_DEFERRED`, `IGNORED_NO_FIX`, `PENDING`) are weighted ×0.25, applied before the per-finding cap. Each package enters the ranking once, with its highest contribution; every finding is still listed in the explanation and counted. `UNKNOWN` is not discounted and the KEV floor is unchanged. `docs/scoring.md` was updated first (step 2, step 4, examples 2, 6 and 7, §Calibration). On the cloud-image inventory a fully updated host now reads 36 MODERATE instead of 100 CRITICAL; the 0.25 factor should be checked in the private beta (#11).
- Not wired into `hfai scan` yet (#9).

# Correlation (merged, PR #22)

## Branch state (at merge)

- Based on `main` at f68aed6 (after the CLI base merge). It uses `internal/inventory`, `internal/system` and `internal/dpkg` types directly.
- New packages: `internal/cache`, `internal/feeds`, `internal/correlate`. Fixtures are in `testdata/feeds/`, and the measurement helper is in `hack/oval-measure/`.
- `gofmt -l .` is clean and `go vet ./...` passes. `go test -race ./...` passes except `TestRenderTime` in `internal/share` (open finding 3).

## Done

- **Cache** (`internal/cache`):
  - XDG location, metadata sidecar with checksum, conditional GET (304 keeps the blob).
  - Retries and timeouts.
  - Corruption leads to a re-fetch, then the last-known-good copy marked stale.
  - Staleness: fresh under 48h, stale up to 14 days, unavailable after that.
- **Feeds** (`internal/feeds`):
  - OSV bulk tar.xz. Only the `Ubuntu:24.04:LTS` and `Ubuntu:Pro:24.04:LTS` ecosystems are used. Other ecosystems are skipped per entry and counted, and a malformed record becomes a coverage note instead of failing the whole feed.
  - OVAL bzip2, stream-parsed into a criteria model.
  - CVE Tracker as a paginated cross-check that fails soft. Opt-in only (`--tracker-cross-check`, off by default); when enabled its `ignored` status overrides an OSV/OVAL `needed` (§F4). Pages at `limit=20` (the API maximum; a larger page is rejected HTTP 422), skips kernel source packages, and records a per-package failure as an advisory-only coverage gap (visible under Data quality, never makes the scan unavailable).
  - Launchpad, CISA KEV and NVD.
- **Correlation** (`internal/correlate`):
  - Full Canonical status mapping. NOT_EXPOSED is produced only for not-affected, DNE, or a valid installed version at or above the fixed version.
  - Strict Debian version validation, plus the guard against very long numeric parts.
  - OVAL criteria are evaluated as true/false/unknown (AND/OR, negate, extend_definition with a cycle guard). This includes kernel `uname_test`/`variable_test` with `machine_class`.
  - Dedupe across sources, with the most conservative state winning. One policy exception: when the CVE Tracker cross-check is enabled, a tracker `ignored` reading wins over an OSV/OVAL `needed` for the same CVE/package (→ `IGNORED_NO_FIX`); see §F4.
  - Primary-feed outage gives a CoverageGap and `Assessable=false`.
  - Packages with an unresolved source package or version produce a coverage gap.
- **Resolved review items:**
  - `BuildFeedSet` keeps usable cached or last-known-good data when a refresh fails (it now checks `Freshness.Available`).
  - `BuildFeedSet` uses `FetchOSVReport` and passes OSV coverage notes into `FeedSet.Coverage`. `FetchOSV` and `ParseOSVAll` were removed.
  - Kernel double count: OSV reported kernel CVEs under `linux` and OVAL under `linux-signed`. `internal/correlate/kernel_component.go` now merges findings for the running kernel ABI into one finding per CVE. In the measurement, combined findings went from 14,950 to 11,693, and unique CVE counts are unchanged.
  - Kernel fix ABI: OVAL kernel findings now carry the fixing ABI threshold (for example `0:6.8.0-149`) in the structured field `Finding.FixedKernelABI` (and `Advisory.FixedKernelABI`). `FixedVersion` never receives the ABI.
    - `kernelFixABI` (`oval_eval.go`) supports one strict shape: AND/OR without negation, uname tests limited to `machine_class` and to `os_release` patterns that fully match `<upstream>\-\d+(\-flavor|…)` (all 60 patterns in the noble feed do), and "less than" `variable_test`s with an epoch-0 ABI threshold over the feed's own capture variable (`^([\d|\.]+-\d+)[-|\w]+$` with literal `0:`, the only one in the feed).
    - A fix is claimed only within the running kernel's upstream series (6.8.0 for 6.8.0-147). The feed has thresholds for 6.6, 6.7, 6.8, 6.11, 6.14, 6.17 and 7.0; other series' thresholds never apply. Within the series a candidate is accepted only if re-evaluating the definition at that ABI, and at every higher threshold of the series, gives false; the lowest accepted one wins. An OR branch that stays true without a version test means no fix (`VULNERABLE_NO_FIX`).
    - Outside the shape the kernel reading is `UNKNOWN` (exposure real, fix availability unknown). That reading also marks every finding for the CVE as unverifiable, as do incomparable fixed versions or ABIs: no reboot or publication is then verified from the other readings' evidence.
    - Several readings per CVE: the highest same-state ABI and the highest same-state fixed version win (OVAL package definitions included). Definitions are walked in ID order, so results and `ExposureDetail` don't depend on map order. Evidence is never borrowed from a candidate with a different exposure state.
    - `remediationFor` checks Launchpad publications against every piece of fix evidence (source fixed version and ABI, `6.8.0-149.149` → `6.8.0-149`). `Remediation.Detail` names the ABI when it is the only fix evidence, or says it could not be determined. `REQUIRES_PRO` needs a non-empty target and a valid Pro/ESM fixed version, from a reading in the winning state, that reaches the whole target (fixed version and ABI). It is not claimed when Launchpad shows the fix published in a default-enabled pocket. Publications only count as the fix within the same kernel series.
    - `RebootRequired` is decided on one concrete image: the newest installed `linux-image-*` (signed or unsigned) of the running kernel's variant, upstream series, flavor and host architecture, from `Inventory.Packages`. Its source version must reach the fixed version and its ABI the kernel fix ABI, whichever are set. With a resolved kernel and no eligible image it is nil.
    - The running kernel's package candidates are merged with the OVAL kernel candidates once, from the raw advisories, so the OSV Pro/ESM signal survives the merge.
    - On the real noble OVAL, the 2,234 kernel fix-available findings all carry `0:6.8.0-149`. `RebootRequired` is false with only 6.8.0-147 installed and true with a 6.8.0-149 image (before: nil for all of them). No real definition falls outside the supported shape.
  - OVAL mixed definitions (package branches OR "is kernel X running" branches, e.g. CVE-2022-25836): when the package is absent but the running kernel's branch is true, the CVE is now a running-kernel finding instead of disappearing silently. Nine definitions on the cloud-image inventory. Definitions that can't be projected safely (negation, `none exist`) and are true without attribution leave a coverage gap.
  - OVAL attribution: under a positive AND every sibling (package tests included) conditions a child's attribution, and a false sibling yields `not-affected`. Under a negation no reading is clean (all become uncertain). A definition that is true for the host must be carried by a vulnerable or uncertain reading or by the running kernel; otherwise it leaves a coverage gap, even if some package reading is clean.
  - Empty primary feeds: an OSV archive with no advisory for the release, or an OVAL document with no vulnerability definition, is rejected by the cache validator and reported unavailable, so it becomes a coverage gap instead of "complete" coverage.
  - Running-kernel component: only the running kernel's own variant merges (`linux`/`linux-signed`/`linux-meta`, or the `-hwe-6.8` triplet, and so on). Another variant that shares the ABI (`linux-lowlatency`) stays its own finding.
  - `REQUIRES_PRO` requires a Pro/ESM advisory with a fixed version; an open Pro range is not evidence of a gated fix.
  - The subtest that claimed `AVAILABLE_APT` was renamed to `NO_VERIFIED_PATH`. `AVAILABLE_APT` stays unreachable until host `apt-cache policy` evidence is wired in at the CLI layer (#9).

## Review status

The kernel fix ABI work and the code from the previous pass (`kernel_component.go`, `build.go`, the OSV report APIs) went through independent review rounds until both reviewers returned OK with no open MAJOR. The remaining items are listed below.

## Open review findings

1. **MINOR:** `highestFixedVersion` in `internal/feeds/osv.go` takes the highest `fixed` event across all ranges (and falls back to the first fixed string when none parses). For a version in the first of two disjoint ranges, `FixedVersion` and the remediation check can point at the second range's fix. Classification is not affected (`classifyOSVRanges` evaluates each range). It needs the range that contains the installed version.
2. **MINOR:** the OSV cache validator only checks that the archive parses and has advisories for the release. A 200 response with malformed-record coverage notes still replaces a healthy cached copy, which then becomes the last-known-good fallback.
3. **MINOR:** OSV entries for unsupported Noble channels (e.g. `Ubuntu:Pro:Realtime:24.04:LTS` for `linux-realtime-*`, real fixture `USN-8177-2`) are only counted in `Skipped`. A host with such a package stays assessable without that channel. These counts should reach `FeedSet.Coverage` when an installed package matches.
4. **MINOR:** the cache writes the blob and its metadata with two separate atomic renames. Two concurrent scans can pair one response's blob with the other's checksum, and the next offline scan deletes the pair as corrupt.
5. **Not wired:** Livepatch status is never used to claim mitigation, and no Livepatch data is collected yet.
6. **Test flake under `-race`:** `TestRenderTime` in `internal/share` has a 300 ms budget, and with the race detector the render takes about 600 ms. It passes without `-race`. Since the CI workflow runs `go test -race ./...`, the test should skip under the race detector or relax its budget there (separate change, outside `internal/correlate`).
7. **Not covered by tests:** the end-to-end path for an empty OVAL document through `BuildFeedSet` (Go has no bzip2 writer for a fixture; `ovalUsable` is unit-tested and the same validator guards the cache).
8. **Contract freeze:** the shared Finding, exposure and coverage types live in `internal/correlate/types.go` until the contract-freeze change moves them. `Finding.FixedKernelABI` is new and is reflected in `docs/architecture.md`.

Design note: the kernel fix analysis covers exactly the shape the noble feed publishes. Anything else gives `UNKNOWN` instead of a guessed fix, and blocks verification for the CVE.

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

Results on 2026-11-19 (664 packages, kernel 6.8.0-147-generic). Feeds re-downloaded after the review follow-ups; base and branch measured on the same files, with identical combined results:

| | Count |
|---|---|
| Combined findings | 11,711 |
| NOT_EXPOSED | 7,829 |
| VULNERABLE_FIX_AVAILABLE | 2,269 |
| VULNERABLE_NO_FIX | 1,613 |
| UNKNOWN | 0 |
| Coverage gaps | 0 |
| Assessable | true |

- Unique CVEs at their most severe state: 2,269 fix available, 1,580 no fix. The +18 against the earlier run came from the feed update, not the code (the base commit gives the same numbers on the new files).
- Where OSV and OVAL cover the same CVE, package and version, they agree in all 4,528 cases. The +9 OVAL findings are the mixed kernel definitions above, which OSV already reported.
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
- **#10:** scan persistence for `hfai share` — implemented on `feat/share-card`. The stored `Scan` is card-sized: the score `Result` with `Explain`, `Components` and `Actions` stripped (they carry package names and CVE ids), plus `RunAt` and `HFAIVersion`. There is no host `Inventory`, and feed freshness and coverage survive only as the derived `Confidence`, `Notes` and `Gaps` fields of the `Result`, not as separate `FeedFreshness`/`Coverage`. See "Share card and persistence" below.
- **CI:** a workflow is prepared but not committed, because pushing workflow files needs a token with the `workflow` scope. It runs build, vet, gofmt and `go test -race -short`.
- **Share card (PR #21):** merged. Follow-up design changes are still pending.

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
- Approved and applied: the card uses its own short verdicts without "below", and tiles with a count of 0 are greyed.

Terminal output of `hfai scan` (#9):
- Simple coloured summary: title, risk score `/100` with a level dot, Critical/High/Medium counts and the verdict, followed by the findings.

## Private beta amd64 engine fixes (`fix/beta-amd64`, #11)

Status: implemented on top of the beta commit (`beta/amd64-2026-11-20`). The amd64 beta (`docs/beta/amd64-2026-11-20.md`) left three correlation false positives with failing regression tests; this branch fixes F1–F3 and strengthens those tests. A subsequent review of the F2/F3 kernel filter found two further holes (a dropped second installed image across signed/unsigned aliases, and newer/equal-ABI userspace leftovers still scoring as exposure); both are resolved below. A further pass looks up advisories across source aliases for each installed image (so a signed image with no matching userspace package is still assessed, at the image's own version), treats metapackages as non-images, and fails closed to UNKNOWN when the running kernel is unresolved. All of `go vet ./...`, `go test ./...` and `go test -race ./internal/correlate/ ./internal/feeds/` are green.

What changed and why:

- **F1 — Livepatch notices are not package coverage (`internal/feeds/osv.go`).** `advisoriesFromOSVReport` now short-circuits any record whose id is a Livepatch Security Notice (`LSN-*`): it emits no advisory, records no coverage gap and no "contradictory identifiers" skip, counting it only as `Skipped["livepatch notice"]`. LSN records are published under the Pro ecosystem yet carry a plain `distro=noble` purl, which the identifier cross-check previously read as a contradiction — one coverage gap per record (106 on the beta host), which made the whole assessment unavailable. A Livepatch status is never evidence a package is fixed or mitigated, so no advisory is produced even when the record maps CVEs, so an LSN can never later be treated as a fix. `internal/score` now also collapses identical coverage-gap lines (`source: reason`) so any residual duplication is not printed many times.
- **F2/F3 — kernel CVEs resolve against installed images only, by variant and ABI (`internal/correlate/engine.go`, `kernel.go`).** Kernel CVEs attach to running/installed kernel **image** packages, never to residual userspace packages (`linux-libc-dev`, `linux-tools-*`, `linux-headers-*`) built from a kernel source. A bootable image is a versioned `linux-image-` / `linux-image-unsigned-` binary with a parseable release and flavor (e.g. `linux-image-6.8.0-52-generic`); metapackages such as `linux-image-generic` or `linux-image-generic-hwe-*` are not images. Image-based filtering runs whether or not the running kernel could be resolved.
  - **Installed images that are not the running kernel** are assessed in a dedicated pass (`distinctInstalledKernelImages` + `advisoriesForKernelImage`): advisories are looked up across the variant's source aliases (`linux` / `linux-signed` / `linux-meta` and the hwe/flavor equivalents), including when no userspace package of the unsigned source is installed. Each image is assessed at its **own** source package and version, so a fixed userspace package at the same ABI cannot mask a vulnerable image.
  - **No such image, same variant as the running kernel** (the `linux`/`linux-hwe-*`/`linux-signed*` aliases): a superseded userspace leftover whose CVEs still apply to the running kernel; they are routed into the running-kernel component and assessed against the running image (which may already carry the fix, giving NOT_EXPOSED).
  - **No such image, another variant** (e.g. `linux-libc-dev` from source `linux` on a host running an HWE kernel): a userspace leftover of a kernel the host does not run; it is never kernel exposure, at **any** ABI. This removes the 592 FIX_AVAILABLE false positives on the beta host.
  - **ABI cannot be parsed, or the running kernel is unresolved** so no image association can be established: fail closed to `UNKNOWN` (`unresolvedKernelFinding`) rather than drop it or trust a stale userspace version. Livepatch status is never used to claim mitigation.

Tests (strengthened, not weakened):

- `internal/feeds` `TestBetaLivepatchNoticeIsNotContradictory` now also asserts the LSN fixture emits **zero advisories**, plus a second sub-case with a CVE mapping that must likewise emit no advisory and open no gap.
- `internal/correlate` `TestBetaKernelSourceUserspacePackagesAreNotKernelExposure` now rejects any non-`NOT_EXPOSED` match (exposed or unknown), not only `VULNERABLE_FIX_AVAILABLE`.
- `internal/correlate` `TestBetaSupersededHWEHeadersAreNotExposure` now includes a positive control: the running kernel image of the same variant must still be assessed and reported `NOT_EXPOSED` for the CVE, so the test cannot pass merely because correlation emitted nothing.
- `internal/correlate` `TestBetaSecondInstalledImageIsAssessedAtOwnVersion` (new): a second genuinely installed image (generic 6.8 under the `linux-signed` alias, with `linux` userspace at the same ABI) alongside a running HWE 7.0 kernel is still assessed — at its own 6.8 version — for a `linux`-keyed advisory, rather than dropped as an older, different variant.
- `internal/correlate` `TestBetaSignedImageWithoutUserspaceIsAssessed` (new): the same second-image case with **only** the signed image installed (no `linux-libc-dev` / headers) still assesses the `linux`-keyed advisory at the image's own version.
- `internal/correlate` `TestBetaImageAssessedNotUserspaceAtSharedABI` (new): a userspace package and an image share an ABI but have different source versions; the image below the fix stays `VULNERABLE_FIX_AVAILABLE` and is not masked by a fixed userspace version.
- `internal/correlate` `TestBetaMetapackageIsNotAnInstalledImage` (new): `linux-image-generic` plus image-less leftovers is not treated as an installed image.
- `internal/correlate` `TestBetaRunningSignedImageWithoutUserspaceIsAssessed` (new): a running signed HWE image with no matching userspace package still assesses a `linux-hwe-7.0`-keyed advisory at the running image's version (alias lookup is also applied to the running-kernel component).
- `internal/correlate` `TestBetaRunningImageNotMaskedByUserspaceAtSameABI` (new): a userspace package at the running ABI above the fix must not mask a running image that is still below it.
- `internal/correlate` `TestBetaUnresolvedKernelImagelessUserspaceIsUnknown` (new): with an unresolved running kernel, image-less `linux-libc-dev` is retained as `UNKNOWN`, not as an ordinary exposure.
- `internal/correlate` `TestBetaNewerEqualUserspaceLeftoversAreNotExposure` (new): image-less generic `linux` userspace leftovers at an ABI equal to and newer than the running HWE 7.0 kernel produce no kernel-exposure finding.
- `internal/correlate` `TestMergeRunningKernelComponent` ("different ABI is not merged") and `TestKernelVariantSharingABIIsNotMerged` now use a genuine second installed image rather than headers only, matching the rule that a userspace leftover with no image is not a finding while a distinct installed image stays its own.
- `testdata/feeds/osv/beta/README.md` records the LSN fixture's public source URL, capture date (2026-11-20) and that the `versions` list was omitted (no host identifiers).

### F4 — tracker `ignored` overrides OSV/OVAL `needed` (maintainer-approved)

The beta's **F4** "ignored" false positives (mozjs115, git) are now resolved by a maintainer-approved policy change (`fix/tracker-ignored`, on top of `fix/beta-amd64`):

- **Decision.** When the CVE Tracker cross-check is enabled and the tracker reports `ignored` for a package/CVE that OSV/OVAL only report as `needed`, the tracker's `ignored` wins: exposure is `IGNORED_NO_FIX` (still AFFECTED, scored at the ×0.25 no-fix weight, KEV floor still applies). `IgnoredNoFix` now outranks `VulnerableNoFix` in `conservativeRank` for exactly this conflict; `VulnerableNoFix` no longer outranks it. `ignored` is still never treated as `NOT_EXPOSED`, and `VULNERABLE_FIX_AVAILABLE` already lost to `IgnoredNoFix`.
- **Opt-in, off by default.** `EnableTrackerCrossCheck` stays `false` by default and the CLI enables it only with the explicit `--tracker-cross-check` flag (scan-only). When enabled, `BuildFeedSet` runs the cross-check only against the source packages a primary feed already reports as `needed`, not against every installed package: that `needed` reading is the only one a tracker `ignored` can overrule, and the cross-check is otherwise a paginated list plus a per-CVE detail request per package, which would make a real-host scan extremely slow. Both primary feeds are consulted for the `needed` scope: OSV via `hasNeededAdvisory` over the advisories merged into `FeedSet.Advisories` at build time, and OVAL via `OVALModel.NeededSourcePackages(inv)`, which normalizes the OVAL model for the host inventory (mapping each `needed` binary to its installed source package) without merging those advisories into the `FeedSet` (Correlate still owns that merge). This closes a gap where an OVAL-only `needed` package — including when OSV is unavailable — was silently skipped, since OVAL is otherwise normalized to advisories only at correlation time. The CLI threads the inventory into `BuildOptions.Inventory` only when the flag is on; a nil OVAL model contributes no packages (fail-soft, unchanged). The scope is intersected with `opts.Packages`. A tracker error stays fail-soft. `IgnoredNoFix` is only ever produced from a `cve-tracker` advisory, so with the flag off there is no tracker reading in the merge and an OSV/OVAL `needed` still resolves to `VULNERABLE_NO_FIX` exactly as before (proven by `TestBetaF4NeededWithoutTrackerStaysVulnerableNoFix` and `TestTrackerFailSoftFallsBackToPrimary`). The flag is opt-in because Canonical states the Ubuntu CVE Tracker API is a work in progress, subject to change, and not intended for production or automated use (https://people.canonical.com/~ubuntu-security/priority.html); HFAI uses it only as a fail-soft cross-check.
- **Tests / fixtures.** `internal/correlate` `TestTrackerIgnoredOutranksNeeded`, `TestBetaF4MozjsIgnoredNoFixIsKEVExposed` and `TestBetaF4NeededWithoutTrackerStaysVulnerableNoFix`; `internal/feeds` `TestBetaF4TrackerIgnoredCrossCheck` drives the fixture → cross-check → correlate → score path (mozjs115 CVE-2024-9680 with CISA KEV ⇒ `IGNORED_NO_FIX` and the KEV floor ⇒ score 85 / CRITICAL; git CVE-2018-1000021 ⇒ `IGNORED_NO_FIX`); `internal/feeds` `TestBuildFeedSetCrossCheckScope` runs the real `BuildFeedSet` with the flag on from fixtures only (a synthetic OSV record making mozjs115 `needed` and git `released`) and asserts the `needed` package is cross-checked and surfaces the tracker's noble `ignored` advisory while the `released`-only package is not; `internal/feeds` `TestBuildFeedSetCrossCheckScopeOVALNeeded` is the OVAL-only companion (OSV reports only git `released`; mozjs115 is `needed` solely via the synthetic OVAL fixture `testdata/feeds/oval/synthetic-f4-mozjs-needed.xml[.bz2]`) and asserts the OVAL-only `needed` package is cross-checked while git is not, both primary feeds stay available, and no OVAL advisory is merged into `FeedSet.Advisories`; `cmd/hfai` `TestTrackerCrossCheckFlag`. The minimal tracker fixtures `testdata/feeds/cve-tracker/beta/CVE-2024-9680.json` and `CVE-2018-1000021.json` carry only the fields HFAI reads (`id`, the matching `packages[].name`, and a noble `statuses[]` row with `status: "ignored"`) from this beta report (see that directory's README), not a live recapture.

F5 (`apt-cache policy` remediation evidence) is still future work.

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
