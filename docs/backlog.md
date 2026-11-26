# HFAI — Sprint 1 backlog

Maps Issues #4–#13 to scope, dependencies, and acceptance criteria. Dates
below are **proposed targets**, not commitments: private beta around
**2026-12-10**, public v0.1.0 around **2026-12-17 to 2026-12-20**. Making
the repo public, and anything involving domains or hosting, requires the
owner's (jotadcc's) explicit approval before it happens — see Issue #13.

## Workstreams and parallelism

| Workstream | Issues | Can start |
|---|---|---|
| **CLI base** | #4, #5 | Immediately |
| **Correlation** | #6, #7 | Immediately (independent of CLI base) |
| **PNG** | #10 | After the contract freeze, against a stubbed `ScoreResult`/`Scan`; final integration depends on #8 |

#4/#5 and #6/#7 can be built on separate branches in parallel because
neither reads the other's output directly — both only need to agree on
`Inventory`/`Finding`/`ExposureState` (see `docs/architecture.md` §Shared
types). #10 needs `ScoreResult`/`Scan` to exist as a type, so it can start
on a stub/mock of those types in parallel, but its real integration
depends on #8 landing.

**Contract freeze PR**: before #4–#10 branches diverge further, land one
small PR that adds the shared types from `docs/architecture.md` §Shared
types to the Go module (as plain struct/const definitions, no logic).
All four workstreams rebase onto it. Changing a frozen type afterward
needs a deliberate follow-up PR, not an incidental edit inside a feature
branch.

## #4 — CLI: scaffolding, help, version, scan routing

- **Scope**: Go module setup, `cmd/hfai` entry point, subcommand routing
  for `hfai`, `hfai scan`, `hfai --recent 7d`, `hfai share`, `--version`,
  `--help`. Exit codes per `docs/architecture.md` §UNKNOWN and error
  handling.
- **Dependencies**: none (first issue to land).
- **Acceptance criteria**:
  - `hfai --help` lists all documented subcommands/flags and exits 0.
  - `hfai --version` prints a version string and exits 0.
  - `hfai scan` and bare `hfai` both route into the (initially stubbed)
    scan pipeline without panicking.
  - Unknown flags/subcommands exit with code 1 and a usage message.
  - `go vet ./...` and `gofmt -l .` are clean; CI runs `go build`,
    `go test`, `go vet`, `gofmt -l`.
- **Fixtures**: none required (no data parsing yet).

## #5 — CLI: system detection and dpkg inventory

- **Scope**: `internal/system` (os-release, arch, `uname -r`),
  `internal/dpkg` (dpkg-query invocation + parsing, source package
  resolution, install-status filtering, distinct-version retention) —
  productionizing `poc/dpkgquery`.
- **Dependencies**: contract freeze (uses `Inventory`/`ResolvedPackage`/`KernelInfo`).
- **Acceptance criteria**:
  - Only rows with `${Status}` exactly `install ok installed` are kept
    (table-driven test with installed/deinstall/config-files/half-installed cases).
  - Every distinct installed `${source:Version}` per source package is
    retained, not collapsed to one, and each `ResolvedPackage` keeps its
    `BinaryPackage`/`BinaryVersion` alongside `SourcePackage`/`SourceVersion`
    — the binary-to-source association is never dropped.
  - Source version is always read from `${source:Package}`/`${source:Version}`,
    never derived from the binary version string (binNMU, epoch mismatch,
    and decoupled-versioning test cases all pass).
  - Kernel resolution: `uname -r` → installed `linux-image-*` binary
    package (`KernelInfo.RunningBinaryPackage`) → that binary package's
    source package/version (`KernelInfo.ResolvedSourcePackage`/
    `ResolvedSourceVersion`), since feeds key on the source, not the
    binary. If unresolvable at either step, the corresponding field is
    `""` and downstream correlation must treat that kernel as `UNKNOWN`
    (tested, not just documented). Livepatch status is read as its own
    field, never implied from kernel package version.
- **Fixtures**: `testdata/stage0/dpkg/dpkg-query-sample.txt` (real); add
  synthetic rows for non-`ii`/non-`install ok installed` cases, clearly
  labeled.

## #6 — Correlation: Canonical feed retrieval and cache

- **Scope**: `internal/feeds` — OSV tarball and OVAL bulk file as the
  **primary** sources that establish exposure; CVE Tracker JSON as a
  sparing, cached, fail-soft **cross-check** for status nuance the primary
  sources don't carry (never required to establish exposure itself);
  Launchpad live checks and host repository/`apt-cache policy` checks as
  **remediation evidence** (whether a fix is actually published and
  candidate-selectable for this host), not exposure determination; CISA
  KEV and NVD enrichment. Plus `internal/cache` (XDG cache dir, freshness
  metadata, conditional requests, timeouts, corruption recovery) per
  `docs/architecture.md` §Offline cache.
- **Dependencies**: contract freeze (`FeedFreshness`); independent of #4/#5.
- **Acceptance criteria**:
  - CVE Tracker list endpoint pagination: a test using a fixture with
    multiple pages confirms the client paginates until a page returns
    fewer rows than the limit, never reading page one only.
  - Conditional-request support: a fixture-driven test confirms a cached
    blob is kept (not re-parsed as new) on a simulated `304`.
  - A corrupted/invalid cached blob triggers re-fetch, and falls back to
    the last-known-good blob (flagged stale) if re-fetch fails — both
    paths tested.
  - **Tracker fail-soft**: when CVE Tracker is unavailable or returns an
    inconclusive/unrecognized response, a test confirms the client fails
    soft — classification falls back to whatever OSV/OVAL already
    resolved, never blocks or fabricates a status — since Tracker is a
    cross-check, not a dependency of exposure classification.
  - **Launchpad/host-repo inconclusive**: a test confirms that when
    Launchpad or the host repository check is unavailable or inconclusive,
    `Remediation.Status` degrades to `UNKNOWN`/`NO_VERIFIED_PATH` rather
    than assuming a fix is published or enabled on this host.
  - **Coverage-gap outage test** (see `docs/architecture.md` §UNKNOWN and
    error handling): with OSV and/or OVAL unavailable and no usable cache,
    using a fixture where the *only* CVE relevant to an installed package
    lives in the unavailable feed, a test confirms the gap is recorded as
    a `CoverageGap` and that the resulting scan is never reported as a
    clean/LOW result — it reads degraded/unavailable instead.
  - No test makes a real network call; all feed parsing is tested against
    fixtures.
  - A standing comment/test documents the CVE Tracker API's "not for
    production automation" guidance and keeps its call volume low
    (cache-first, cross-check only) per `docs/data-sources.md`.
  - **Opt-in cross-check**: because of that guidance, `EnableTrackerCrossCheck`
    stays off by default and is enabled only via the CLI `--tracker-cross-check`
    flag. When enabled, a tracker `ignored` status wins over an OSV/OVAL
    `needed` for the same CVE/package (→ `IGNORED_NO_FIX`, still AFFECTED;
    `docs/handoff.md` §F4, `docs/architecture.md` §Cross-source conflict
    resolution); with it off, that CVE stays `VULNERABLE_NO_FIX`. A test
    proves the flag-off path is unchanged.
- **Fixtures**: `testdata/stage0/ubuntu-cve-tracker/*.json`,
  `testdata/stage0/ubuntu-usn-osv/*.json`,
  `testdata/stage0/ubuntu-oval/*.xml`,
  `testdata/stage0/cisa-kev/kev-sample.json`,
  `testdata/stage0/nvd/CVE-2024-3094.json` (all real, captured 2026-11-19).

## #7 — Correlation: package state engine with backports and dedupe

- **Scope**: `internal/correlate` — productionizing `poc/classify` +
  `poc/pipeline`. Exposure classification
  (`NOT_EXPOSED`/`VULNERABLE_FIX_AVAILABLE`/`VULNERABLE_NO_FIX`/
  `VULNERABLE_DEFERRED`/`IGNORED_NO_FIX`/`PENDING`/`UNKNOWN`), the
  AFFECTED/FIXED/NOT_AFFECTED/UNKNOWN summary-label mapping
  (`docs/architecture.md` §Issue #7 label mapping), Debian version
  comparison, remediation check (fix published/enabled, ESM/Pro gating),
  dedupe across sources.
- **Dependencies**: contract freeze; benefits from #6 landing first for
  real feed data, but can develop against `testdata/stage0` fixtures
  independently.
- **Acceptance criteria**:
  - Implements the complete status→exposure mapping from
    `docs/feasibility.md` step 4 — no status outside this table may ever
    produce `NOT_EXPOSED`:

    | Status | Exposure |
    |---|---|
    | `not-affected` | `NOT_EXPOSED` |
    | `DNE` | `NOT_EXPOSED` |
    | `released`, installed < fixed | `VULNERABLE_FIX_AVAILABLE` |
    | `released`, installed ≥ fixed | `NOT_EXPOSED` |
    | `needed` | `VULNERABLE_NO_FIX` |
    | `deferred` | `VULNERABLE_DEFERRED` |
    | `ignored` | `IGNORED_NO_FIX` |
    | `pending` | `PENDING` |
    | `needs-triage` | `UNKNOWN` |
    | any other/unrecognized status | `UNKNOWN` |

  - `NOT_EXPOSED` is restricted to exactly three cases: `not-affected`,
    `DNE`, and a valid `released` comparison where the installed version
    is at least the fixed version — never any other status, and never a
    `released` comparison that could not be validly parsed.
  - **Positive tests**: `released` with installed version strictly below
    fixed (`VULNERABLE_FIX_AVAILABLE`), installed exactly equal to fixed
    (`NOT_EXPOSED`), and installed strictly above fixed (`NOT_EXPOSED`).
  - **Invalid versions**: an installed or fixed version string that fails
    strict Debian Policy §5.6.12 syntax validation classifies to `UNKNOWN`,
    never `NOT_EXPOSED` (explicit test).
  - **Every status**: `ignored`/`pending`/`deferred`/`needs-triage`/`needed`/
    any unrecognized status never classifies as `NOT_EXPOSED` or as summary
    label `NOT_AFFECTED`/`FIXED` (explicit negative test per status value,
    one case for each row in the table above).
  - Debian version comparison is cross-checked against a sample of real
    version pairs using `dpkg --compare-versions` where available
    (skip with a stated reason otherwise, never fail the build).
  - Strict Debian Policy §5.6.12 syntax validation rejects what
    `go-deb-version` over-accepts (underscores, empty revision) and the
    15-digit numeric-run overflow guard from `poc/classify` is retained,
    both failing closed to `UNKNOWN`.
  - Remediation status is reported as a field separate from exposure
    state in every code path (no function asserts a fix is installed
    purely from an exposure state).
- **Fixtures**: same as #6, plus synthetic cases for states not present
  in any real fixture (`needed`, unrecognized status), clearly labeled.

## #8 — Scoring: formula, CVSS and KEV integration

- **Scope**: `internal/score` implementing `docs/scoring.md` in full:
  per-finding base points, KEV/remediation/reboot modifiers, per-finding
  cap, rank-weighted diminishing returns, KEV floor, level thresholds,
  confidence indicator.
- **Dependencies**: contract freeze; #7 for real `Finding` data (can
  develop against synthetic `[]Finding` fixtures independently).
- **Acceptance criteria**:
  - All five worked examples in `docs/scoring.md` reproduce their stated
    scores exactly (regression test per example).
  - A test with a flood of same-low-priority findings (e.g. 50) confirms
    the total never exceeds the documented bound (29 for unmodified
    priority-5 findings) and never reaches CRITICAL.
  - A test with a single KEV-flagged, confirmed-exposed finding and a low
    raw score confirms the KEV floor lifts it to ≥ 85 / CRITICAL.
  - A test transitions each known severity (`negligible` through
    `critical`, and each NVD CVSS band) to `Exposure == UNKNOWN` and
    confirms the base is `max(known base, 10)` — the uncertainty floor
    never lowers a known severity, only raises an unknown one.
  - `Unavailable` path: a scan with no resolvable findings and no feed
    source returns `ScoreResult.Unavailable == true` with no numeric score
    asserted meaningful.
  - A test checks every verdict line and score-output string against the
    denylist from `docs/scoring.md` §Verdict and output language rule.
- **Fixtures**: synthetic `[]Finding` sets mirroring `docs/scoring.md`'s
  worked examples, explicitly labeled synthetic.

## #9 — Terminal UX: summary output and --recent

- **Scope**: `internal/render` — summary rendering (score, level, verdict,
  "why this score" per-finding explain output, remediation section,
  confidence/freshness flag), `NO_COLOR` support, terminal width handling,
  `--recent 7d`-style filtering clearly labeled as a view filter (it does
  not change the underlying score).
- **Dependencies**: #8 for `ScoreResult` to render; contract freeze.
- **Acceptance criteria**:
  - Golden-file test for the default summary render against a fixed
    synthetic `ScoreResult`.
  - `NO_COLOR=1` produces output with no ANSI escape codes (tested).
  - `--recent 7d` filters findings by disclosure date without altering
    the score/level of the underlying scan (tested: score before/after
    filtering is identical).
  - A test checks all rendered strings (including the `--recent` header
    text) against the output-language denylist.
- **Fixtures**: synthetic `ScoreResult`/`Finding` sets, explicitly labeled.

## #10 — Share: PNG renderer and local scan persistence

- **Scope**: `internal/share` — vertical 1080×1350 (4:5) PNG rendering with embedded
  fonts, privacy filtering against the allow-list in
  `docs/architecture.md` §Security and privacy, local `Scan` persistence
  (for `hfai share` to reuse the last scan without a full re-scan).
- **Dependencies**: contract freeze (`Scan`/`ScoreResult`); can start
  against a stubbed `Scan` fixture in parallel with #8/#9, but final
  integration depends on #8 landing.
- **Acceptance criteria**:
  - Output image is exactly 1080×1350.
  - A test decodes any embedded/extracted text in the rendered image (or
    checks the pre-render string buffer handed to the font renderer) and
    asserts it contains none of: hostname, IP/MAC address, username, file
    path, kernel version string, OS/distribution name or release
    version, or any installed package name/version — i.e. nothing
    outside the allow-list.
  - A test checks all share-card text against the output-language
    denylist.
  - Persistence round-trip: a `Scan` written to local storage and read
    back is byte-for-byte equivalent (or field-for-field equal after
    JSON round-trip).
- **Fixtures**: synthetic `Scan` records, explicitly labeled.

## #11 — Beta: private test on Ubuntu 24.04 hosts

- **Scope**: run HFAI on real amd64/arm64 Ubuntu 24.04 hosts; collect
  false positives/negatives as new regression fixtures.
- **Dependencies**: #4–#10 complete.
- **Acceptance criteria**: at least one real amd64 and one real arm64 run
  completes without crashing and produces a plausible score; every
  false positive/negative found is captured as a new fixture (real,
  dated) and a regression test, not just a bug report.
- **Fixtures**: new real captures from beta hosts, added under `testdata/`.
- **Target date**: around **2026-12-10** (private beta).

## #12 — Release: hardening, GoReleaser, .deb packages and checksums

- **Scope**: failure-mode tests (offline, corrupted cache, partial feed
  outage), GoReleaser config for `linux/amd64`/`linux/arm64`, `nfpm` `.deb`
  packaging, checksums, release notes.
- **Dependencies**: #11 feedback incorporated.
- **Acceptance criteria**: a tagged build produces checksummed `.deb`
  packages for both architectures (`sha256sum.txt`, required); whether
  those checksums are also signed is an open decision for the owner
  (jotadcc) and not required for v0.1.0 (see `docs/architecture.md`
  §Packaging); a fresh container with no network and no cache produces the
  "could not assess" output rather than crashing; `go test ./...` passes
  with the failure-mode tests included.

## #13 — Launch: README, docs, public repo and v0.1.0

- **Scope**: finalize README/CONTRIBUTING/SECURITY, make the repository
  public, cut GitHub Release v0.1.0, launch posts.
- **Dependencies**: #12 complete.
- **Acceptance criteria**: release artifacts attached to a `v0.1.0` tag;
  docs reflect actually-shipped behavior (no remaining 🚧 markers for
  shipped features).
- **Owner approval required**: making the repository public, and any
  domain/hosting decisions (e.g. an APT repository, a project website),
  need jotadcc's explicit sign-off before being acted on — this is not a
  decision to make unilaterally as part of closing this issue.
- **Target date**: around **2026-12-17 to 2026-12-20** (v0.1.0).
