# HFAI — Architecture

Status: planning document for Issue #3. Describes the intended shape of
v0.1.0. Nothing here is built yet unless noted. Performance numbers are
**targets**, not measurements — no benchmark has been run. Where
`docs/feasibility.md` left an open question, it is carried forward here,
not silently resolved.

## Package layout

```
cmd/hfai                 CLI entry point: flag/subcommand routing, exit codes
internal/distro          static registry of recognized releases (ID, VERSION_ID,
                          codename, OSV ecosystems, OVAL file, EOL date)
internal/system          os-release, architecture, uname -r kernel detection
internal/dpkg            dpkg-query invocation + parsing, source pkg/version resolution
internal/feeds           Canonical feed retrieval (OSV, OVAL, CVE Tracker, Launchpad)
                          + enrichment fetchers (CISA KEV, NVD; EPSS later)
internal/cache           offline cache: XDG storage, freshness metadata, conditional GETs
internal/correlate       package state engine: Inventory x feeds -> []Finding
internal/score           []Finding -> ScoreResult (see docs/scoring.md)
internal/render          terminal summary, --recent and --detailed views, NO_COLOR/width handling
internal/share           1080x1350 (4:5) PNG renderer, privacy allow-list, scan persistence
```

`internal/system.CheckSupported`/`Detect` look up the detected
`(ID, VERSION_ID, VERSION_CODENAME)` triple in `internal/distro`'s registry
instead of hard-coding 24.04: the registry is the single list of releases
HFAI recognizes (supported, end-of-life-but-still-scanned, or explicitly
rejected), so "which releases are supported" never drifts between the
detection error message, the OSV and OVAL fetch, the CVE Tracker/Launchpad
codename, and the share-card privacy pattern. `internal/feeds/osv.go`
matches each record's `package.ecosystem` against `distro.OSVEcosystems`
for the target codename (main archive, then Pro/ESM if observed) rather than
the two noble ecosystem literals it used to hard-code, so a record under
another release's ecosystem — including the bare `Ubuntu:X.Y` name a
handful of records carry alongside an LTS release's `:LTS` ecosystem — is
never folded in by a loose match. A release past its standard-support
window (e.g. 25.10) is still scanned normally; 24.04 (noble) behaviour is
unchanged by this generalization.

`poc/` (Stage 0) is throwaway and is not part of this layout; its packages
(`dpkgquery`, `cvetracker`, `classify`) are reference implementations for
`internal/dpkg`, `internal/feeds`, and `internal/correlate` respectively,
not code to import.

Each internal package owns one responsibility and talks to its neighbors
only through the shared types in §Shared types. `cmd/hfai` is the only
package allowed to import all of them.

## Data flow

```
   cmd/hfai  (flag routing, exit codes)
       |
       +--> internal/system  (os-release, arch, uname -r kernel)  --+
       +--> internal/dpkg    (dpkg-query parse, source pkg+version) +--> Inventory
                                                                       |
   internal/feeds (OSV, OVAL, CVE Tracker, Launchpad, KEV, NVD)       |
       <--- fresh/stale, conditional GET --->  internal/cache         |
       |  (XDG cache dir, freshness metadata, corruption recovery)    |
       v                                                               |
     Feeds  ----------------------------------------------------------+
       |                                                               |
       +-----------------------------> internal/correlate <------------+
                                        (Inventory x Feeds -> []Finding)
                                              |
                                              v
                                       internal/score
                                     ([]Finding -> ScoreResult)
                                              |
                       +----------------------+----------------------+
                       v                                             v
              internal/render                                internal/share
       (terminal summary, --recent filter)         (PNG card, privacy allow-list, Scan save)
```

`hfai scan` runs the full left-to-right path and persists a `Scan` record
(see §Shared types and §Share card and persistence). `hfai` (no subcommand)
is equivalent to `hfai scan` followed by rendering the terminal summary.
`hfai share` reads the most recent persisted `Scan` and renders the PNG,
re-scanning only when no scan exists, when the stored scan is corrupt
(unreadable, internally insane, dated in the future, or failing card
validation), or when `--rescan` is passed. Flags: `--rescan` and
`-o`/`--output PATH` (default `./hfai-card.png`).

## Shared types (contract to freeze)

These types are the seam between three workstreams that need to build on
separate branches without blocking each other: **CLI base** (#4, #5),
**correlation** (#6, #7), and **PNG** (#10). The sketch below is Go-ish,
not final Go — field names/types may be adjusted, but the shape should be
agreed in a first "contract freeze" PR (see `docs/backlog.md`) before the
three branches diverge.

```go
type Inventory struct {
    Release  OSRelease
    Arch     string // "amd64" | "arm64"
    Kernel   KernelInfo
    Packages []ResolvedPackage // every distinct installed (binary, source) pair
}

type OSRelease struct {
    ID, VersionID, VersionCodename string
}

// KernelInfo keeps the running kernel's *binary* package distinct from the
// *source* package/version feeds are keyed on (see ResolvedPackage) — the
// binary package name alone (e.g. "linux-image-6.8.0-45-generic") is not
// what OSV/OVAL/CVE Tracker report against.
type KernelInfo struct {
    Running                      string // uname -r
    RunningBinaryPackage         string // installed linux-image-* binary package matching Running; "" if unresolved
    ResolvedSourcePackage        string // source package for RunningBinaryPackage (e.g. "linux", "linux-hwe-6.8"); "" if unresolved
    ResolvedSourceVersion        string // source version for RunningBinaryPackage; "" if unresolved
    InstalledNewestBinaryPackage string // newest installed linux-image-* binary package (may be ahead of Running if a reboot is pending)
    LivepatchApplied             *bool  // nil = not checked
}

// ResolvedPackage preserves the binary-to-source association dpkg-query
// reports (see docs/backlog.md #5): feeds key on SourcePackage/SourceVersion,
// never on the binary package's own version string.
type ResolvedPackage struct {
    BinaryPackage, BinaryVersion string
    SourcePackage, SourceVersion string
}

// ExposureState is the preserved, distinct classification from
// docs/feasibility.md step 4. Internal logic and scoring always use this
// 7-value set; a 4-value summary label (below) exists only for Issue #7's
// coarser vocabulary and is derived, never computed independently.
type ExposureState string

const (
    NotExposed             ExposureState = "NOT_EXPOSED"
    VulnerableFixAvailable ExposureState = "VULNERABLE_FIX_AVAILABLE"
    VulnerableNoFix        ExposureState = "VULNERABLE_NO_FIX"
    VulnerableDeferred     ExposureState = "VULNERABLE_DEFERRED"
    IgnoredNoFix           ExposureState = "IGNORED_NO_FIX"
    Pending                ExposureState = "PENDING"
    Unknown                ExposureState = "UNKNOWN" // fail-closed default
)

type RemediationStatus string

const (
    RemediationAvailableAPT       RemediationStatus = "AVAILABLE_APT"
    RemediationRequiresPro        RemediationStatus = "REQUIRES_PRO"
    RemediationPublishedNotEnabled RemediationStatus = "PUBLISHED_NOT_ENABLED"
    RemediationNoVerifiedPath     RemediationStatus = "NO_VERIFIED_PATH"
    RemediationUnknown            RemediationStatus = "UNKNOWN"
)

type Remediation struct {
    Status RemediationStatus
    Detail string // short, human-readable, not meant to be parsed
}

type Finding struct {
    CVE, SourcePackage               string
    InstalledVersion, FixedVersion   string // FixedVersion "" if n/a
    Exposure       ExposureState
    ExposureDetail string // e.g. "FIXED_INSTALLED"; free-form
    Remediation    Remediation
    KnownExploited *bool    // CISA KEV; nil = not checked
    CVSSBaseScore  *float64 // nil = not available
    CVSSSource, CVSSVersion string // provenance when supplied by NVD
    Priority       string   // Canonical priority, "" if unassessed
    Source         string   // "osv" | "oval" | "cve-tracker" | ...
    DisclosureDate *string  // RFC3339 date CVE was disclosed; nil if not reported by any source. Drives --recent filtering.
    RebootRequired *bool    // true = this finding's fix is installed but not yet running (pending reboot); false = fix running or n/a; nil = not checked
    FixedKernelABI string   // running-kernel findings only: OVAL ABI threshold (e.g. "0:6.8.0-149") the kernel must reach; never copied into FixedVersion
}

type ScoreResult struct {
    Score      int    // 0-100; absent/invalid if Unavailable
    Level      string  // LOW | MODERATE | HIGH | CRITICAL
    Verdict    string
    Confidence string  // HIGH | MEDIUM | LOW, see docs/scoring.md
    Unavailable bool    // true => Score/Level/Verdict are not meaningful
    Findings   []Finding
}

// Scan as implemented in internal/scanstore stores no Inventory, and the score
// Result it carries has Explain, Components and Actions stripped (those are the
// score fields that hold package names and CVE ids). Feed freshness and coverage
// are not stored separately; they survive only as the Result's derived
// Confidence, Notes and Gaps. NVD findings retain per-finding provenance.
// See §Share card and persistence.
type Scan struct {
    SchemaVersion int    // on-disk format version; Load rejects any other value
    RunAt         string // RFC3339, UTC, stamped by caller
    HFAIVersion   string
    Result        ScoreResult // no Explain/Components/Actions
    Findings      []NVDProvenance
}

type FeedFreshness struct {
    Source    string
    FetchedAt string // RFC3339
    Stale     bool
}

// CoverageGap records a feed that could not be checked for one or more
// packages. For a primary feed (OSV/OVAL) those packages' exposure is
// unassessed — not merely a Finding marked UNKNOWN, since no Finding may
// have been produced at all for CVEs that feed would have surfaced — so the
// gap is blocking and leaves the scan unavailable. For an advisory-only
// source (the opt-in CVE Tracker cross-check) the gap is surfaced for
// transparency but never blocks: Advisory is true.
type CoverageGap struct {
    Source   string // "osv" | "oval" | "cve-tracker" | "inventory"
    Reason   string // e.g. "unavailable, no usable cache"
    Advisory bool   // optional-source gap: visible, but never makes the scan unavailable
}
```

A blocking gap (any primary-feed or inventory gap, `Advisory:false`) sets
`Assessable=false` and renders under **Could not assess**. An advisory-only
gap (`Advisory:true`, currently only the CVE Tracker cross-check) leaves the
score intact and renders under **Data quality** instead; duplicate lines are
collapsed. `HasBlockingGap` is the predicate the engine and scorer share.

### Issue #7 label mapping (AFFECTED/FIXED/NOT_AFFECTED/UNKNOWN)

Issue #7 specifies a coarser four-label vocabulary. It is a *view* over
`ExposureState`, computed by a pure function, never an independent
classification:

| ExposureState | ExposureDetail | Summary label |
|---|---|---|
| `NOT_EXPOSED` | (not-affected / DNE) | `NOT_AFFECTED` |
| `NOT_EXPOSED` | `FIXED_INSTALLED` | `FIXED` |
| `VULNERABLE_FIX_AVAILABLE` | — | `AFFECTED` |
| `VULNERABLE_NO_FIX` | — | `AFFECTED` |
| `VULNERABLE_DEFERRED` | — | `AFFECTED` |
| `IGNORED_NO_FIX` | — | `AFFECTED` |
| `PENDING` | — | `AFFECTED` |
| `UNKNOWN` | — | `UNKNOWN` |

Rule: nothing uncertain or still-vulnerable may ever map to `NOT_AFFECTED`
or `FIXED`. `PENDING`'s exact semantics are unconfirmed against a live
record (`docs/feasibility.md` open question 6) — mapping it to `AFFECTED`
rather than `UNKNOWN` is a deliberate, conservative DECISION ("never map it
to not exposed in the meantime"), to revisit once a live `pending` example
is confirmed.

### Cross-source conflict resolution

When OSV, OVAL and the CVE Tracker disagree on one `(CVE, source package,
installed version)`, `internal/correlate` keeps the most conservative
reading (`conservativeRank`): a clean `NOT_EXPOSED` never overrides a
non-clean reading, and a concrete exposed state outranks `UNKNOWN`. The
disagreement is recorded in the finding's annotations.

One policy exception (maintainer-approved, `docs/handoff.md` §F4): when the
CVE Tracker cross-check is enabled and it reports `ignored` for a
package/CVE that OSV/OVAL only report as `needed`, the tracker's `ignored`
wins, so `IGNORED_NO_FIX` outranks `VULNERABLE_NO_FIX`. Canonical has
decided not to fix the issue, which is more specific than OSV/OVAL's bare
"no fix yet". `IGNORED_NO_FIX` is only ever produced from a `cve-tracker`
advisory, so:

- the cross-check is **opt-in and off by default** (`EnableTrackerCrossCheck`;
  CLI `--tracker-cross-check`), because Canonical states the Ubuntu CVE
  Tracker API is a work in progress, not intended for production/automated
  use (`docs/data-sources.md` §Ubuntu CVE Tracker JSON API) — HFAI uses it
  only as a fail-soft cross-check; and
- with it off, there is no tracker reading in the merge, so an OSV/OVAL
  `needed` resolves to `VULNERABLE_NO_FIX` exactly as before — behaviour is
  unchanged unless the flag is explicitly passed.

When enabled, the cross-check is scoped and fail-soft. It skips kernel
source packages (`correlate.IsKernelSourcePackage`: `linux`,
`linux-signed*`, `linux-meta*`, `linux-hwe-*`, the cloud/hardware flavours;
not `linux-firmware`), which carry thousands of CVEs — one detail request
each — and whose exposure OSV/OVAL already establish. The `cves.json` list
endpoint rejects a page larger than 20 (HTTP 422), so `listPackageCVEs`
paginates at that maximum until a short page. A failure for one package
(transport error, non-2xx including 422, or an unparsable response) records
an advisory-only `CoverageGap{Source: "cve-tracker"}` and falls back to
OSV/OVAL; it never aborts the scan or makes it unavailable.

`ignored` is still never treated as `NOT_EXPOSED`; both `IGNORED_NO_FIX` and
`VULNERABLE_NO_FIX` are AFFECTED and score identically (§Scoring step 2).

### Running kernel is the only scored kernel image

A kernel CVE is only real against a kernel image that can actually boot, and a
host typically keeps several installed at once (the running one, a fallback, the
freshly installed one awaiting a reboot). Scoring every installed image against
its own version double-counts the host's kernel risk: a fallback image left on
disk contributes its own no-fix findings (which duplicate the running image's
rows at a different version) and its own fix-available findings for CVEs the
running kernel has already moved past. On the F7 beta host (running
`6.8.0-151-generic-64k`, with a `6.8.0-147-generic` fallback still installed)
the fallback alone produced thousands of such findings.

So `internal/correlate` scores **only the running kernel image** (maintainer
decision F7). Its exposure findings are produced on the running-kernel path
(the package loop plus `advisoriesForKernelImage` for alias-keyed advisories),
with the existing variant/ABI resolution, source-alias handling
(`linux`/`linux-signed`/`linux-meta` and the hwe/flavor equivalents) and
reboot-required logic unchanged. The running image is identified by its binary
package (`inv.Kernel.RunningBinaryPackage`), not by its `(source, version)`
alone: one source version can build several bootable flavors (e.g. the running
`linux-image-6.8.0-151-generic-64k` alongside `linux-image-6.8.0-151-generic`,
both from `linux-signed` `6.8.0-151.151`), and every installed image binary
other than the running one — including such a same-version sibling flavor — is
recorded as informational only in `Result.NonRunningKernelImages`
(`BinaryPackage`, `SourcePackage`, `SourceVersion`). An informational image
produces no `Finding`, carries no exposure state and no score weight, and is
shown in the terminal output as a short "Other installed kernel images (not
scored)" line. It is **never** written to the share card, which carries no host
inventory data at all.

This stays **fail-closed** (§UNKNOWN and error handling): if the running kernel
cannot be resolved to a scorable image — its source package/version is missing,
neither the uname nor that version yields a parseable ABI, or the running
binary does not match an installed image at that source package and version —
the running kernel still emits its single
`UNKNOWN` finding so its risk stays visible, and the installed images (none of
which can be confirmed as the running one) remain informational rather than
being scored against a guess. Dropping the non-running images is a transparency
choice, never a risk reduction: the running kernel's own exposure is always
either scored or `UNKNOWN`.

## Offline cache: refresh and staleness

- **Location**: `$XDG_CACHE_HOME/hfai` (falls back to `~/.cache/hfai`). One
  subdirectory per source (`osv/`, `oval/`, `cve-tracker/`, `kev/`, `nvd/`).
  NVD uses immutable `gen-<id>/` generations selected by the regular-file
  `nvd/current`; a scan pins that path for the whole enrich. The previous
  generation is retained; GC and `hfai clean` take a flock on `nvd.lock`
  (beside `nvd/`). If `clean` cannot obtain the exclusive lock it exits
  with an error even when `--yes` is passed. If a scan cannot take the
  shared lock it still enriches and records an advisory coverage gap.
- **Freshness metadata**: alongside each cached blob, a sidecar file
  records fetch time, the source URL, `ETag`/`Last-Modified` if the server
  sent one, and a schema/format version so a future HFAI version can
  detect an incompatible cache and re-fetch rather than mis-parse it.
- **Conditional requests**: bulk sources (OSV tarball, OVAL) are refreshed
  with `If-None-Match`/`If-Modified-Since`; a `304` keeps the existing
  cache and only updates the fetch timestamp. On load the existing blob is
  checked cheaply (meta, schema, checksum); its full `Validate` parse is
  deferred until the blob is actually served — on a `304`, or when the
  refresh fails and the cache is served as-is — so a successful refresh
  (`200`) never parses the superseded blob. A feed is parsed once per scan
  on the normal paths; otherwise each candidate (new download, cached blob,
  last-known-good blob) is validated in turn, one at a time, until one passes.
- **Timeouts**: per-request timeouts must be generous — `docs/data-sources.md`
  observed individual CVE Tracker requests taking 20–60s. Proposed
  target (not measured): 90s per request, 3 retries with backoff, an
  overall per-source budget, and a wall-clock budget for the whole scan
  so one slow source can't hang the CLI indefinitely.
- **Corruption recovery**: a cached blob that fails checksum/parse
  validation is deleted and re-fetched; if re-fetch also fails, HFAI falls
  back to the last-known-good blob if one still exists (flagged stale) and
  otherwise treats that source as unavailable for this run. Because the
  existing blob's full parse is deferred to the moment it is served, a blob
  that passes its checksum but fails to parse is caught on the path that
  would serve it (a `304`, or a cache-fallback after a failed refresh):
  it is removed and HFAI falls back to the last-known-good copy or reports
  the source unavailable — never serving unvalidated data.
- **Stale or offline**: a scan **always proceeds** using whatever cache is
  available. Staleness is never silent: every rendered output surfaces a
  freshness flag per source (`docs/scoring.md` §Freshness). Proposed
  staleness thresholds (targets, not measured — `docs/feasibility.md` open
  question 5 on rate limits/lag applies here): "fresh" under 48h, "stale"
  up to 14 days (confidence degrades, scan still runs), beyond that or with
  no cache at all for a required source, that source is UNAVAILABLE for
  this run (see below).

## UNKNOWN and error handling

- **Fail closed**: any state HFAI cannot positively resolve — an
  unparsable version, an unrecognized status string, a feed source that is
  unavailable with no usable cache, a kernel that can't be resolved to an
  installed package — becomes `ExposureState.Unknown`, never `NotExposed`.
- **Partial results (enrichment sources)**: if an *enrichment* source
  (CISA KEV, NVD, CVE Tracker cross-check, Launchpad) is unavailable, only
  the findings that depended solely on it become `UNKNOWN`; the rest of
  the scan still completes and is still scored (see `docs/scoring.md` for
  how `UNKNOWN` contributes). HFAI never aborts a whole scan because one
  enrichment source is down.
- **Primary-feed coverage gaps never score clean.** OSV and OVAL are what
  establish a package's exposure in the first place — if either is
  unavailable (beyond the staleness window above, with no usable cache)
  for any resolved package, there is no `Finding` to mark `UNKNOWN`,
  because correlation never learned which CVEs that package might be
  exposed to. This gap is recorded explicitly as a `CoverageGap`
  (`Scan.Coverage`, see §Shared types) rather than silently scoring only
  the subset of packages the primary feeds did cover. Any scan with a
  non-empty `Coverage` sets `ScoreResult.Unavailable = true`: the result is
  reported as degraded/unavailable, never a clean numeric score computed
  from an incomplete picture, however low that partial score would read.
- **Total failure**: if system detection fails (no readable `dpkg`
  database) or *no* feed source is available and there is no usable cache
  for any required source, HFAI cannot produce findings at all. This is
  reported as `ScoreResult.Unavailable = true` with its own "could not
  assess" verdict (`docs/scoring.md`) — never a numeric score of `0`,
  which would read as "clean".
- **Exit codes** (proposed, to confirm in Issue #4):

  | Code | Meaning |
  |---|---|
  | 0 | Scan completed and produced a score (any level, including CRITICAL — a bad result is not a program error) |
  | 1 | Usage error (bad flags/arguments) |
  | 2 | System/inventory detection failed (can't read dpkg state) |
  | 3 | Assessment unavailable (no feed source and no usable cache) |
  | 4 | Unexpected internal error |

  These are implemented as-is by `hfai scan` and `hfai share` (#9, #10).
  `hfai share` exits 4 on a card-build or write error and, like `scan`,
  exits 3 when the assessment is unavailable (the card is still written).

## Share card and persistence (#10)

Implemented in `internal/scanstore` and `cmd/hfai`.

- **Store.** The most recent scan is written to `$XDG_STATE_HOME/hfai/scan.json`
  (falling back to `~/.local/state/hfai`): a 0700 directory with a single 0600
  file, written atomically (temp file + rename), schema-versioned, capped at
  8 MiB on both read and write. The record contains no `Inventory`;
  `Result.Explain`/`Components`/`Actions` are stripped before writing.
  NVD-enriched findings separately retain their CVE, source package, installed
  version and CVSS provenance.
- **Directory and file safety.** `Save` never follows a symlink in place of the
  state directory and tightens a too-wide directory back to 0700. `Load` rejects
  a symlink or non-regular file (FIFO, device, directory) in place of the scan
  without opening it, and validates the parsed record before returning it;
  anything else is reported corrupt so share re-scans. Validation rejects
  trailing data after the JSON value, any field the schema always emits that is
  absent or null (top level `schema_version`, `run_at`, `hfai_version`,
  `result`; in `result` `score`, `verdict`, `confidence`, `unavailable`,
  `resolved`, `checked`, `counts`; in `counts` `critical`, `high`, `medium` —
  `level` stays optional only when `unavailable` is true), and a record that is
  present but out of range (RunAt is RFC3339; level/score/confidence/counts are
  in range; version is non-empty). Requiring the fields stops a truncated or
  hand-edited file from reading as zero values and rendering a zero-risk card.
- **Overwrite safety.** `hfai share -o PATH` refuses (exit 4, message starting
  `share:`) to write over a directory, a symlink, any non-regular file, the
  saved scan (by same-file identity or cleaned absolute path), or an existing
  regular file that is not a PNG (8-byte signature). Overwriting a previous card
  (a PNG) is allowed.
- **Staleness.** Feed freshness is not re-evaluated at share time: the card
  shows the scan's date and the confidence as of that scan. A stored scan dated
  more than 5 minutes in the future is treated as corrupt and re-scanned; one
  older than 24h still renders, with a staleness warning on stderr. `--rescan`
  never reads the store, so a broken state directory cannot block a fresh scan.

## Performance targets

**Targets only — nothing below has been benchmarked.**

| Scenario | Target |
|---|---|
| Warm cache (fresh), terminal scan | under 5s |
| Cold cache, first run (full OSV tarball ~60MB + OVAL ~12MB compressed per `docs/data-sources.md`) | under 2 minutes |
| `hfai share` from an existing persisted `Scan` | under 1s (no network) |
| Peak memory while parsing OVAL | stream-parse; avoid holding the ~265MB decompressed XML in memory at once |
| Peak RSS for a full scan on a real host | under 1 GB (was ~1.8 GB), so a 2 GB host does not OOM (Issue #33) |

### OSV advisory filtering (Issue #33)

The OSV bulk export carries an advisory for every source package on the
release — on noble that is ~750k advisories for ~2,800 source packages, ~13 GB
of decompressed JSON — but a host installs only a few hundred source packages.
Retaining the whole set put live heap around 475 MB and pushed peak RSS to
~1.8 GB, which OOM-killed a scan on a 2 GB arm64 host.

`internal/feeds` therefore scopes the retained OSV advisories to the inventory
during the streaming parse. `BuildFeedSet` passes a `keep` predicate built from
`correlate.WantedAdvisoryKeys(inv)` into `FetchOSVReportFiltered` /
`ParseOSVAllReportFiltered`; the predicate admits exactly the keys `Correlate`
can look up in `FeedSet.Advisories` — every installed source and binary package,
plus the kernel source aliases (`linux` / `linux-signed` / `linux-meta` and the
hwe/flavor equivalents) of each installed kernel image and the running kernel's
variant. An advisory for any other source package is one the engine would never
read, so dropping it before it is stored cannot change a finding; a scan's
findings, counts and score are identical to retaining everything. With no
inventory supplied (`keep == nil`) every advisory is retained, so tests and
other callers are unaffected.

**Coverage gaps are unchanged by filtering.** Every record is still decoded and
run through the full parse, so malformed-record and contradictory-identifier
`CoverageGap`s are recorded exactly as before — a fail-closed primary-feed gap
still blocks the scan whether or not its package is installed. The `keep`
predicate governs only which parsed advisories are *stored*, never which gaps
are reported.

The validate hook the cache runs on an OSV read fully parses the whole stream
(`parseOSVForValidation`) so a download corrupt or truncated *anywhere* — not
only before its first advisory — is rejected before the cache promotes it over a
good blob. On the normal paths the cache runs that hook once per `Fetch`: it loads the
existing blob with the cheap checks only (meta, schema, checksum) and defers the
parse until a blob is actually served, so a successful refresh (`200`) parses
only the new body and a `304` or a network-failure fallback parses only the
blob it returns; when a candidate fails validation (a rejected download, or a
cached blob that passes its checksum but not the parse) it is discarded and the
next one (cached, then last-known-good) is parsed, one at a time. That single validated result is captured and reused by the fetch
whenever the bytes the cache returns are the ones just validated (the 304,
fresh-download and cache/last-known-good fallback paths all qualify); only a
mismatch triggers a defensive re-parse, and the validate hook drops any
previously captured result before parsing so two parse results never coexist.
Memory still stays bounded because the validate parse threads the same `keep`
predicate, retaining only advisories for installed packages while judging
usability on whether the archive carried any advisory at all. OVAL's validate
hook (`parseOVALForValidation`) works the same way. On the F7 beta inventory the
filtered parse took peak RSS from ~1.8 GB to ~0.56 GB (live heap ~475 MB →
~215 MB) with byte-identical findings; deferring the existing blob's parse keeps
the refresh (`200`) path from briefly holding two archives' parse results at
once.

An earlier revision used a cheap streaming check that returned after the first
usable record; because it stopped early it accepted downloads whose tails were
corrupt, letting the cache store them over a good blob (and, on repeated corrupt
downloads, displace the last-known-good copy) — the whole-stream validation
above closes that gap.

## Security and privacy

- **No host data leaves the machine, with one opt-in exception.** HFAI
  makes outbound HTTP requests only to the public feed endpoints listed in
  `docs/data-sources.md` (OSV/OVAL/CVE Tracker/Launchpad/KEV/NVD). A
  `hfai scan` fetches the OSV, OVAL and CISA KEV bulk feeds and enriches
  CVSS severity from the **local** NVD database if present; it never
  contacts `nvd.nist.gov`. The NVD yearly feeds are downloaded only by the
  explicit `hfai update` command (the sole NVD talker), and `hfai clean`
  frees that local database. No command sends the local package list,
  hostname, or other host-identifying data. When the CLI
  `--tracker-cross-check` flag is on, HFAI also queries the Ubuntu CVE
  Tracker with the source package names that a primary feed already
  reported as `needed` (query parameter `package=`). It still does not
  send hostname, IP addresses, package versions, or the full inventory.
  The flag is off by default.
- **`hfai share` PNG allow-list.** The rendered PNG may contain only:
  - the numeric score and level (e.g. "62 / 100, HIGH"),
  - the verdict line,
  - aggregate counts of findings by Canonical priority (critical, high,
    medium),
  - the HFAI version and a generation timestamp,
  - the confidence/freshness flag,
  - an "Example data" marker (fixtures only) and the project URL.

  It must **never** contain hostnames, IP/MAC addresses, usernames, file
  paths, the kernel version string, the operating system, distribution or
  release version (the card is meant for public sharing, so even a
  non-identifying OS version is left off), installed package names or
  versions, or any other host inventory data. Issue #10's acceptance criteria must
  include a test asserting the renderer output contains none of these.
- **`hfai share` writes only the PNG.** From a stored scan, the only file
  `hfai share` writes is the card at the `-o`/`--output` path (default
  `./hfai-card.png`). Replacing an existing PNG at that path is **intended**:
  regenerating a card overwrites the previous card. A non-PNG file, a
  non-regular file (directory, symlink, FIFO, device) or the saved scan at that
  path is refused (exit 4) rather than overwritten — see §Share card and
  persistence. When `hfai share` has to scan instead (no stored scan,
  `--rescan`, or a corrupt store) it runs the same pipeline as `hfai scan`,
  which keeps its feed cache under the XDG cache dir (§Offline cache: refresh
  and staleness) and persists the scan it produced. Those cache and state
  writes are existing `scan` behaviour, not a `share`-specific side effect.

## Packaging: GoReleaser + nfpm

- GoReleaser builds `linux/amd64` and `linux/arm64` from `cmd/hfai`,
  versioned from git tags (`vX.Y.Z`).
- An `nfpm` config packages each binary as a `.deb` (Issue #12), producing
  `hfai_<version>_amd64.deb` and `hfai_<version>_arm64.deb`, matching the
  install flow already previewed in `README.md`.
- Release artifacts are checksummed (`sha256sum.txt`) — required for
  v0.1.0. Whether those checksums are also signed is an open question for
  the repo owner (jotadcc) to decide, not committed here (see
  `docs/backlog.md` #12).

## Open questions carried forward from `docs/feasibility.md`

These are not resolved here; implementation issues should re-visit them:

1. ESM-only detection reliability for brand-new CVEs with no OSV record yet (#6/#7).
2. End-to-end kernel-flavor resolution (`uname -r` → source package) on a
   real non-generic-flavor host (#5/#7).
3. Exact licensing terms of `ubuntu.com` JSON content (affects attribution
   text, not code) (#13).
4. Whether Canonical's status taxonomy has values beyond the seven
   confirmed in Stage 0 (#6/#7).
5. Rate-limit/backoff behavior of `ubuntu.com/security/*.json` under
   sustained polling — informs the cache timeout/retry constants above (#6).
6. Exact semantics of the `pending` status relative to `needed`/`deferred` (#7).

After correlation and before scoring, eligible findings are enriched from the
**local** NVD database, one year at a time, with no NVD network I/O: scan reads
the compact per-year index (rebuilding it from the validated `.gz` if needed) and
applies the modified/recent overlay. The database is populated and refreshed by
the separate `hfai update` command (`internal/feeds/nvd_update.go`); `hfai clean`
removes it. When no local base exists, scan leaves NVD-only findings at the
uncertainty floor and records an advisory coverage notice — and, when stdin and
stderr are terminals and the mode is not `--json`, first offers to run `update`
(`hfai scan --update` runs it without asking). `--no-nvd` skips this step
entirely. A stale or missing base is advisory only and never blocks the scan.
