# Multi-distro support: Ubuntu 24.04+ and Debian 11+

Status: proposed (2026-11-27). Target: before v0.1.0.
Tracking: Ubuntu generic and Debian issues on the HFAI Roadmap board.

All feed facts below were checked with live `curl` calls on **2026-11-27**
(labels as in `docs/data-sources.md`: **VERIFIED** = observed in a tool call
that day; **DOCUMENTED** = from the publisher's own announcement).

## Goals and non-goals

Goals:

- Scan any Ubuntu release from 24.04 onwards for which Canonical still
  publishes usable OSV + OVAL data, with the existing Ubuntu semantics
  unchanged (same states, weights and score for a 24.04 host).
- Scan Debian 11 (bullseye), 12 (bookworm) and 13 (trixie) on amd64/arm64.
- Keep every existing rule: read-only on the scanned host, fail closed
  (anything HFAI cannot positively resolve is `UNKNOWN` or a coverage gap,
  never `NOT_EXPOSED`), clean output, and a share card with no system data.

Non-goals (v0.1.0): derivatives (Mint, Pop!_OS, Kali, Raspberry Pi OS,
Ubuntu Core), Debian testing/sid, other architectures, third-party paid feeds.

## 1. Detection (`/etc/os-release`)

`system.ParseOSRelease` already parses `ID`, `VERSION_ID` and
`VERSION_CODENAME` without executing the file. Detection becomes a lookup in a
static release registry keyed on `(ID, VERSION_ID)`:

- `ID` must be exactly `ubuntu` or `debian`. `ID_LIKE` is **ignored**: a
  derivative ships its own packages and versions, so matching it against the
  parent's feeds would produce wrong verdicts. Derivatives get the existing
  "unsupported distribution" error.
- `VERSION_ID` and `VERSION_CODENAME` must both be present and must agree
  with the registry entry (e.g. `ubuntu`/`26.04`/`resolute`). A mismatch is an
  unsupported-release error, not a guess. Debian testing/sid have no
  `VERSION_ID` and are rejected.
- Debian point releases do not change `VERSION_ID` (`12`, not `12.8`), so the
  registry key is the major number.
- The architecture check (`amd64`/`arm64`) is unchanged.

The error text changes from "only Ubuntu 24.04 LTS is supported" to a list
generated from the registry, so it can never drift from the code.

## 2. Release registry

A new package `internal/distro` holds one static table. Nothing is inferred
at runtime from a version number: a release is supported only after its feeds
have been verified and a fixture test exists.

| ID | VERSION_ID | Codename | Feed family | Lifecycle (DOCUMENTED) | Data observed 2026-11-27 (VERIFIED) | v0.1.0 |
|---|---|---|---|---|---|---|
| ubuntu | 24.04 | noble | Canonical | LTS, standard support to 2029 | OSV `Ubuntu:24.04:LTS` 562,919 package entries + `Ubuntu:Pro:24.04:LTS` 5,352; OVAL updated 2026-11-26 | supported (today) |
| ubuntu | 24.10 | oracular | Canonical | EOL 2025-07-10 | OSV pruned to 207 entries; OVAL frozen 2026-04-22 | **rejected: end of life, no usable data** |
| ubuntu | 25.04 | plucky | Canonical | EOL 2026-01 | OSV pruned to 295 entries; OVAL frozen 2025-11-27 | **rejected: end of life, no usable data** |
| ubuntu | 25.10 | questing | Canonical | EOL 2026-07-09 | OSV `Ubuntu:25.10` 40,623 entries; OVAL still regenerated (2026-11-26) | supported **with end-of-life coverage gap** |
| ubuntu | 26.04 | resolute | Canonical | LTS, released 2026-04-23 | OSV `Ubuntu:26.04:LTS` 114,299 + `Ubuntu:Pro:26.04:LTS` 2,022; OVAL 2026-11-26 | supported |
| ubuntu | 26.10 | stonking | Canonical | released 2026-10-15, EOL 2027-07 | OSV `Ubuntu:26.10` 23,937; OVAL 2026-11-26 | supported |
| debian | 11 | bullseye | Debian | LTS ended 2026-08-31 (Debian news 20260831); Freexian ELTS to 2031 | Tracker JSON: **no bullseye rows**; OSV `Debian:11` 3,132 entries (886 DLA, 706 DSA, 1,372 DEBIAN-CVE; last DLA 2026-08-31); OVAL 4,567 defs, DSA only, no DLA | supported **with end-of-life coverage gap** (see §6) |
| debian | 12 | bookworm | Debian | oldstable, LTS to 2028-06-30 | Tracker JSON rows 74,289; OSV `Debian:12` 64,963; OVAL 64,229 defs | supported |
| debian | 13 | trixie | Debian | stable | Tracker JSON rows 70,284; OSV `Debian:13` 64,347; OVAL 63,841 defs | supported |

Each entry carries: ID, VERSION_ID, codename, feed family, the exact OSV
ecosystem strings, the OVAL URL, the end-of-standard-support date (or none)
and a flag for the "end of life" coverage gap. Adding a future release
(e.g. 27.04) is a registry row plus a fixture, reviewed like any other change.

Ecosystem strings are matched **exactly** per release. Observed oddities that
must not be matched loosely: `Ubuntu:26.04` (6 entries) next to
`Ubuntu:26.04:LTS`; interim releases have no `:LTS` suffix
(`Ubuntu:25.10`, `Ubuntu:26.10`); Pro, FIPS, Realtime and BlueField streams
(`Ubuntu:Pro:FIPS-updates:24.04:LTS`, `distro=realtime/noble`, ...) are out of
scope exactly as today. A non-matching Ubuntu ecosystem keeps today's
`other ubuntu ecosystem` skip counter.

## 3. Feed provider interface

Today `feeds.BuildFeedSet` hard-wires Canonical. The change introduces a
per-family provider behind the existing `correlate.FeedSet` contract, so the
correlation engine and the scorer keep consuming one normalized shape:

```go
// internal/feeds
type Provider interface {
    // Family is "ubuntu" or "debian"; used in coverage gaps and freshness.
    Family() string
    // Build fills the primary-feed part of a FeedSet (Advisories, OVALModel,
    // OSV/OVAL SourceStatus, Coverage, Freshness) for one registry release.
    Build(ctx context.Context, c *Client, rel distro.Release, opts BuildOptions) (correlate.FeedSet, error)
}
```

- `ubuntuProvider` wraps today's code path unchanged except that the codename
  and ecosystem strings come from `rel` instead of the `"noble"` /
  `"Ubuntu:24.04:LTS"` literals.
- `debianProvider` is new (§4).
- Enrichment stays shared and family-independent: CISA KEV and NVD (keyed on
  CVE ID). The Canonical-only steps (CVE Tracker cross-check, Launchpad
  remediation evidence) are skipped for Debian; Debian remediation evidence
  comes from the tracker's `repositories` map (§5).
- `BuildOptions.Codename` is replaced by `BuildOptions.Release distro.Release`.

### Coordination with F8 (#33, OSV memory)

F8 (`perf/osv-memory`) is rewriting how the OSV archive is read
(streaming filter on the installed source packages, single parse on first
download). To avoid conflicting edits:

- The Ubuntu generic PR touches `internal/feeds/osv.go` **only after F8 is in
  main**, and then only to replace the two release literals with a lookup in
  the registry. Everything else (registry, detection, OVAL URL, provider
  shell, tests) does not depend on F8.
- The Debian provider reuses whatever "wanted source packages" predicate F8
  adds to `BuildOptions`, and applies it while streaming the Debian OSV zip and
  the tracker JSON, so Debian never retains advisories for packages that are
  not installed. Target memory budget for a Debian scan: below the post-F8
  Ubuntu peak.

## 4. Debian feeds (VERIFIED URLs and formats)

| Feed | URL | Size (compressed) | Role |
|---|---|---|---|
| Debian Security Tracker JSON | `https://security-tracker.debian.org/tracker/data/json` | 93 MB, plain JSON | **primary**, status of record |
| Debian OSV (all ecosystems `Debian:*`) | `https://storage.googleapis.com/osv-vulnerabilities/Debian/all.zip` | 85 MB zip, 290 MB, 76,832 records | **primary**, ranges and DSA/DLA ids |
| Debian OVAL | `https://www.debian.org/security/oval/oval-definitions-<codename>.xml.bz2` | 0.4 MB (bullseye), 10 MB (bookworm/trixie) | **not used** (see below) |

Notes:

- Tracker JSON shape: `{source_package: {CVE: {description, scope, debianbug,
  releases: {codename: {status, repositories: {suite: version},
  fixed_version?, urgency, nodsa?, nodsa_reason?}}}}}`. Observed values for
  the supported codenames: `status` ∈ {`resolved`, `open`, `undetermined`};
  `urgency` ∈ {`not yet assigned`, `unimportant`, `low`, `medium`, `high`,
  `end-of-life`}; `nodsa_reason` ∈ {`postponed`, `ignored`, `""`}.
  "Not affected" is encoded as `status: resolved, fixed_version: "0"`
  (10,093 bookworm rows).
- The per-release mirrors `.../osv-vulnerabilities/Debian:11/all.zip`
  (and `:12`, `:13`) are **stale** (last modified 2024-10-04) and must not be
  used. Only `Debian/all.zip` is current (updated 2026-11-27).
- Debian OSV `DEBIAN-CVE-*` records carry `ecosystem_specific.urgency` and a
  `distro=<codename>` purl; DSA/DLA records carry the advisory id and fixed
  version. Ecosystems are `Debian:<major>`.
- Debian OVAL is generated from the same tracker data for bookworm/trixie
  (CVE-titled definitions) and carries **only DSAs, no DLAs** for bullseye, so
  it adds no independent evidence and would cost a second XML evaluator
  variant. It is documented and skipped; the two primaries are the tracker
  and OSV. Disagreement between them is handled like OSV vs OVAL today:
  the more exposed reading wins and the difference is annotated.
- The tracker JSON is a single large document; it is fetched through the
  existing cache with validation, parsed with a streaming decoder, and only
  rows for the detected codename and wanted source packages are kept.

## 5. State mapping

Ubuntu mapping is untouched. Debian tracker rows are normalized into the
**existing** status vocabulary consumed by `correlate.classify`, so no new
exposure state is added:

| Debian tracker row (for the host codename) | Normalized status | ExposureState | Score weight |
|---|---|---|---|
| `resolved`, `fixed_version` = `"0"` | `not-affected` | `NOT_EXPOSED` (`NOT_AFFECTED`) | 0 |
| `resolved`, `fixed_version` = V | `released` V | `VULNERABLE_FIX_AVAILABLE` if installed < V, else `NOT_EXPOSED` (`FIXED_INSTALLED`) | as Ubuntu |
| `resolved`, no/unparsable `fixed_version` | `released` "" | `UNKNOWN` (fail closed) | uncertainty floor |
| `open`, no `nodsa_reason` | `needed` | `VULNERABLE_NO_FIX` | as Ubuntu |
| `open`, `nodsa_reason: postponed` | `deferred` | `VULNERABLE_DEFERRED` | as Ubuntu |
| `open`, `nodsa_reason: ignored` | `ignored` | `IGNORED_NO_FIX` | ×0.25, KEV floor applies |
| `undetermined` | `needs-triage` | `UNKNOWN` | uncertainty floor |
| any status, `urgency: end-of-life` (package out of security support) | `ignored` + annotation `debian: package out of security support` | `IGNORED_NO_FIX` | ×0.25, KEV floor applies |
| any status / urgency not listed here | unrecognized | `UNKNOWN` | uncertainty floor |
| CVE absent for an installed package | (no advisory) | no finding | 0 |

Severity: Debian `urgency` maps to `Finding.Priority` as `high`→`high`,
`medium`→`medium`, `low`→`low`. Debian has no `critical`. `not yet assigned`
maps to `""`, so the existing NVD CVSS fallback and uncertainty floor apply
exactly as for an Ubuntu CVE without a Canonical priority. A trailing `*`
(urgency inferred from the bug) is stripped.

**`unimportant` (decision, documented here):** Debian uses it for issues the
security team considers not worth fixing in stable (e.g. only exploitable in
non-default builds). It is mapped to **informational, zero weight**: the
finding keeps its real exposure state (so it is visible and never reads as
"fixed"), gets `ExposureDetail`/annotation `debian: unimportant`, and the
scorer skips it (no rank slot, no tail points, not counted toward the level).
It is listed in the report under an "informational" count, like the
non-running kernel images of F7. This rule is keyed on Debian findings only,
so no Ubuntu finding can change weight. A KEV-listed CVE is never
informational: KEV overrides `unimportant` and the normal KEV floor applies.

**Remediation (Debian):** `AVAILABLE_APT` when a fixed version is published
in the host's suite or `<codename>-security` per the tracker `repositories`
map and is newer than the installed version; `NO_VERIFIED_PATH` when the
fixed version only exists in a later release; `UNKNOWN` when the tracker
row could not be read. `REQUIRES_PRO` is never used for Debian.

**OSV records:** a Debian OSV range with a `fixed` event is `released`;
without one it is `needed`. DSA/DLA ids are kept as annotations so the report
can cite them (e.g. `DLA-4250-1`).

## 6. End-of-life releases

- Ubuntu 24.10 and 25.04 are rejected with a clear message: Canonical has
  pruned their OSV data (207 and 295 entries left), so a scan would be
  silently empty.
- Ubuntu 25.10 and Debian 11 still have data, but it no longer receives
  fixes. A scan runs and always records the coverage gap
  `release reached end of standard security support on <date>; newer CVEs are
  not assessed`, so the result can never read as clean.
- Debian 11 specifically: Debian's tracker JSON has dropped bullseye, so the
  only Debian-published data are the OSV `Debian:11` records (DSA, DLA up to
  `2026-08-31`, DEBIAN-CVE). Statuses for bullseye come from those ranges
  only. Freexian's ELTS tracker (`https://deb.freexian.com/extended-lts/tracker/data/json`,
  VERIFIED reachable, 142 MB, has bullseye rows) is a third-party source
  whose fixes need a paid subscription. **Open question for the maintainer**:
  whether HFAI may read it (opt-in flag, remediation `REQUIRES_ELTS`).
  Default in this design: not used.

## 7. Kernel handling

Running-kernel logic (F7) is Ubuntu-specific today (ABI-style
`6.8.0-151-generic`, OVAL ABI thresholds, `linux-*` source aliases). For
Ubuntu releases other than 24.04, the alias table comes from the registry
(each release lists its kernel source packages, verified against that
release's OVAL). For Debian the running kernel maps to the `linux` source
package via the installed `linux-image-<uname -r>` binary; there is no ABI
threshold, so the comparison is the plain source version. Anything that
cannot be resolved becomes an `UNKNOWN` kernel finding, as today.

## 8. Share card

The card regex already blocks `ubuntu|debian|noble|jammy|focal|bookworm|bullseye`.
It is extended to every registry codename (`trixie`, `resolute`, `questing`,
`stonking`, ...) and generated from the registry, with a test that every
registry ID and codename is rejected by the privacy check.

## 9. Test coverage

- `internal/distro`: table tests for every registry row (supported, EOL with
  gap, rejected), mismatched codename/version, derivatives (`ID=linuxmint`,
  `ID_LIKE=ubuntu`), Debian testing/sid without `VERSION_ID`.
- os-release fixtures copied verbatim from each real release image.
- Feed fixtures: small real excerpts (a few records each) cut from the live
  feeds on 2026-11-27 with a reproducible `hack/` script, stored under
  `testdata/<family>/<codename>/`, never full feeds.
  - Ubuntu: one OSV record + one OVAL definition per release, including the
    `Ubuntu:26.04` vs `Ubuntu:26.04:LTS` oddity and a Pro entry.
  - Debian: tracker JSON rows covering every row of the §5 table, one DSA,
    one DLA (bullseye) and one DEBIAN-CVE OSV record.
- Mapping tests: one test per §5 row, plus "unknown status/urgency → UNKNOWN".
- Scoring: a 24.04 golden scan (existing `findings-before.json` style)
  must be byte-identical before and after; `unimportant` findings carry zero
  weight; KEV overrides `unimportant`.
- Memory: the replay harness from F8 run on a Debian 12 inventory.
- Real-host validation: rootfs images per release (linuxcontainers.org
  images or `debootstrap`) scanned in a chroot on the build box; results
  recorded in `docs/beta/`.

## 10. Delivery plan

1. This document.
2. PR "Ubuntu generic 24.04+": registry, detection, provider shell,
   OVAL/tracker/Launchpad parameterized by release, card regex, tests. The
   `osv.go` literal swap lands after F8 merges.
3. PR "Debian 11/12/13": debian provider, tracker JSON + OSV parsers,
   mapping, scorer informational rule, remediation, tests.
4. Validation report per release in `docs/beta/`.
