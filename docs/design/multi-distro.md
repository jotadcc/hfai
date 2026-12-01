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
| ubuntu | 25.10 | questing | Canonical | EOL 2026-07-09 | OSV `Ubuntu:25.10` 40,623 entries; OVAL still regenerated (2026-11-26) | supported, **end-of-life: MODERATE floor + notice** |
| ubuntu | 26.04 | resolute | Canonical | LTS, released 2026-04-23 | OSV `Ubuntu:26.04:LTS` 114,299 + `Ubuntu:Pro:26.04:LTS` 2,022; OVAL 2026-11-26 | supported |
| ubuntu | 26.10 | stonking | Canonical | released 2026-10-15, EOL 2027-07 | OSV `Ubuntu:26.10` 23,937; OVAL 2026-11-26 | supported |
| debian | 11 | bullseye | Debian | LTS ended 2026-08-31 (Debian news 20260831); Freexian ELTS to 2031 | Tracker JSON: **no bullseye rows**; OSV `Debian:11` 3,132 entries (886 DLA, 706 DSA, 1,372 DEBIAN-CVE; last DLA 2026-08-31); OVAL 4,567 defs, DSA only, no DLA | supported, **end-of-life: MODERATE floor + notice** (see §6) |
| debian | 12 | bookworm | Debian | oldstable, LTS to 2028-06-30 | Tracker JSON rows 74,271; OSV `Debian:12` 64,963; OVAL 64,229 defs | supported |
| debian | 13 | trixie | Debian | stable | Tracker JSON rows 70,260; OSV `Debian:13` 64,347; OVAL 63,841 defs | supported |

Each entry carries: ID, VERSION_ID, codename, feed family, the exact OSV
ecosystem strings, the OVAL URL, the end-of-standard-support date (or none)
and the end-of-life flag that triggers §6. Adding a future release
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

### Primary sources and `Assessable` per family

Today the engine reads `FeedSet.OSV` and `FeedSet.OVAL` as the two primary
sources: either one unavailable is a coverage gap, both unavailable makes the
scan not assessable. That rule is generalized, not bypassed:

- `FeedSet` gets a `Primary []PrimarySource` list (`{Name, Status}`), filled
  by the provider. Ubuntu fills `osv` and `oval` exactly as today (the existing
  fields stay as the Ubuntu view, so Ubuntu behaviour is identical).
- Debian 12/13 fill `debian-tracker` and `debian-osv`. Debian 11 fills only
  `debian-osv`; its end-of-life state is handled by §6 (score floor and notice), not as a coverage gap.
- The existing rule is kept verbatim and generalized: today
  `Assessable = OSV.Available && OVAL.Available && len(Coverage) == 0`
  (`internal/correlate/engine.go`). It becomes "every listed primary is
  available and there is no coverage gap", which is identical for Ubuntu.
  Any listed primary unavailable (fetch error with no usable cache, malformed
  document, schema mismatch) is a `CoverageGap`, so a partial outage is not
  assessable, exactly as today. A source document
  that has no row at all for the detected release (e.g. the tracker JSON
  without `bookworm`) is a malformed/unavailable primary, not "no CVEs".
- Each outage and partial-feed case gets a test per family.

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
  (10,093 bookworm rows, all `resolved`). VERIFIED against the tracker web
  page for CVE-2026-95692: bookworm has `fixed_version: "0"` in the JSON and
  shows `(not affected)` / `<not-affected>` in the HTML note.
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
- Memory: the tracker JSON (93 MB) is parsed with a token-streaming
  `json.Decoder` straight from the cache file, keeping only rows for the
  detected codename and the wanted source packages. The OSV zip is read from
  the cache file through `zip.NewReader` on an `os.File` (`io.ReaderAt`), never
  loaded whole into memory, and records are skipped by package name before a
  full decode. First download is validated and parsed in one pass (same
  approach as F8). **Acceptance budget:** peak RSS of a Debian 12 scan below
  512 MB, cold cache and warm cache, measured with `/usr/bin/time -v` on the
  validation rootfs (§9).

## 5. State mapping

Ubuntu mapping is untouched. Debian evidence is normalized into the
**existing** status vocabulary consumed by `correlate.classify`, so no new
exposure state is added.

### 5.1 Field validation first

Every tracker row is validated before mapping: `status` must be one of
`resolved`/`open`/`undetermined`, `urgency` (after stripping a trailing `*`)
one of the observed values, `nodsa_reason` one of `postponed`/`ignored`/empty,
and `fixed_version` (when present) `"0"` or a parsable Debian version. Any
other value makes the row `UNKNOWN` (uncertainty floor) with the raw value in
the reason. No field can mask another invalid field.

### 5.2 Tracker rows (precedence top to bottom)

| Debian tracker row (host codename) | Normalized status | ExposureState |
|---|---|---|
| invalid per 5.1 | unrecognized | `UNKNOWN` |
| `resolved`, `fixed_version` = `"0"` | `not-affected` | `NOT_EXPOSED` (`NOT_AFFECTED`), unless other evidence says exposed (5.4) |
| `resolved`, `fixed_version` = V | `released` V | `VULNERABLE_FIX_AVAILABLE` if installed < V, else `NOT_EXPOSED` (`FIXED_INSTALLED`) |
| `resolved`, no `fixed_version` | `released` "" | `UNKNOWN` |
| `open`, `nodsa_reason: postponed` | `deferred` | `VULNERABLE_DEFERRED` |
| `open`, `nodsa_reason: ignored` | `ignored` | `IGNORED_NO_FIX` (×0.25, KEV floor) |
| `open`, `urgency: end-of-life` | `ignored` | `IGNORED_NO_FIX` |
| `open`, otherwise | `needed` | `VULNERABLE_NO_FIX` |
| `undetermined` | `needs-triage` | `UNKNOWN` |
| package+CVE present in the tracker, but no row for the host codename | (missing row) | `UNKNOWN`, reason `no tracker row for <codename>` |
| package or CVE absent from the tracker | (no advisory) | no finding |

After status classification, independently add the annotation
`debian: package out of security support` to every valid row with
`urgency: end-of-life`, including resolved, postponed, ignored and
undetermined rows. It never overrides the classified state: a proven fix or
not-affected verdict stands, and postponed and ignored retain their respective
states. For an otherwise open row it maps to `ignored` as shown above. Tests
cover the annotation across these classifications.

### 5.3 Severity and `unimportant`

Debian `urgency` maps to `Finding.Priority`: `high`→`high`,
`medium`→`medium`, `low`→`low`. Debian has no `critical`. `not yet assigned`
maps to `""`, so the existing NVD CVSS fallback and uncertainty floor apply
exactly as for an Ubuntu CVE without a Canonical priority.

`unimportant` (decision): Debian uses it for issues the security team
considers ineffective or unexploitable in most configurations. HFAI lists
them as **informational with zero weight only when that is safe**:

- zero weight (no rank slot, no tail points, counted under "informational")
  only if the exposure state is a *known* affected state
  (`VULNERABLE_FIX_AVAILABLE`, `VULNERABLE_NO_FIX`, `VULNERABLE_DEFERRED`,
  `IGNORED_NO_FIX`) **and** KEV was checked **and** the CVE is not in KEV;
- KEV-listed: never informational, normal KEV floor;
- KEV not checked (offline, feed unavailable): scored as `negligible`
  (base 2), never zero;
- `UNKNOWN`: keeps the uncertainty floor, never zero.

The finding keeps its real exposure state, so it is shown and never reads as
fixed. The rule is keyed on a Debian-only flag set by the Debian provider
(`Finding.Informational` with reason `debian: unimportant`), so no Ubuntu
finding can change weight; a regression test pins the 24.04 golden score.

### 5.4 OSV evidence and reconciliation

Debian OSV ranges are evaluated with the **same complete range evaluation**
used for Canonical OSV today (`classifyOSVRanges`: every interval, open
intervals after a fix, malformed events → `UNKNOWN`), not a "has a fixed
event" shortcut. Tracker and OSV readings are reconciled per (source package,
CVE) with the existing combination rule: an exposed or `UNKNOWN` reading
always wins over a clean one, and the disagreement is annotated. In
particular, a tracker `not-affected` does not clear a CVE for which OSV says
the installed version is inside an affected range. DSA/DLA ids are kept as
annotations so the report can cite them (e.g. `DLA-4250-1`).

`not-affected` is a release-level statement about Debian's own packages,
exactly like Canonical's `not-affected` that HFAI already honours for Ubuntu.
The tracker `repositories` map lists only the current suite versions, so it
cannot be used to reject older Debian builds. HFAI therefore applies the
verdict to the installed source package, adds the annotation
`release-level verdict (Debian tracker)`, and lets any OSV range that places
the installed version inside an affected interval win (above). Locally
rebuilt or third-party packages that reuse a Debian source name are a
documented limitation, the same one that exists for Ubuntu today.

### 5.5 Remediation

The tracker `repositories` map only proves that Debian **published** a
fixed version in `<codename>` or `<codename>-security`; it does not prove
that the host has that suite enabled or that APT can install it. Like the
current Ubuntu build (host APT evidence not wired), Debian findings get
`UNKNOWN` remediation with the detail `fix published in <suite> <version>`
until host evidence (`apt-cache policy`, read-only) is wired for both
families. `AVAILABLE_APT` is only set from host evidence. Backports and
mixed suites are not used as fix evidence. Debian 11 after 2026-08-31:
`NO_VERIFIED_PATH` for open CVEs, with the end-of-life notice (§6).

## 6. End-of-life releases

- Ubuntu 24.10 and 25.04 are rejected with a clear message: Canonical has
  pruned their OSV data (207 and 295 entries left), so a scan would be
  silently empty.
- Ubuntu 25.10 and Debian 11 still have data, but no longer receive fixes.
  **Maintainer decision (2026-11-29): MODERATE floor.** These releases are
  scanned normally and every finding is shown. They are **not** a coverage
  gap, so `Assessable` follows §3 unchanged (a real feed outage is still a
  gap). The result gets:
  - a `Result.Notices` entry, printed in the terminal summary and JSON:
    "Unsupported release: security support ended on <date>; newer CVEs are
    not assessed";
  - a score floor in `internal/score`: when the release is end-of-life, the
    final score is `max(computed, 25)`, 25 being the lowest MODERATE score in
    `LevelFor`. A computed score already at or above 25 (MODERATE, HIGH or
    CRITICAL) is left exactly as computed. The floor is applied after the KEV
    floor and is recorded in `Explain` (`eol_floor`), like `kev_floor`;
  - the share card shows the level as computed with the floor and a generic
    "unsupported release" marker, without the release name, version or date.
  The floor is keyed only on the registry's end-of-life flag, so supported
  releases (including every 24.04 scan) are unaffected.
  Tests: an EOL scan with zero or LOW findings comes out MODERATE (score 25)
  with the notice; an EOL scan that computes HIGH or CRITICAL keeps the same
  score and level; an EOL scan that computes exactly MODERATE is unchanged;
  a supported release with a LOW score stays LOW; terminal, JSON and card
  assertions for the notice and marker; the card contains no release data.
- Debian 11 specifically: Debian's tracker JSON has dropped bullseye, so the
  only Debian-published data are the OSV `Debian:11` records (DSA, DLA up to
  `2026-08-31`, DEBIAN-CVE). Statuses for bullseye come from those ranges
  only. Freexian's ELTS tracker (`https://deb.freexian.com/extended-lts/tracker/data/json`,
  VERIFIED reachable, 142 MB, has bullseye rows) is a third-party source
  whose fixes need a paid subscription. **Maintainer decision (2026-11-29):
  not used in v0.1.0.** Bullseye findings never claim an ELTS fix path.

## 7. Kernel handling

Running-kernel logic (F7) is Ubuntu-specific today (ABI-style
`6.8.0-151-generic`, OVAL ABI thresholds, `linux-*` source aliases). For
Ubuntu releases other than 24.04, the alias table comes from the registry
(each release lists its kernel source packages, verified against that
release's OVAL).

For Debian, `/proc/version` supplies the running release and Debian source
version; its release must exactly match `uname -r`, and its source version must
parse as a Debian version. A matching string alone does not prove provenance:
a custom kernel can reuse it. HFAI must also establish that the running image
is the installed Debian image, using trustworthy boot-time measurement or
attestation binding the running image to the exact package-owned image bytes,
and verify those bytes against authenticated Debian package metadata. If such
evidence is unavailable or cannot be verified, provenance is unproved. Merely
checking the current file, package ownership, or a release string is not enough
because the image may have been replaced before or after boot.

The installed `linux-image-<release>` package (or its `-unsigned` variant)
must own `/boot/vmlinuz-<release>` or the corresponding modules directory
according to dpkg, and its dpkg source field must identify `linux` or
`linux-signed-<arch>`. For a signed wrapper, dpkg's installed package
`Depends` and source fields must establish the exact image/wrapper relationship
and identify the corresponding `linux` source and version; verify that the
wrapper version equals the mapped `linux` source version, stripping a binNMU
suffix `+bN` only for this equality. A name or version match alone is not proof
of the mapping. If the dependency or source evidence is missing, ambiguous, or
inconsistent, the mapping is unproved. The CVE comparison uses the parsed
running source version without stripping a binNMU suffix, only after provenance
and mapping are established. If an image was replaced after boot, assess the
running version only when the boot-time evidence still proves its package and
source mapping; annotate that a reboot is required. Otherwise return
`UNKNOWN`.

If any check fails (including a custom kernel, container, chroot, unparsable
`/proc/version`, or unavailable attestation), kernel CVEs become one
`UNKNOWN` kernel finding with the reason, never `NOT_EXPOSED`. Tests cover a
custom kernel with a matching release string, an unprovable signed-wrapper
mapping, replaced image after boot with and without sufficient evidence,
signed and unsigned images, binNMU suffixes, and a missing image package.
Only the running image is scored (F7 rule); other installed images are listed
as info. Validation in a chroot sees the build box's kernel, so it is expected
to hit the `UNKNOWN` path; the provenance decision is covered by fixture
tests. In v0.1.0 no boot-time attestation source is wired into the inventory,
so a real Debian scan always reports the running kernel as one `UNKNOWN`
finding; the proven and replaced-image paths are exercised only through
`debianKernelProvenance` until that evidence is collected.

## 8. Share card

The card regex already blocks `ubuntu|debian|noble|jammy|focal|bookworm|bullseye`.
It is extended to every registry codename (`trixie`, `resolute`, `questing`,
`stonking`, ...) and generated from the registry, with a test that every
registry ID and codename is rejected by the privacy check.

## 9. Test coverage

- `internal/distro`: table tests for every registry row (supported, EOL flagged for the MODERATE floor and notice with no coverage
  gap, rejected), mismatched codename/version, derivatives (`ID=linuxmint`,
  `ID_LIKE=ubuntu`), Debian testing/sid without `VERSION_ID`, missing or
  malformed fields, duplicate keys, quoted values. os-release identifies the
  release only; it cannot prove where each package came from (documented
  limitation, §5.4).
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
- `unimportant`: tests for the four §5.3 cases (known affected + KEV checked
  and not listed = zero weight; KEV listed; KEV unavailable = negligible;
  `UNKNOWN` keeps the floor).
- Memory: `/usr/bin/time -v` peak RSS of a Debian 12 scan, cold and warm cache, under 512 MB.
- Outage tests per family: each primary unavailable, malformed, missing the release, and all unavailable (`Assessable = false`); EOL scans must satisfy the MODERATE-floor and notice assertions in §6 (LOW raised to MODERATE, HIGH and CRITICAL unchanged).
- Reconciliation tests: tracker vs OSV conflicts, multi-interval and open-ended OSV ranges, malformed events, a non-Debian installed version against a `not-affected` row.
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
