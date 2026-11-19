# HFAI — Stage 0: Technical feasibility assessment

Date of this assessment: **2026-11-19**. All network checks below were performed
live with `curl` against the real endpoints; raw/trimmed response bodies are saved
under `../testdata/stage0/` for later use as Go test fixtures. Every claim is
labeled:

- **VERIFIED** (= Observed) — confirmed by a tool call in this session, URL + date given
- **DOCUMENTED** — stated in Canonical's own published documentation/guidance, but not independently re-verified by a tool call in this session
- **ASSUMPTION** — plausible, consistent with observed data, but not directly checked
- **DECISION** — a choice HFAI should make, with reasoning
- **OPEN QUESTION** (= Unverified) — unresolved, needs a decision before/during implementation

## Executive verdict: **Feasible, with limitations — and one correction to how "exposed" must be reported**

Canonical publishes exactly the data HFAI needs — source-package-level,
release-scoped affected/fixed status, in a free, unauthenticated, machine-readable
form — and it is VERIFIED to be internally consistent across three independent
representations (CVE Tracker JSON, USN/LSN OSV, OVAL) for the same CVE. The core
correlation ("is installed source-package version X on noble still below the fixed
version for CVE Y") is mechanically answerable today with no API key and no paid
access, **provided the pipeline preserves every status Canonical reports as a
distinct state** rather than collapsing several of them into "not exposed" (see
§Recommended correlation strategy — this is the single most important correction
to an earlier draft of this assessment: `ignored`, `pending`, `deferred`,
`needs-triage`, and any unrecognized status are NOT "not exposed"; only
`not-affected` and `DNE` may be reported as not exposed).

The limitations are real, and some are structural rather than just
implementation details:

1. **The richest-taxonomy source (CVE Tracker JSON API) is DOCUMENTED by Canonical
   as a work in progress, subject to change, and not intended for production use
   or automation** (https://people.canonical.com/~ubuntu-security/priority.html —
   read, not independently re-verified by a separate tool call beyond fetching
   that page). This changes the maintenance posture: the USN/LSN OSV export and
   Ubuntu OVAL should be the stable bulk sources the pipeline is built on, and the
   CVE Tracker API a cross-check/fallback for status nuance those two don't
   carry — with a standing maintenance note to watch for breaking changes (see
   §Recommended correlation strategy).
2. **Exposure and remediation are two different claims.** A `released` status
   with installed version below the fixed version means the host is *exposed to
   a CVE Canonical has a fix for* — it does not mean a matching binary is
   currently published, enabled in this host's configured repositories, or
   selectable by APT, and it does not mean the fix is free (ESM/Pro-gated fixes
   exist). HFAI must report exposure first, then attempt — and separately report
   the result of — a host-specific remediation check. It must never assert
   `apt upgrade` as an established remedy.
3. **ESM/Pro-only fixes require a second data source (OSV) to detect at all, and
   even then the classification can only be narrowed, not always resolved.** The
   CVE Tracker API itself doesn't flag ESM/Pro, a missing/delayed OSV record
   doesn't prove a package isn't ESM-only, and the documented OSV generation gap
   below is a single observation, not a bound HFAI can design a timeout around.
4. **Kernel exposure has an unresolved case.** If the running kernel
   (`uname -r`) cannot be resolved back to a currently-installed
   `linux-image-*` package (e.g. that package was removed after the host booted
   into it), HFAI must report that kernel's exposure as UNKNOWN rather than
   silently substituting the newest installed image's status — and Livepatch
   coverage must be checked and reported separately, since it changes effective
   exposure without changing any installed package version.
5. There is observed — not measured-as-a-bound — lag between different sources;
   see §Risks for the raw timestamps. No lag number in this document should be
   read as a guarantee.

None of these are blockers to building HFAI — they are correctness requirements
the design must satisfy, not implementation polish to add later.

## Recommended correlation strategy

**DOCUMENTED** — Canonical's own guidance states the Ubuntu Security (CVE
Tracker) API is a work in progress, subject to change, and should not be relied
on for production use or automation
(https://people.canonical.com/~ubuntu-security/priority.html; read, not
independently re-verified by a separate tool call beyond fetching the page). This
changes the source hierarchy relative to an earlier draft of this assessment.

**DECISION**: Primary bulk sources = **USN/LSN OSV export** and **Ubuntu OVAL**
(both VERIFIED stable, bulk-downloadable formats — see `data-sources.md`). These
carry affected/fixed version data for the large majority of cases and are the
sources HFAI's core correlation loop should be built against. Cross-check/fallback
source = **Ubuntu CVE Tracker JSON API**, used only for status nuance OSV/OVAL
don't carry (`ignored`/`pending`/`deferred`/`needs-triage`/`DNE` vs. a bare
affected/fixed predicate) — given Canonical's "not for production automation"
guidance, HFAI should call this API sparingly, cache aggressively, fail soft
(return "unknown, needs manual check" rather than blocking), and carry a standing
maintenance note to re-check this guidance and the API's behavior periodically,
since Canonical could change or remove it without notice. **Launchpad's archive
API** is the live-truth check for "is the fixed version actually published in
noble-updates right now, and is it in a pocket this host's `sources.list` actually
enables" — don't trust a `description`/fixed-version string alone as proof the fix
is installed today.

Pipeline:
1. Enumerate installed packages: `dpkg-query -W -f='${source:Package}|${source:Version}|${binary:Package}|${Version}|${Architecture}|${Status}\n'`, **filtered to rows where `${Status}` is exactly `install ok installed`** (drop `deinstall`/`config-files`/`half-installed`/etc. — a package can leave config behind, or be purged-but-not-fully-removed, without being present on the system). Key everything on `${source:Package}`/`${source:Version}`, never on the binary package's own version (see §2 below). **Retain every distinct installed `${source:Version}` per source package** — a host can legitimately have multiple versions of a source package's binaries installed at once (e.g. several kernel ABIs across `linux-image-*` packages); collapsing to a single "the" version per source package silently drops exposure checks for the others.
2. For each distinct (source package, installed version) pair, correlate first against the bulk OSV/OVAL data. Only if neither resolves a clear status, or the richer status taxonomy is needed to tell exposed states apart (e.g. `ignored` vs. `not-affected` look identical in OVAL), fall back to `ubuntu.com/security/cves.json?package=<source:Package>` — **paginating through `?limit=`/`?offset=` until a page returns fewer rows than the limit**, never reading page one only — then fetch `.../cves/<CVE-ID>.json` for the noble status row.
3. Compare the installed `${source:Version}` against the status's fixed-version string using Debian version-comparison semantics (not string/lexicographic compare — see §3).
4. Map status to a **preserved, distinct** exposure state. Never collapse any of the following into a blanket "not exposed":
   - `not-affected` or `DNE` → **NOT_EXPOSED** — the only two statuses that may be reported as not exposed.
   - `released` with installed < fixed → **VULNERABLE_FIX_AVAILABLE** (an exposure claim only — see step 5; do not assert the fix is installable without the separate remediation check).
   - `released` with installed ≥ fixed → **NOT_EXPOSED** (host already carries the fix).
   - `needed` → **VULNERABLE_NO_FIX**.
   - `deferred` → **VULNERABLE_DEFERRED** (Canonical has postponed the fix; still exposed).
   - `ignored` → **IGNORED_NO_FIX** (Canonical assessed the CVE against this package and decided not to fix it; the package can still be vulnerable — never map to "not exposed").
   - `pending` → **PENDING** (DOCUMENTED as one of Canonical's status values per https://people.canonical.com/~ubuntu-security/priority.html; not observed on a live record during this assessment's spot checks, so confirm its exact semantics against a live example before shipping a UI label for it — but never map it to "not exposed" in the meantime).
   - `needs-triage` → **UNKNOWN** (Canonical hasn't assessed this yet).
   - any other/unrecognized status string → **UNKNOWN** (fail closed, not open — an unrecognized status must never be reported as clean).
5. Separately, and only after step 4, attempt host-specific remediation verification for anything marked VULNERABLE_* or PENDING: check (a) via Launchpad or `apt-cache policy` whether a fixed binary is actually published and candidate-selectable for this host's enabled pockets/components, and (b) whether the fix is in the main archive or requires an Ubuntu Pro/ESM entitlement (see §Risks). Report the remediation result (e.g. "fix available via `apt upgrade`", "fix requires Ubuntu Pro", "fix published but not enabled/mirrored on this host", "no verified remediation path") as its own field, distinct from the exposure state in step 4.
6. Optionally enrich with NVD (CVSS), CISA KEV (actively-exploited flag), FIRST EPSS (exploitation probability) — keyed by CVE ID only, no Ubuntu-specific logic.

## Source↔binary mapping (dpkg-query)

**VERIFIED** locally (Debian 13 sandbox; field semantics are identical on Ubuntu
24.04 since both use dpkg — the fields queried are dpkg's, not distro-specific):

```
$ dpkg-query -W -f='${binary:Package}|${Version}|${Architecture}|${source:Package}|${source:Version}|${db:Status-Abbrev}\n' bash
bash|5.2.37-2+b10|amd64|bash|5.2.37-2|ii
```

Pitfalls found by scanning all locally-installed packages for `${Version}` ≠
`${source:Version}`:

- **binNMU rebuilds**: `acl` binary version `2.3.2-2+b1` vs. source version
  `2.3.2-2` — the binary was rebuilt (e.g. for an ABI bump) without a new source
  upload. Comparing the binary version against a CVE tracker fixed-version that was
  recorded against the source version will over-report: `2.3.2-2+b1` sorts higher
  than `2.3.2-2`, which is *correct* here, but relying on this only works by luck —
  **DECISION: always resolve to `${source:Package}`+`${source:Version}` before any
  CVE comparison.**
- **Epoch mismatches**: `bsdutils` binary version `1:2.41.5-0+deb13u1` vs. source
  package `util-linux` version `2.41.5-0+deb13u1` (no epoch on the source side as
  recorded by dpkg's local metadata for that binary's Source field) — epochs can
  appear on one side and not the other.
- **Fully decoupled versioning**: `cpp` binary version `4:14.2.0-1` is built from
  source package `gcc-defaults` version `1.220` — completely different version
  numbering schemes for binary vs. source. A naive implementation that assumes
  "source version is a prefix of binary version" will silently break here.
  **DECISION: never derive source version from binary version string manipulation;
  always read `${source:Version}` directly.**
- **Kernel meta-packages**: VERIFIED via the CVE tracker that kernel CVEs are
  tracked per-flavor source package — `linux`, `linux-hwe`, `linux-hwe-5.4`,
  `linux-aws`, etc. are independent source packages with independent status/fixed
  versions (e.g. for one kernel CVE, noble showed `linux: needed` while
  `linux-hwe`/`linux-hwe-5.4`/`linux-hwe-5.8`/`linux-hwe-5.11` were all `DNE` — those
  flavors never shipped for noble). **OPEN QUESTION**: confirming which source
  package produced the user's *running* kernel (`uname -r`) requires mapping the
  installed `linux-image-<abi>-<flavor>` binary package back to its source package
  via `${source:Package}` — this should work mechanically via dpkg-query, but was
  not end-to-end verified against a live noble host with a non-generic kernel
  flavor (e.g. `-aws`, `-azure`) in this session. Also note: the *running* kernel
  (`uname -r`) can differ from the *newest installed* `linux-image-*` package if the
  host hasn't rebooted since the last kernel update — HFAI should report both and
  flag the discrepancy rather than silently picking one.
  **DECISION**: if `uname -r` cannot be resolved to any currently-installed
  `linux-image-*` package — which happens when the package that produced the
  running kernel was removed after the host booted into it, leaving no matching
  dpkg entry — HFAI must report that kernel's exposure as **UNKNOWN**, not fall
  back to the newest installed image's status as a proxy for the running one;
  they can differ in either direction. Separately, HFAI must check and report
  Livepatch coverage (e.g. `canonical-livepatch status`) before asserting a
  kernel's *effective* exposure: a kernel CVE can be mitigated by an applied
  livepatch without any change to the installed or running kernel package
  version, and conversely a `released` kernel-package status doesn't by itself
  confirm a pending livepatch was actually applied. These are two independent
  checks, not one.

## Debian version comparison in Go

**DECISION**: use `github.com/knqyf263/go-deb-version` (MIT, VERIFIED via GitHub
API). It's small, single-purpose, implements the Debian Policy §5.6.12
epoch/upstream/revision algorithm, and is used in production by Trivy and Grype.
`pault.ag/go/debian/version` (= `github.com/paultag/go-debian`, MIT, VERIFIED by
reading its LICENSE file directly since GitHub mis-reports it) is more actively
committed but drags in a much larger Debian-packaging toolkit for a feature HFAI
only needs in isolation. Plan: add a unit test that cross-checks a sample of real
version pairs from `../testdata/stage0/` against `dpkg --compare-versions` output,
to catch any divergence before trusting the library blindly. Full detail in
`data-sources.md`.

## The five validation cases (all real, from Canonical data, noble)

| # | State | CVE | Source package | noble status | Fixed version (as returned) | Source URL (checked 2026-11-19) |
|---|---|---|---|---|---|---|
| 1 | Affected, fix released | CVE-2024-11003 | needrestart | `released` | `3.6-7ubuntu4.3` | `https://ubuntu.com/security/cves/CVE-2024-11003.json` |
| 2 | Fix released **and verified live** in noble-updates right now | CVE-2026-124757 | needrestart | `released` | `3.6-7ubuntu4.6` | `https://ubuntu.com/security/cves/CVE-2026-124757.json` (USN-9151-1) |
| 3 | Affected, no fix (deferred) | CVE-2026-121876 | systemd | `deferred` | *(none — `description` field holds a deferral date, `"2026-11-13"`, not a version)* | `https://ubuntu.com/security/cves/CVE-2026-121876.json` |
| 4 | Not affected | CVE-2024-3094 (the xz/liblzma backdoor) | xz-utils | `not-affected` | n/a — Canonical's note: *"The affected version of xz-utils was only in noble-proposed, and was removed before migrating to noble itself. No released versions of Ubuntu were affected by this issue."* | `https://ubuntu.com/security/cves/CVE-2024-3094.json` |
| 5 | Unknown / needs triage | CVE-2026-97699 | mistune | `needs-triage` | *(none yet)* | `https://ubuntu.com/security/cves/CVE-2026-97699.json` |

Case 2 detail (VERIFIED, two independent confirmations):
- CVE tracker + USN-9151-1's OSV record both give fixed version `3.6-7ubuntu4.6`
  for `needrestart`/noble (`https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/osv/usn/USN-9151-1.json`).
- Launchpad's archive API confirms this exact version is `Published` in the
  `Updates` pocket of noble right now: `date_published: 2026-11-17T23:09:44Z`
  (query: `api.launchpad.net/1.0/ubuntu/+archive/primary?ws.op=getPublishedSources&source_name=needrestart&...&distro_series=.../noble&status=Published&pocket=Updates`).
- Notably, `packages.ubuntu.com/noble-updates/needrestart` (the human-facing HTML
  page) showed the *previous* version `3.6-7ubuntu4.5` at the same moment —
  **VERIFIED cache staleness**, a concrete reason not to scrape that HTML page as a
  freshness source.

**Caution on case 2 / `CVE-2026-124757`**: the `released`/`3.6-7ubuntu4.6` row
above, and the saved fixture at
`../testdata/stage0/ubuntu-cve-tracker/CVE-2026-124757.json`, are a snapshot
taken at capture time (2026-11-19), not a standing guarantee of current status —
Canonical's live record for a CVE can change after a fixture is captured
(re-triage, further backports, corrections). Before relying on this case for any
real remediation decision, re-query
`https://ubuntu.com/security/cves/CVE-2026-124757.json` live and confirm the
status still matches; do not treat the committed fixture as proof of the CVE's
current status.

No state required a synthetic fixture — real examples existed for all five.

## Backport example (real)

**VERIFIED**: `needrestart`'s upstream version `3.6` (Debian revision `-7`) never
changed across two separate security fixes:
- USN-7117-1 / CVE-2024-11003 → fixed at `3.6-7ubuntu4.3`
- USN-9151-1 / CVE-2026-124757 → fixed at `3.6-7ubuntu4.6`

Only the trailing `ubuntuN.M` Ubuntu-revision component incremented (`ubuntu4.3` →
`ubuntu4.6`) across at least 3 intermediate security backports, while upstream
`3.6-7` was never re-based. This is the general backport pattern HFAI must handle:
**DECISION**: version comparison must use full Debian EVR semantics (where a
lexicographically-later `ubuntu4.6` correctly sorts above `ubuntu4.3`), never a
"does the upstream version match" heuristic, since the upstream portion is often
identical across many unrelated security updates.

## Risks

- **Operational risk — the richest-taxonomy source is not meant for this kind of
  use**: DOCUMENTED — Canonical states the CVE Tracker/Ubuntu Security API is a
  work in progress, subject to change, and not intended for production or
  automated use. HFAI depends on it for status nuance
  (`ignored`/`pending`/`deferred`/`needs-triage`) that OSV/OVAL don't carry, so an
  unannounced schema or behavior change there could silently break status
  classification. **DECISION**: minimize call volume (cache, don't poll
  per-request), monitor for shape changes (e.g. a schema/contract test against the
  fixtures in `../testdata/stage0/`), and keep OSV/OVAL as sources whose
  correctness doesn't depend on this API's continued availability.
- **False negative — ESM/Pro fixes misread as "no fix exists" (or as freely
  available)**: a source package that only exists in `esm-apps`/`esm-infra` (e.g.
  VERIFIED: `swupdate` for USN-9150-1 — see the corrected note on what this does
  and doesn't establish in `../testdata/stage0/README.md`) can still show a
  `released`/`needed` status in the plain CVE tracker JSON with no explicit "this
  requires a Pro subscription" flag. **DECISION**: cross-check against the OSV
  feed's `ecosystem` field — `Ubuntu:Pro:*` + an `esm-apps`/`esm-infra` segment in
  the `purl`'s `distro=` parameter is the strongest explicit ESM signal found in
  this assessment. **This is a detector, not a bound**: a missing or delayed OSV
  record does not prove a package is *not* ESM-only (see the OSV generation gap
  below — a very fresh advisory may simply have no record yet), and a package's
  absence from the public CVE Tracker/OSV data for a given release does not by
  itself establish that a Pro/ESM entitlement exists, is available, or would
  resolve the exposure. **DECISION**: when the OSV cross-check is inconclusive (no
  record found, or found but ambiguous), report ESM status as **UNKNOWN** rather
  than defaulting to either "not ESM" or "ESM-confirmed". OPEN QUESTION: whether a
  package can be ESM-only *without* appearing in any OSV record yet (e.g. a very
  fresh ESM-only CVE) — not tested; this is exactly the case that must resolve to
  UNKNOWN, not to a guess.
- **Kernel handling**: the *running* kernel (`uname -r`) vs. the newest
  *installed* `linux-image-*` package can diverge after an un-rebooted kernel
  update; and the correct source package to check depends on kernel flavor
  (`linux`, `linux-aws`, `linux-hwe-*`, ...) which is DNE for most flavors on most
  releases (VERIFIED). HFAI must check both the running kernel and all installed
  kernel packages, and report a pending-reboot condition separately from a
  genuinely-unpatched condition. If the running kernel's package was removed
  after boot and cannot be resolved via dpkg at all, report that kernel's
  exposure as **UNKNOWN** rather than substituting the newest installed image
  (see §Source↔binary mapping). Livepatch must be checked and reported as its own
  field — it can change effective exposure for a running kernel without changing
  any installed or running package version.
- **False negative — stale cached data**: VERIFIED `packages.ubuntu.com` lag vs.
  Launchpad, observed once (see `data-sources.md`). If HFAI (or a future version)
  ever scrapes packages.ubuntu.com instead of using the CVE tracker/Launchpad
  APIs, it could report a host as unpatched when it isn't.
- **False negative — source lag between feeds**: VERIFIED, as single
  point-in-time observations, not measured bounds: (a) USN-9157-1 had no OSV
  record as of a check performed roughly 4 hours after its publication
  timestamp, and (b) the noble CVE OVAL file's `Last-Modified` timestamp
  preceded CVE-2026-124757's disclosure. Neither observation establishes a
  maximum lag — do not design a fixed "wait N hours/days" rule around them.
  Since this assessment recommends OSV/OVAL as primary bulk sources (not just a
  cross-check — see §Recommended correlation strategy), HFAI should keep the CVE
  Tracker API reachable as a fallback for CVEs too new to have an OSV/OVAL
  record yet, and treat "not found in OSV/OVAL" as
  UNKNOWN-pending-fallback-check rather than NOT_EXPOSED.
- **False positive — binary/source version confusion**: VERIFIED multiple real
  packages where binary version ≠ source version (binNMU, epoch, fully decoupled
  schemes like `cpp`/`gcc-defaults`). Any implementation that compares
  `${Version}` instead of `${source:Version}` against the CVE tracker's fixed
  version will misclassify some packages in both directions.
- **Third-party repos / PPAs**: ASSUMPTION — none of Canonical's sources (CVE
  tracker, USN, OVAL, OSV) have any knowledge of packages installed from PPAs or
  third-party `.list` sources; a package with the same name as an Ubuntu source
  package but installed from a PPA will have a `Version` that doesn't correspond
  to anything in Canonical's data, and HFAI has no way to assess its CVE exposure.
  **DECISION**: HFAI should detect (via `apt-cache policy` or parsing
  `/etc/apt/sources.list.d/`) when an installed package's candidate/installed
  version did not originate from an official Ubuntu archive URI, and flag it as
  "not assessable" rather than silently skipping or silently treating it as
  Ubuntu-sourced.
- **Snaps**: ASSUMPTION — snap-packaged software is completely outside dpkg/APT
  and outside all four Canonical security-data sources checked here; HFAI has no
  path to assess snap package CVE exposure via these sources. **OPEN QUESTION**:
  whether Canonical publishes any machine-readable snap vulnerability data
  elsewhere (not investigated this session — out of scope for the sources listed
  in the task).
- **NVD/CPE correlation is not viable for this use case**: VERIFIED the NVD record
  for CVE-2024-3094 has no Ubuntu-specific data, only upstream `xz`
  package/version ranges and Red Hat CPEs — confirms DECISION to never attempt
  CPE-based matching against Ubuntu source packages; always use Canonical's own
  source-package-keyed data for affected/fixed status, and use NVD only for
  CVSS/description enrichment keyed by CVE ID.

## Open questions

1. ESM-only detection reliability for brand-new CVEs not yet in any OSV record (see above).
2. End-to-end kernel-flavor resolution (`uname -r` → correct source package) not tested against a real non-generic-flavor noble host.
3. Exact licensing terms of `ubuntu.com` website JSON content (CVE Tracker API, USN API) — inferred as CC-BY-SA from general Canonical site practice, not found as an explicit per-endpoint license statement during this session.
4. Whether Canonical's status taxonomy has additional values beyond the seven confirmed here (`needed`, `released`, `not-affected`, `deferred`, `ignored`, `needs-triage`, `DNE`) — these seven were each confirmed to return real data via the `?status=` filter or example CVEs; no authoritative enum list/schema doc was found to confirm this is exhaustive.
5. Rate-limit behavior of `ubuntu.com/security/*.json` under sustained real-world polling (e.g. scanning a host with hundreds of installed packages) was not load-tested — several individual requests during this session took 20–60 seconds, which suggests either variable backend load or soft throttling; this should be budgeted for in HFAI's HTTP client (timeouts, concurrency limits, caching) and mentioned as a design constraint going into Stage 1.
6. Exact semantics and precedence of the `pending` status (DOCUMENTED per Canonical's published status definitions, but not observed on any live record or count pulled in this session) relative to `needed`/`deferred` — confirm against a live example before shipping a UI label for it.
7. `CVE-2026-124757`'s `released` status reflects a snapshot taken on 2026-11-19; it must be re-queried live — not assumed from the committed fixture — before any remediation decision is based on it in Stage 1 or later.
