# HFAI — Stage 0: Data sources

All claims below are the result of live `curl`/API calls made on **2026-11-19**
during this assessment (see commands reproduced inline; raw/trimmed response bodies
are saved under `../testdata/stage0/`). Where a claim could not be directly verified
by a tool call, it is marked ASSUMPTION or OPEN QUESTION instead of VERIFIED.

Claim labels (same meaning as in `feasibility.md`): **VERIFIED** — a tool call in
this session produced this exact value; **DOCUMENTED** — stated in the source's
own published documentation/guidance, not independently re-verified by a tool
call in this session; **ASSUMPTION** — plausible, not directly checked; **OPEN
QUESTION** — unresolved.

## Source-of-truth hierarchy (recommended)

1. **USN/LSN OSV export** (`github.com/canonical/ubuntu-security-notices`,
   `osv/{usn,lsn}/*.json`, bulk tarball at
   `security-metadata.canonical.com/osv/osv-all.tar.xz`) — VERIFIED stable,
   machine-friendly (OSV schema) format; the only source that explicitly
   separates main-archive (`Ubuntu:24.04:LTS`) from ESM/Pro
   (`Ubuntu:Pro:24.04:LTS`) ecosystems per affected entry. Recommended as a
   **primary bulk source**: fetch the tarball on a schedule and correlate
   locally rather than doing a network round trip per package.
2. **Ubuntu OVAL** (`security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2`) —
   VERIFIED stable bulk format; encodes "installed dpkg EVR < fixed EVR"
   directly as its test predicate, which matches HFAI's core comparison.
   Recommended as a **primary bulk source** alongside OSV. It is lossy on
   taxonomy: it does not carry `needs-triage`/`deferred`/`ignored`/`pending`,
   only affected+fixed (or nothing at all for not-affected/not-tracked CVEs) —
   that's what source 3 is for.
3. **Ubuntu CVE Tracker JSON API** (`ubuntu.com/security/cves/<CVE>.json`) — the
   richest status taxonomy, and the only source that exposes
   `needs-triage`/`ignored`/`deferred`/`pending`/`DNE` explicitly. **DOCUMENTED —
   Canonical states this API is a work in progress, subject to change, and not
   intended for production or automated use**
   (https://people.canonical.com/~ubuntu-security/priority.html; read, not
   independently re-verified by a separate tool call beyond fetching that page).
   Given that guidance, use this as a **cross-check/fallback** for status nuance
   OSV/OVAL don't carry — not as the pipeline's primary dependency — with low
   call volume, caching, and a standing maintenance note to re-check this
   guidance and watch for breaking changes before each HFAI release.
4. **Launchpad API** (`api.launchpad.net/1.0/ubuntu/+archive/primary`) — the only
   source that tells you what is *actually currently published* in a pocket right
   now. The CVE tracker's "fixed version" string is a point-in-time fact recorded
   when the fix was released; Launchpad is what you cross-check "is that version
   really live in noble-updates today" against — this is the start of the
   host-specific remediation check, not the exposure check (see
   `feasibility.md`). `packages.ubuntu.com` is a cached HTML view of the same
   data; VERIFIED stale relative to Launchpad at one observed moment during this
   assessment (see below) — don't rely on it for freshness-sensitive checks.
5. **NVD (National Vulnerability Database, run by NIST) / CISA KEV / FIRST EPSS** — supplementary enrichment only (severity,
   known-exploited flag, exploitation probability). None of them know anything
   about Ubuntu packaging, source packages, or fixed versions — they are keyed on
   CPE/CVE ID only and must never be used to decide affected/fixed status.

## Per-source detail

### Ubuntu CVE Tracker JSON API

| Field | Value |
|---|---|
| URL | `https://ubuntu.com/security/cves.json` (list, supports `?package=`, `?status=`, `?priority=`, `?limit=`, `?offset=`) and `https://ubuntu.com/security/cves/<CVE-ID>.json` (detail). **Required**: paginate the list endpoint via `?limit=`/`?offset=` until a page returns fewer rows than the limit — a single unpaginated page must not be assumed to be the full candidate set for a package. **`?limit=` is capped at 20**: a larger value is rejected with HTTP 422 (`{"errors":"{'query': {'limit': ['Must be greater than or equal to 1 and less than or equal to 20.']}}","message":"Invalid payload"}`), so HFAI pages at `limit=20` (`defaultTrackerLimit`). The cross-check also **excludes kernel source packages** (`linux`, `linux-signed*`, `linux-meta*`, `linux-hwe-*`, cloud/hardware flavours) — thousands of CVEs each, one detail request per CVE, and already covered by OSV/OVAL. A per-package failure (422, other non-2xx, transport error, or unparsable body) is recorded as an advisory-only coverage gap and falls back to OSV/OVAL; it never aborts the scan. |
| Format | JSON |
| Size | List: ~7.7 KB for 2 records (`?limit=2`); detail: 2–9 KB per CVE observed |
| Auth | None |
| Rate limits | None documented; no `x-ratelimit-*` headers observed. Responses took 0.1–30s+ (highly variable, several requests during this assessment needed 40–60s timeouts — plan for generous client timeouts and retries) |
| Update frequency | Continuous (backed by the `ubuntu-cve-tracker` bzr/git database); `updated_at` field per CVE, e.g. `"2026-11-18T18:05:38Z"` |
| Underlying raw source | `https://git.launchpad.net/ubuntu-cve-tracker` (plain-text per-CVE files); the JSON API is Canonical's hosted view of the same data — DECISION: use the JSON API, not the raw git tree, to avoid parsing the bespoke text format |
| Relevant fields | `packages[].name` (source package), `packages[].statuses[]` → `{release_codename, status, description, pocket, component}`. `description` holds the **fixed version string** when `status` implies a fix, and sometimes holds other free text (e.g. a deferral date for `deferred`) — VERIFIED: for `CVE-2026-121876`/systemd/noble/`deferred`, `description` is `"2026-11-13"`, not a version. Treat `description` as *not reliably parseable as a version* without checking `status` first. |
| Status enum | VERIFIED via `?status=` filter (non-trivial result count returned for each): `needed` (16,135), `released` (65,129), `not-affected` (58,705), `deferred` (847), `ignored` (60,199). VERIFIED via example CVE only (no aggregate count pulled): `needs-triage`, `DNE` (`linux-hwe` on noble). **DOCUMENTED but not observed on any live record or count pulled in this session**: `pending`, per Canonical's own published status definitions (https://people.canonical.com/~ubuntu-security/priority.html) — confirm its exact semantics against a live example before relying on it. None of `ignored`/`pending`/`deferred`/`needs-triage` may ever be treated as "not exposed"; only `not-affected`/`DNE` may be. |
| ESM/Pro signaling | **Not distinguished by this API.** A `released`/`needed` status on `noble` for a package that is ESM-only (e.g. in `esm-apps`) looks identical in shape to a main-archive package — the JSON gives no `pocket`/`component` flag that says "this requires Ubuntu Pro". OPEN QUESTION: the only reliable way found in this assessment to detect ESM-only packages is cross-referencing against the OSV feed's `Ubuntu:Pro:*` ecosystem tag (see below), or checking whether the source package exists in the public `noble`/`noble-updates`/`noble-security` Launchpad archive at all — and even then, absence from the public archive does not by itself establish Pro entitlement or availability; an inconclusive check must be reported as ESM status **UNKNOWN**, not as "not ESM". |
| Maintenance note | **DOCUMENTED — Canonical states this API is a work in progress, subject to change, and not intended for production or automated use** (https://people.canonical.com/~ubuntu-security/priority.html). HFAI should use it only as a cross-check/fallback (see Source-of-truth hierarchy above), not as a primary dependency, and should re-check this guidance periodically. For this reason the cross-check is **opt-in and off by default**: it is enabled only via the CLI `--tracker-cross-check` flag (`EnableTrackerCrossCheck`), never automatically. When enabled, a tracker `ignored` status overrides an OSV/OVAL `needed` for the same CVE/package (→ `IGNORED_NO_FIX`, still AFFECTED; `docs/architecture.md` §Cross-source conflict resolution). With the flag off, behaviour is identical to not consulting the tracker at all. |
| Licensing | Ubuntu CVE Tracker raw data (git.launchpad.net) ships under GPLv2 per its historical README; the ubuntu.com website content (incl. this JSON API) is standard Canonical site content, typically CC-BY-SA 3.0 per ubuntu.com's footer. DECISION: treat as "attribution required, redistribution of raw data permitted" and credit Canonical/Ubuntu Security Team in HFAI's output and docs. |
| Reliability | High — this is literally the data USNs and OVAL are generated from. Some requests timed out (>20s) during this assessment; build in retry/backoff. This is a separate concern from the Maintenance note above: technical reliability does not change Canonical's guidance against production/automated use. |

### USN JSON API

| Field | Value |
|---|---|
| URL | `https://ubuntu.com/security/notices.json` (supports `?limit=`, `?offset=`, `?cve=`, `?release=`) |
| Format | JSON |
| Size | 21 KB for 2 records (includes full per-package version listings across every affected release) |
| Auth | None |
| Rate limits | None observed |
| Update frequency | Real-time as USNs are published (several per day) |
| Relevant fields | `id` (USN-xxxx-x), `release_packages.<codename>[]` → `{name, version, is_source, pocket}` |
| Licensing | Same as CVE Tracker (Canonical site content) |
| Reliability | High, same backing data as CVE Tracker |

### USN/LSN OSV export (recommended primary bulk source)

| Field | Value |
|---|---|
| URL | Per-record: `https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/osv/{usn,lsn,cve}/<ID>.json`. Bulk tarball: `https://security-metadata.canonical.com/osv/osv-all.tar.xz` (60.36 MB, last modified 2026-11-17 per directory listing) |
| Format | JSON, [OSV schema](https://ossf.github.io/osv-schema/) v1.7.0 |
| Size | 2–125 KB per record observed (kernel/LSN records are large due to long `versions[]` arrays) |
| Auth | None (public GitHub raw + public Canonical CDN) |
| Rate limits | GitHub raw content: standard GitHub anonymous rate limits apply (not API-keyed); Canonical CDN: none observed |
| Update frequency | Not independently established as a bound. VERIFIED single observation: as of a check performed at 2026-11-19T02:14Z, USN-9157-1 (published 2026-11-18T22:13Z) had no OSV record yet (`404` on raw.githubusercontent.com), while USN-9150-1/USN-9151-1 (published 2026-11-17/18) did have OSV records at that same check time. This shows a gap existed for at least one USN at one point in time — it does not establish a general lag bound, and should not be read as "OSV lags USN by ~1 day". |
| Relevant fields | `affected[].package.ecosystem` (e.g. `Ubuntu:24.04:LTS` vs `Ubuntu:Pro:24.04:LTS` vs `Ubuntu:26.10` for devel), `affected[].package.purl` (encodes `distro=<codename>` or `distro=esm-apps/<codename>`), `affected[].ranges[].events` → `{introduced, fixed}`. A record with a top-level `withdrawn` timestamp has been retracted by Canonical and is ignored (no advisory, and not treated as a coverage gap). |
| ESM/Pro signaling | **This is the one place ESM is explicit.** VERIFIED: USN-9150-1 (swupdate) has every `affected[]` entry as `Ubuntu:Pro:*` ecosystem with `distro=esm-apps/<codename>` in the purl and a `+esmN`/`~esmN` version suffix — i.e. OSV is the recommended source for "is this an ESM/Pro-only fix" detection. |
| Licensing | **CC-BY-SA 4.0** — VERIFIED by fetching `https://security-metadata.canonical.com/osv/LICENSE` |
| Reliability | High for records that exist. A newly-published USN can briefly have no corresponding OSV record (observed once, see Update frequency) — keep the CVE Tracker API reachable as a fallback for CVEs too new to appear here yet, rather than treating "no OSV record" as "not exposed". |
| Memory | The bulk tarball decompresses to ~13 GB of JSON (~750k advisories for ~2,800 noble source packages). HFAI parses it as a stream and, when given an inventory, retains only advisories for source packages the host can be exposed through (`correlate.WantedAdvisoryKeys`: installed source/binary packages plus kernel aliases). This keeps a scan's peak RSS under 1 GB; retaining everything used ~1.8 GB and OOM-killed a 2 GB host (Issue #33). See `docs/architecture.md` §OSV advisory filtering. Before a download replaces the cache, the validate hook parses the whole archive (with the same filter), so a stream corrupt or truncated anywhere is rejected; that parse is reused by the scan, and a cached blob is only re-validated when it is served, so a normal scan (fresh download or `304`) parses the archive once. Each candidate blob (a new download, then the cached copy, then the last-known-good copy) is parsed in turn, one at a time, only until one validates, so extra parses happen only when a candidate is rejected. |

### Ubuntu OVAL

| Field | Value |
|---|---|
| URL | `https://security-metadata.canonical.com/oval/com.ubuntu.<codename>.cve.oval.xml.bz2` (per-CVE-definition feed) and `com.ubuntu.<codename>.usn.oval.xml.bz2` (per-USN feed) |
| Format | bzip2-compressed OVAL 5 XML |
| Size | VERIFIED via `HEAD`: noble CVE OVAL = 11,798,546 bytes compressed (278,180,127 bytes / 265 MB decompressed); noble USN OVAL = 1,676,838 bytes compressed |
| Auth | None |
| Rate limits | None observed; supports HTTP range requests (`Accept-Ranges: bytes` confirmed) and content negotiation (requesting the `.xml` path without `.bz2` 406/300-redirects via `Vary: negotiate`) |
| Update frequency | Not independently established as a schedule or bound. VERIFIED single observation: `Last-Modified: Tue, 17 Nov 2026 08:19:19 GMT` at fetch time 2026-11-19; CVE-2026-124757 (disclosed in USN-9151-1 on 2026-11-18) was not present in that same file. This shows the file's most recent generation preceded that CVE's disclosure at the time checked — it is one data point, not a daily-generation schedule or a maximum-lag guarantee. |
| Relevant fields | `<definition>` → `<metadata><reference source="USN|CVE">`, `<criteria><criterion test_ref=...>` pointing to a `dpkginfo_test`/`dpkginfo_object`/`dpkginfo_state` triple whose `<evr datatype="debian_evr_string" operation="less than">` holds the fixed version |
| Status taxonomy | **None beyond "affected+fixed".** A CVE with no definition in the file for a given release could mean not-affected, not-yet-triaged, or simply not yet generated — OVAL gives no way to distinguish these. This is why OVAL alone cannot resolve the full status taxonomy (`ignored`/`pending`/`deferred`/`needs-triage` vs. true not-affected) — that's the role of the CVE Tracker API as a cross-check (see Source-of-truth hierarchy), not a reason to exclude OVAL from the bulk correlation loop. |
| Licensing | Same as CVE Tracker (Canonical-generated derivative) |
| Reliability | High for the specific "is dpkg version X less than fixed version Y" predicate it encodes; low for anything about *why* a CVE isn't listed. |

### dpkg / Launchpad (installed-state ground truth)

| Field | Value |
|---|---|
| URL | Local: `dpkg-query`. Live-archive cross-check: `https://api.launchpad.net/1.0/ubuntu/+archive/primary?ws.op=getPublishedSources&source_name=<pkg>&exact_match=true&distro_series=https://api.launchpad.net/1.0/ubuntu/noble&status=Published&pocket=Updates` |
| Format | dpkg: text (custom `-f` format string); Launchpad: JSON (`entries[]`) |
| Auth | None for either (Launchpad API is public, anonymous `ws.op` reads) |
| Rate limits | Launchpad: generous for anonymous GET, none hit during this assessment |
| Relevant fields | `source_package_version`, `status`, `pocket`, `date_published` |
| Installed-state filter | **Required**: treat only `dpkg-query` rows where `${Status}` is exactly `install ok installed` as "present". dpkg retains entries for removal-pending, config-files-remaining, half-installed, and other transitional states; counting those as installed can produce false-positive vulnerability reports for software that isn't actually on the host. Also retain every distinct installed `${source:Version}` per source package rather than collapsing to one — e.g. multiple installed kernel versions must each be checked (see `feasibility.md`). |
| Reliability | VERIFIED discrepancy found live, at one observed moment: `packages.ubuntu.com/noble-updates/needrestart` showed `3.6-7ubuntu4.5` while Launchpad's API simultaneously showed `3.6-7ubuntu4.6` as `Published` (dated 2026-11-17T23:09Z) — `packages.ubuntu.com` is a cached view that can be stale; Launchpad is authoritative for "what's live right now". |

### NVD JSON 2.0 yearly feeds

NVD is downloaded by an explicit **`hfai update`**, never by a scan. `hfai scan`
reads only the local NVD database it finds on disk (see cache layout below) and
makes **no** NVD network request — no yearly `.meta`, no `.json.gz`, no
modified/recent, no per-CVE API. A scan with no local base leaves NVD-only
findings at the uncertainty floor and reports the gap (and, when interactive,
offers to run `update`). An optional `NVD_API_KEY`, if set, is used for gap requests and speeds them up.

**Year range.** NVD yearly CVE 2.0 feeds begin at **2002**. A cold `hfai update`
downloads every published yearly feed from 2002 through the current calendar year
inclusive, plus any year already present in the local cache. Years beyond the
current calendar year are discovered by probing
`https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<YEAR>.meta` for
currentYear+1, currentYear+2, … until the `.meta` is missing (HTTP 404 or
unusable); that is how a late-year next-year feed, and 2027+ generally, enter
automatically once NVD publishes them.

**Sizes (illustration, not a guarantee).** Measured on **2026-12-01**: the
2002–2015 feeds were about 1–6 MB each compressed, 2024 about 25 MB, 2025 about
26 MB, 2026 about 51 MB, totalling about **254 MB** compressed. (A prior bookworm
cold scan that only fetched the years present in its findings used 17 years and
about 250 MB — under the previous "scan downloads NVD" behaviour, now removed.)

**Cold update.** Discover the year list, fetch every needed tiny `.meta` first,
print the estimated download size (the sum of `gzSize` from those `.meta` files)
and the year count, then download each `nvdcve-2.0-<YEAR>.json.gz` with progress.
Each year is validated by gzip size, uncompressed size, SHA-256 and a complete
JSON parse before it enters a staged generation. The exact `.meta` bytes used
for that validation are stored beside the blob and its bound compact index. A
generation is published only after every required year succeeds, so failure
leaves the previous generation selected. No more than one uncompressed year is
held in memory at a time.

**Incremental update.** Every update with a published database uses the NVD
CVE API 2.0, starting one hour before `covered_until` (or 24 hours before
`last_update` for an older manifest). Windows are split into 30-day chunks,
well below the API's 120-day limit, and paginated without a CVE count cap.
Requests are spaced six seconds apart, or one second with `NVD_API_KEY`; HTTP
429 and 503 are retried once. Each completed chunk is published independently,
including empty chunks. When a year needs repair, the entire replay is
published once after all chunks succeed, preserving the previous generation on
failure. A new year is downloaded when first encountered. Existing
year files are checked against their recorded compressed SHA-256 and metadata
size; missing or corrupt files are downloaded again and the API window is widened
to cover their descriptor time. Older manifests receive a full validation and
checksum on their next publication. A bad index is rebuilt locally.

If the API or a required repair fails, the last published generation remains
usable, including any completed chunks. The command exits 1; retry later or run
`hfai update --full` to rebuild all yearly feeds and discard the old overlay.
A normal update never refreshes an intact yearly feed, even the current year.

**Update concurrency.** Updates take a separate non-blocking exclusive flock on
`nvd-update.lock` beside `nvd/` for the entire run. A competing update exits 1
with a notice; clean also refuses while an update is running. Scans do not take
this lock: they pin immutable generations and publication swaps the pointer
atomically. Both lock files remain after `hfai clean --all` to preserve their
inodes. The operating system releases flock locks on process death, so no stale
lock cleanup is needed. Unsupported flock operations fail with an error.

**State and publication.** Each update is assembled under `nvd/staging-<id>/`
and renamed to an immutable `nvd/gen-<id>/` only after its yearly blobs,
descriptors, indexes, overlay and `manifest.json` have been written and synced.
The regular file `nvd/current` contains the selected generation directory name
and is replaced atomically; `nvd/previous` names the generation that current
just replaced. A scan reads `current` once and uses that generation for the
whole enrich, so the overlay and yearly files come from the same path even if
an update publishes a new generation mid-scan. Scans never read staging.
Startup and successful publication collect abandoned staging and generations
other than current and previous, taking an exclusive non-blocking flock on
`nvd.lock` (beside the `nvd/` directory). A scan holds a shared lock while it
reads; if GC cannot obtain the lock it is skipped until the next update or
clean. If a scan cannot take the shared lock, enrichment still proceeds and
records an advisory coverage gap; a concurrent update could then collect the
pinned generation (a known limitation). `hfai clean` and `hfai clean --all`
take the same exclusive lock before deleting; if a scan holds it they warn and
exit with an error, even when `--yes` is passed (`--yes` only skips the
confirmation prompt). The manifest records `last_update`, `covered_until` (the instant through which
changes are complete), years, descriptor hashes, and `year_file_sha256` hashes
of the compressed files. After a full load, `covered_until` is the earliest
descriptor timestamp among all yearly feeds and any applied modified/recent
feeds, capped at the update time. Older modified/recent hash fields remain readable.
Generation manifests and legacy update states are validated before use; an
invalid state or missing generation overlay requires `hfai update --full` and
cached NVD severity is withheld until rebuilt. Older valid states remain readable.

Records marked Rejected are ignored (and dropped by an incremental update). NVD
supplies severity only, never exposure or remediation.

### CISA KEV

| Field | Value |
|---|---|
| URL | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |
| Format | JSON |
| Size | VERIFIED: 1,863,915 bytes, 1,786 entries, `catalogVersion: "2026.11.18"` |
| Auth | None |
| Rate limits | None observed |
| Update frequency | Near-daily (`dateReleased: 2026-11-18T19:17:41Z`, `last-modified` header matched) |
| Relevant fields | `cveID`, `dateAdded`, `requiredAction`, `dueDate`, `knownRansomwareCampaignUse` |
| Licensing | U.S. government work, public domain |
| Reliability | High for "is this CVE known to be actively exploited" enrichment; irrelevant to Ubuntu package status |

### FIRST EPSS

| Field | Value |
|---|---|
| URL | API: `https://api.first.org/data/v1/epss?cve=<CVE-ID>` (also supports date, percentile/score threshold filters). Bulk CSV: `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` (redirect target of the documented `epss.cyentia.com` URL, confirmed via `301`) |
| Format | JSON (API) or gzip CSV (bulk) |
| Size | API: ~170 bytes per CVE queried; bulk CSV covers all ~408,395 scored CVEs (`x-total: 408395` observed on an unfiltered query) |
| Auth | None |
| Rate limits | None documented; no `x-ratelimit-*` headers observed; default page size 100 (`x-limit: 100`) |
| Update frequency | Daily (`date` field per score, e.g. `"2026-11-18"`) |
| Relevant fields | `epss` (0–1 probability), `percentile` |
| Licensing | FIRST publishes EPSS under an open-data policy (no login/key required, bulk CSV publicly hosted) |
| Reliability | High for exploitation-probability enrichment; irrelevant to Ubuntu package status |

## Go version-comparison libraries

| Library | License | Maintenance | Notes |
|---|---|---|---|
| `github.com/knqyf263/go-deb-version` | MIT (VERIFIED via GitHub API `license.spdx_id`) | Last push 2024-11-15 (VERIFIED via commits API) — i.e. ~2 years stale, but the Debian version-comparison algorithm (Debian Policy §5.6.12: epoch, upstream version, revision) is a frozen spec, so staleness is a low correctness risk. Used in production by Trivy and Grype (widely-deployed vulnerability scanners) per public knowledge. | Small, single-purpose (`NewVersion`, `.LessThan`/`.GreaterThan`/`.Equal`), 43 GitHub stars |
| `pault.ag/go/debian/version` (= `github.com/paultag/go-debian`, vanity import VERIFIED via `go-import` meta tag) | MIT (VERIFIED by fetching the repo's `LICENSE` file directly — GitHub's UI mis-reports it as "NOASSERTION") | Actively maintained, commits as recent as 2026-11-11 (VERIFIED via commits API) | Part of a much larger Debian-packaging toolkit (control files, dependency parsing, apt, arfiles...); pulling it in for version comparison alone means a heavier dependency surface |

**DECISION**: use `github.com/knqyf263/go-deb-version`. Reasoning: single-purpose
(matches HFAI's actual need — compare two version strings), permissive MIT license,
proven in production by comparable tools (Trivy/Grype), and the algorithm it
implements is a fixed Debian Policy spec, so lack of recent commits is not a
correctness concern. Plan to add a unit test cross-checking a sample of real
fixed-version/installed-version pairs (from this assessment's fixtures) against
`dpkg --compare-versions` output to catch any edge-case divergence before relying on
it.

The `nvd/` cache holds `current` and immutable `gen-<id>/` directories. A
generation contains `manifest.json`, each validated
`nvdcve-2.0-<YEAR>.json.gz`, the exact matching `.meta`, its bound
`.index.jsonl`, and `modified-overlay.jsonl` (header-only when empty). The
index's schema, source hash, sizes and checksum are checked before use. Legacy
flat files from older releases remain readable until the next successful update
migrates matching years by hardlink (or copy). `hfai clean` deletes this whole
`nvd/` subdirectory; `hfai clean --all` deletes the entire feed cache.
