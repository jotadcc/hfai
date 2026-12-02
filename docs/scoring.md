# HFAI — Scoring specification

Status: planning document for Issue #3 / implementation target for Issue
#8 (formula) and #9 (terminal rendering of it). The formula below is
**deterministic**: the same `[]Finding` always produces the same score.
All worked examples use clearly synthetic inputs — they are not
measurements, and the numeric constants in the formula are proposals to
validate during #8, not settled by prior research.

## Inputs (v0.1.0)

| Input | Source | Notes |
|---|---|---|
| Canonical priority (`negligible`/`low`/`medium`/`high`/`critical`) | CVE Tracker/OSV, see `docs/data-sources.md` | Primary severity signal |
| CISA KEV flag | `docs/data-sources.md` §CISA KEV | Actively-exploited, boolean |
| NVD CVSS base score | `docs/data-sources.md` §NVD | Fallback severity signal only when Canonical priority is unassessed |
| Fix availability / ESM-Pro gating | `internal/correlate` remediation check | Never used to lower risk, only to adjust effective-risk multiplier (see below) |
| Running kernel / reboot-required | `internal/system` | Pending-reboot is a small multiplier + its own flag |
| FIRST EPSS | — | **Not used in v0.1.0.** Explicitly deferred; wire-up is future work |

## Exposure states feed the formula, never a 2-value bool

Only non-`NOT_EXPOSED` findings contribute points:
`VULNERABLE_FIX_AVAILABLE`, `VULNERABLE_NO_FIX`, `VULNERABLE_DEFERRED`,
`IGNORED_NO_FIX`, `PENDING`, `UNKNOWN`. See `docs/architecture.md` for the
full state definitions. `NOT_EXPOSED` findings contribute 0 and are not
listed in the "why this score" explain output (they may be shown in a
verbose/`--verbose` listing later, out of scope here).

`IGNORED_NO_FIX` is scored exactly like the other no-fix states: ×0.25
no-fix weight (§Step 2), and the KEV floor (§Step 6) still applies to it. It
arises when the (opt-in) CVE Tracker cross-check reports `ignored` for a
package/CVE that OSV/OVAL only report as `needed`: the tracker's deliberate
"won't fix" wins over a bare `needed`, so the finding is `IGNORED_NO_FIX`
(still AFFECTED) rather than `VULNERABLE_NO_FIX` — Canonical has decided not
to ship a fix, so there is no fix to wait for, but the host is still exposed.
See `docs/architecture.md` §Cross-source conflict resolution. With the
cross-check off (the default), the same CVE stays `VULNERABLE_NO_FIX`; the
score is identical either way (both no-fix states carry the ×0.25 weight).

## Formula

### Step 1 — per-finding base points

| Canonical priority | Base |
|---|---|
| `critical` | 55 |
| `high` | 35 |
| `medium` | 15 |
| `low` | 5 |
| `negligible` | 2 |

If vendor priority and CVSS are missing, HFAI uses the NVD yearly feeds as a CVSS fallback. The explain output identifies NVD and the CVSS version. Use `--no-nvd` to skip this enrichment. If Canonical priority is missing, use the available CVSS base score:

| CVSS base score | Base |
|---|---|
| 9.0 – 10.0 | 55 |
| 7.0 – 8.9 | 35 |
| 4.0 – 6.9 | 15 |
| 0.1 – 3.9 | 5 |

If **neither** priority nor CVSS is available: base = **10** (the
"uncertainty floor" — see §Uncertainty never means clean). This is a
floor, not a zero: an unassessable finding always counts as something.

If `Exposure == UNKNOWN` (needs-triage, unparsable version, unrecognized
status, or any other fail-closed case) but priority or CVSS **is**
available (the CVE's published severity is known even though this host's
exposure to it could not be resolved): base = **max(the priority/CVSS base
above, 10)**. Uncertainty about exposure never lowers a known severity —
it can only raise an unassessable finding up to the floor, never pull a
known-critical finding down to it.

### Step 2 — modifiers (multiplicative on base)

| Condition | Multiplier |
|---|---|
| `KnownExploited == true` (CISA KEV) | × 2.0 |
| `KnownExploited == nil` or `false` | × 1.0 (no effect — absence of a KEV flag is never treated as reassuring) |
| Remediation `AVAILABLE_APT` | × 1.0 |
| Remediation `PUBLISHED_NOT_ENABLED` | × 1.1 |
| Remediation `REQUIRES_PRO` | × 1.15 |
| Remediation `NO_VERIFIED_PATH` | × 1.15 |
| Remediation `UNKNOWN` | × 1.0 (neutral — don't guess) |
| Kernel fix installed but not yet running (reboot pending) | × 1.05, plus its own "reboot required" flag |
| Exposure `VULNERABLE_NO_FIX`, `VULNERABLE_DEFERRED`, `IGNORED_NO_FIX` or `PENDING` (no fix exists yet) | × 0.25 |
| Any other exposure, including `UNKNOWN` | × 1.0 |

Multipliers compose in the order listed (KEV, then remediation, then
reboot, then no-fix). A fix being *available* never discounts risk — only
its absence or gating (ESM/Pro, not-enabled, no path) adds risk, and ease
of fixing is never read as "safer right now."

The no-fix factor is the one exception, and it is about *actionability*,
not safety. It is independent of the remediation multiplier: remediation
describes the path to a fix (and adds risk when that path is gated or
unverified), while the no-fix factor describes whether any fix exists at
all. Both apply. Canonical tracks every CVE it has not fixed yet (`needed`,
`deferred`, `ignored`, `pending`), and every Ubuntu 24.04 host carries
hundreds of them — no update can remove them. Counted at full weight they
fill the top five ranks on any host, so a fully updated host and a host
with thousands of pending updates both read 100 (see §Calibration). At
× 0.25 they still contribute real, non-zero points (they are never clean),
the KEV floor (step 6) still applies to them, and `UNKNOWN` is not
discounted.

### Step 3 — per-finding cap

Clip the modified value to **[0, 60]**. No single finding, however severe,
can alone exceed 60 raw points — saturation across *many* packages (step
4) and the KEV floor (step 6) are what reach the top of the scale.

### Step 4 — diminishing returns across packages

First, keep **one contribution per package**: its highest capped
per-finding contribution. A package is a source package, except that a
kernel's unsigned source, signed image and metapackage are one package
(`linux`, `linux-signed` and `linux-meta` are one; `linux-hwe-6.14`,
`linux-signed-hwe-6.14` and `linux-meta-hwe-6.14` are another). One update to a package resolves its fixed CVEs
together, so 2,000 CVEs in one outdated kernel count as one package, not
as 2,000 independent findings. Every finding is still listed in the
explain output and the counts; only the ranking uses one per package.

Sort the per-package contributions descending. Weight the top 5 by rank,
then apply a capped tail term for everything beyond:

```
rankWeights = [1.0, 0.7, 0.5, 0.35, 0.25]
top5        = Σ (contribution[i] * rankWeights[i]) for i in 0..4 (missing ranks contribute 0)
tail        = min(0.15 * Σ contribution[i] for i >= 5, 15)
total       = top5 + tail
```

The tail term is capped at 15 regardless of how many low-weight packages
exist, so volume alone cannot drive the score up without bound.

### Step 5 — clamp

`raw_score = min(100, round(total))`

### Step 6 — KEV floor (safety net)

If **any** finding has `KnownExploited == true` and `Exposure` is one of
`VULNERABLE_FIX_AVAILABLE` / `VULNERABLE_NO_FIX` / `VULNERABLE_DEFERRED` /
`IGNORED_NO_FIX` / `PENDING` (i.e. a confirmed-exposed state, not
`UNKNOWN`):

```
final_score = max(raw_score, 85)
```

This guarantees a known-exploited, still-exposed CVE always lands in
CRITICAL — stronger than merely "not LOW," and deliberately so.

### Step 7 — level

| Score | Level |
|---|---|
| 0 – 24 | LOW |
| 25 – 49 | MODERATE |
| 50 – 79 | HIGH |
| 80 – 100 | CRITICAL |

CRITICAL is intentionally the narrowest band: reaching it should require
either several real findings compounding (step 4) or the KEV floor (step
6), not a single moderate CVE.

## End-of-life releases

A release past its standard security-support window
(`distro.Release.EndOfStandardSupport`, today only Ubuntu 25.10) is still
scanned normally — it is never rejected and never a coverage gap, so every
finding is shown and assessability follows the usual primary-feed rule
(maintainer decision 2026-11-29). But Canonical stops triaging new CVEs
against it, so a clean-looking low score would understate the real risk of
running an unsupported release.

Two things follow from the end-of-life flag:

- **MODERATE floor.** Applied *after* the KEV floor (step 6), the final
  score is `max(computed, 25)` — 25 is `moderateFloor`, the lowest MODERATE
  score in step 7, reused rather than duplicated. A computed LOW (or a scan
  with zero findings) is raised to **25 → MODERATE**; a score already at or
  above the floor — MODERATE, HIGH or CRITICAL, including one the KEV floor
  raised to 85 — is left exactly as computed. The floor is recorded in the
  explain output as `eol_floor` (alongside `kev_floor`) so the reason is
  visible. It is never applied when no numeric score exists: an unavailable
  scan stays unavailable and invents no score.
- **Release-level notice.** The result carries a notice —
  *"Unsupported release: security support ended on <date>; newer CVEs are
  not assessed"* — shown in the terminal summary and in JSON output. On the
  share card it becomes a generic "unsupported release" marker that names no
  release, version, codename or date (`docs/md-design.md` §6).

Supported releases, including every Ubuntu 24.04 scan, are unaffected: the
flag is false, no floor is applied, and their output is byte-identical to a
build without this feature.

## Running kernel is the only scored kernel image

A kernel CVE only matters against a kernel image that can boot, and a host
usually has several installed (the running one, a fallback, one awaiting a
reboot). Only the **running kernel image** contributes scored findings
(maintainer decision F7). Scoring every installed image at its own version
double-counts kernel risk: a non-running fallback adds no-fix findings that
merely duplicate the running image's rows at a different version, plus
fix-available findings for CVEs the running kernel has already moved past. On
the F7 beta host (running `6.8.0-151-generic-64k`, with a `6.8.0-147-generic`
fallback still installed) the fallback alone produced thousands of such
findings, inflating the score with risk the host does not actually run.

So kernel CVE findings — with exposure state and score weight — are produced
only for the running kernel image, with its variant/ABI resolution, source-alias
handling and reboot-required logic unchanged (`docs/architecture.md` §Running
kernel is the only scored kernel image). The running image is the installed
running *binary* (`inv.Kernel.RunningBinaryPackage`), not every image at its
`(source, version)`: a sibling flavor built from the same source version (e.g.
`linux-image-6.8.0-151-generic` next to the running
`linux-image-6.8.0-151-generic-64k`) is a different installed image. Every
installed image binary other than the running one — the fallback and any such
same-version sibling — is listed as information only
(`Result.NonRunningKernelImages`): no exposure, no points, shown as a short
"Other installed kernel images (not scored)" line in the terminal and never on
the share card.

This remains fail-closed: if the running kernel cannot be resolved to a scorable
image (missing ABI, or a running binary that does not match an installed image
at the resolved source package and version), it still emits its single `UNKNOWN` finding
(§Uncertainty never means clean) so its risk stays visible — HFAI never silently
scores nothing — while the other installed images stay informational rather than
being scored against a guess.

## Uncertainty never means clean

- `UNKNOWN`, `PENDING`, and `IGNORED_NO_FIX` all contribute real,
  non-zero points (§Step 1/2) — they are never excluded from the sum and
  never treated as equivalent to `NOT_EXPOSED`.
- Beside the score, HFAI always shows a **Confidence** indicator computed
  from this scan's `resolved_ratio` (findings resolved to a state other
  than `UNKNOWN`, divided by findings checked) and feed freshness
  (`docs/architecture.md` §Offline cache). The conditions below are
  checked **in order**; the first one that matches wins — they are not
  independent ORs that could overlap:

  | Order | Confidence | Condition (proposed target, not measured) |
  |---|---|---|
  | 1 | LOW | a primary feed (OSV, OVAL) is unavailable (stale beyond 14 days / no usable cache), **or** `resolved_ratio < 0.70` |
  | 2 | MEDIUM | a primary feed is stale (48h – 14d), **or** `resolved_ratio < 0.90` |
  | 3 | HIGH | none of the above: primary feeds fresh (< 48h) and `resolved_ratio ≥ 0.90` |

  **Zero findings**: if a scan resolves zero findings, `resolved_ratio` is
  `0/0` and is excluded from the ratio clauses above — Confidence is then
  driven only by feed freshness/coverage (the feed-freshness clause in
  rows 1–2 still applies). Zero findings is never, on its own, read as
  HIGH confidence: absence of findings is not evidence of coverage, and a
  scan with no confirmed primary-feed coverage stays at MEDIUM or LOW even
  when nothing was found.

- **Freshness penalty/flag**: staleness never changes the numeric score
  directly — the score reflects what the currently-held data says. It
  always degrades Confidence (table above) and is always rendered as an
  explicit flag (e.g. "data is 9 days old"). Staleness is never silent.

## Explain output (illustrative, synthetic)

```
Score: 85 / 100        Level: CRITICAL        Confidence: MEDIUM (data 2d old)

  "This one doesn't wait for a quiet weekend — start with the findings below."

Why this score
  CVE-XXXX-XXXX   example-pkg   VULNERABLE_NO_FIX   base 55 x KEV 2.0 x no-verified-path 1.15
                                                      x no-fix 0.25 = 31.6, rank 1  -> 31.6 pts
                                                      (known exploited: yes; KEV floor applied: 85)
  CVE-YYYY-YYYY   other-pkg     VULNERABLE_FIX_AVAILABLE   base 5, rank 2 (x0.7)     -> 3.5 pts
  (12 more CVEs in other-pkg are listed but not ranked: one contribution per package)

Remediation (reported separately from exposure)
  example-pkg: no verified remediation path
  other-pkg:   fix available via apt
```

## Worked examples (all inputs clearly synthetic)

All findings in examples 1–5 are in different packages unless stated.

**Example 1 — single high-priority finding, fix available, no KEV.**
base 35 (`high`) × KEV 1.0 × remediation `AVAILABLE_APT` 1.0 = 35, capped
at 60 → 35. One finding: top5 = 35 × 1.0 = 35, tail = 0. `total` = 35.
No KEV floor. **Score 35 → MODERATE.**

**Example 2 — single critical finding, no fix yet, KEV = true, no verified remediation.**
base 55 (`critical`) × KEV 2.0 = 110 × remediation `NO_VERIFIED_PATH` 1.15
= 126.5 × no-fix 0.25 = 31.625, under the cap. One finding: top5 = 31.625,
tail = 0. `raw_score` = 32. KEV floor: `final_score` = max(32, 85) =
**85 → CRITICAL.** (With a fix available the factor is 1.0: 126.5, capped
at 60, raw 60, and the floor still gives 85.)

**Example 3 — flood of 12 low-priority findings in 12 packages, fix available, no KEV.**
Each: base 5 × 1.0 × 1.0 = 5, capped → 5. Sorted (all equal): top5 =
5 × (1.0+0.7+0.5+0.35+0.25) = 5 × 2.8 = 14. Remaining 7 findings sum =
7 × 5 = 35; tail = min(0.15 × 35, 15) = min(5.25, 15) = 5.25. `total` =
14 + 5.25 = 19.25 → round → 19. No KEV. **Score 19 → LOW.** (With the tail
capped at 15, any number of same-priority-5 packages with no modifiers
tops out at 14 + 15 = 29 — solidly within MODERATE, never CRITICAL.)

**Example 4 — three UNKNOWN findings, nothing else known.**
Each: base 10 (uncertainty floor) × KEV 1.0 (not flagged) × remediation
`UNKNOWN` 1.0 = 10, capped → 10. Three findings: top5 = 10 × (1.0+0.7+0.5)
= 10 × 2.2 = 22, tail = 0 (no rank ≥ 6). `total` = 22. **Score 22 → LOW**,
with **Confidence: LOW** (resolved_ratio = 0/3). The score is non-zero and
the confidence flag makes the uncertainty visible — it is never reported
as a clean LOW with no caveat.

**Example 5 — total assessment failure.** No feed source reachable and no
usable cache for any of them (`docs/architecture.md` §Total failure).
`ScoreResult.Unavailable = true`; no numeric score is produced at all.

**Example 6 — 12 low-priority findings in one package, fix available.**
Each is 5. One contribution per package: the package contributes 5.
top5 = 5, tail = 0. **Score 5 → LOW.** All 12 CVEs are still listed, and
one update resolves them.

**Example 7 — one high-priority finding with no fix yet.**
base 35 × remediation `UNKNOWN` 1.0 × no-fix 0.25 = 8.75. **Score 9 →
LOW.** It still counts (never 0); with a fix available it would be 35.

## Calibration

The no-fix factor and the one-per-package rule were set against a real
inventory: the Ubuntu 24.04 cloud image used in `docs/handoff.md` (664
packages, kernel 6.8.0-147, Canonical OSV and OVAL of 2026-11-19, 3,882
non-clean findings, 1,613 of them with no fix yet).

| Host | Before (flat, no factor) | Now |
|---|---:|---:|
| Cloud image with its pending updates | 100 CRITICAL | 100 CRITICAL |
| Kernel updated, other pending updates left (high-priority fixes in `apt`, `brotli`, `needrestart`) | 100 CRITICAL | 100 CRITICAL |
| Fully updated (only no-fix findings left) | 100 CRITICAL | 36 MODERATE |
| Fully updated, kernel no-fix findings excluded | 57 HIGH | 26 MODERATE |

On a fully updated host the capped tail is 15 of the 36 points: about a
hundred packages each carry a medium no-fix finding (3.75 points), so the
tail reaches its cap. The 0.25 factor is a starting point, not
a measured value: the private
beta (#11) should check it on real hosts and adjust it if fully updated
hosts land consistently in HIGH or LOW.

## Verdict and output language rule

**No profanity or insults, censored or not, in any verdict line, score
output, test, fixture, or share-card text** — this includes "softened"
forms like `f#ck`, `sh*t`, or similar, not just unredacted slurs/profanity.
The product name is `HFAI` / "How Fragile Am I?". It is clean, and it is
never reused as a word inside a verdict or output string. Humor should be
dry/witty, never mocking the user or any group. Issues #8, #9, and #10
must each include a test that checks verdict/output strings against a
small denylist (see `docs/backlog.md` acceptance criteria).

## Verdict lines

| Level | Line |
|---|---|
| LOW | "Low band for this scan — not a clean bill of health. Skim the findings below, especially anything still unresolved." |
| MODERATE | "Nothing's on fire, but the findings below are worth a look before they compound." |
| HIGH | "There's a real gap between you and 'fine.' Worth reading the findings below today." |
| CRITICAL | "This one doesn't wait for a quiet weekend — start with the findings below." |
| Could not assess | "HFAI couldn't get a clear picture this time — that's not good news, it's no news. Check your network and cache and try again." |

## What the score is not

- **Not a guarantee, and not "no exposure."** LOW is a score band, not an
  absence of findings — a scan can land in LOW with real findings still
  present (e.g. several `UNKNOWN` findings, see Example 4), so a low score
  must still be read alongside Confidence and the findings list. It never
  means the host is safe from everything, including unknown/zero-day
  issues, misconfiguration, or non-dpkg software (snaps, containers,
  manually built binaries).
- **Not a compliance rating.** It has no relationship to CIS, PCI-DSS,
  SOC 2, or any other audit framework.
- **Not a vulnerability count.** It is a weighted, capped, deterministic
  function of the findings HFAI has — two hosts with the same number of
  CVEs can get different scores, and that is by design.
- **A snapshot, not a forecast.** It reflects Canonical's published data
  at scan time, which can lag or be revised (`docs/feasibility.md` §Risks).

The default terminal view explains the leading factors in plain language. Use
`--detailed` for the score arithmetic, data-quality notes, and full priority
package list. These views do not change the score or JSON output.
