<p align="center"><img src="docs/assets/hero.png" alt="hfai: how fragile am i? — CVE exposure score for Ubuntu and Debian" width="100%"></p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
  <a href="https://github.com/jotadcc/hfai/actions/workflows/ci.yml?query=branch%3Amain"><img alt="CI" src="https://github.com/jotadcc/hfai/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/jotadcc/hfai/releases"><img alt="Release" src="https://img.shields.io/github/v/release/jotadcc/hfai"></a>
  <img alt="Platform: Ubuntu and Debian" src="https://img.shields.io/badge/platform-Ubuntu%20and%20Debian-E95420">
  <img alt="Language: Go" src="https://img.shields.io/badge/built%20with-Go-00ADD8">
</p>

<h3 align="center">One command. One honest number. Zero denial.</h3>

<p align="center">
  <b>HFAI</b> (<i>How Fragile Am I?</i>) is an open-source CLI that tells you how exposed your Linux (Ubuntu or Debian) machine is to known CVEs, using the vendor's own data instead of guesswork.
</p>

---

## Contents

- [What it is](#what-it-is)
- [Demo](#demo)
- [Why](#why)
- [Install](#install)
- [Usage](#usage)
- [Sample output](#sample-output)
- [How the score works](#how-the-score-works)
- [Data sources and their limits](#data-sources-and-their-limits)
- [The `--tracker-cross-check` flag](#the---tracker-cross-check-flag)
- [Privacy and the share card](#privacy-and-the-share-card)
- [Exit codes](#exit-codes)
- [Limitations](#limitations)
- [Supported distros and roadmap](#supported-distros-and-roadmap)
- [How it compares](#how-it-compares)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

## What it is

HFAI is a single, read-only Go binary for **Ubuntu 24.04, 25.10, 26.04 and 26.10**
and **Debian 11, 12 and 13** (amd64 and arm64 — see
[Supported distros and roadmap](#supported-distros-and-roadmap)
and [Limitations](#limitations)). It reads the packages installed
on the machine, checks them against the vendor's own data for your
Ubuntu or Debian release, and gives you:

- an **explainable score from 0 to 100**,
- a **level**: `LOW`, `MODERATE`, `HIGH` or `CRITICAL`,
- a **verdict** with a sense of humor, because bad news is easier to share when it is funny.

You get a number you can reason about and trace back to specific
findings, with no black-box "risk index".

## Demo

![Terminal recording of installing hfai, running hfai update, hfai scan (score 85 CRITICAL with synthetic CVE findings), and hfai share](docs/assets/hfai-demo.gif)

This is a demo with example (synthetic) findings, not a scan of a real host. The
asciicast source is in [`docs/assets/hfai-demo.cast`](docs/assets/hfai-demo.cast).

## Why

"Am I affected by this CVE?" sounds like a yes/no question. In practice it is surprisingly hard to answer:

- **Distros backport fixes.** Ubuntu and Debian often patch a vulnerability without bumping the upstream version. A tool that compares your package against the *upstream* fixed version can tell you that you are vulnerable when you are not.
- **"Unknown" is not "fine".** Vendors track CVEs in states such as *ignored*, *deferred*, *needs-triage* or *pending*. Collapsing these into "clean" gives you false comfort.
- **Exposed and fixable are different questions.** Knowing you are exposed is one thing. Knowing whether a fix is available to *your* machine is another (it may sit behind a different pocket or an Ubuntu Pro/ESM entitlement).
- **The news cycle is loud.** When a big CVE lands, you want a fast answer for your machine, not a 400-line report.

HFAI is built around those problems.

<p align="center"><i>Made with mate 🧉 and ❤️ from Argentina <img src="assets/flag-ar.svg" alt="Argentina flag" height="14" align="absmiddle"></i></p>

## Install

The official one-line installer and the release tarballs are the supported
ways to install HFAI. Current release: **v0.1.0**. See `docs/release.md`
for artifact names and how to verify them.

### Quick install

```bash
curl -fsSL https://raw.githubusercontent.com/jotadcc/hfai/main/install.sh | sh
```

The script supports Linux amd64 and arm64 only. It downloads the release
tarball and `sha256sum.txt` from the GitHub Release, verifies the SHA-256
checksum, and installs `hfai` to `/usr/local/bin` when run as root, or
`~/.local/bin` otherwise. `HFAI_INSTALL_DIR` overrides the destination. If
the destination is missing from `PATH`, it adds an export to the login shell’s
startup file under `HOME` (bash: `.bashrc`, zsh: `.zshrc`, otherwise
`.profile`). Open a new terminal or run the export shown to use it now.
Set `HFAI_NO_MODIFY_PATH=1` to skip the edit. The script never runs
`sudo`; for a system-wide install, elevate the shell on the right side:

```bash
curl -fsSL https://raw.githubusercontent.com/jotadcc/hfai/main/install.sh | sudo sh
```

Prefixing `curl` with `sudo` is not enough: that still runs `sh` as your
user, so the binary would land in `~/.local/bin`.

Optional environment variables must be set on the `sh` side of the pipe,
or they never reach the installer:

```bash
curl -fsSL https://raw.githubusercontent.com/jotadcc/hfai/main/install.sh | HFAI_VERSION=v0.1.0 sh
curl -fsSL https://raw.githubusercontent.com/jotadcc/hfai/main/install.sh | HFAI_INSTALL_DIR=/opt/bin sh
```

If you prefer not to pipe a script to `sh`, download the tarball from
[GitHub Releases](../../releases) and follow the manual steps below.

### Manual tarball install

Download the archive and checksums from the [GitHub Releases](../../releases)
page, verify, then move the binary onto your `PATH` (for example
`/usr/local/bin` or `~/.local/bin`):

```bash
curl -LO https://github.com/jotadcc/hfai/releases/download/v0.1.0/hfai_0.1.0_linux_amd64.tar.gz
curl -LO https://github.com/jotadcc/hfai/releases/download/v0.1.0/sha256sum.txt
# sha256sum.txt lists every release artifact; --ignore-missing checks the ones you downloaded.
sha256sum -c --ignore-missing sha256sum.txt
tar -xzf hfai_0.1.0_linux_amd64.tar.gz
# The archive contains the hfai binary, LICENSE, NOTICE and README.md.
mkdir -p ~/.local/bin
install -m 0755 hfai ~/.local/bin/hfai
# or, for a system-wide install:
#   sudo install -m 0755 hfai /usr/local/bin/hfai
# If you installed to ~/.local/bin and it is not already on your PATH:
#   export PATH="$HOME/.local/bin:$PATH"
hfai --version
hfai update
hfai
```

Use the `linux_arm64` tarball on ARM machines. See `docs/release.md` for
what each artifact contains, how to verify it, and the names `install.sh`
expects.

### `.deb` package

A `.deb` package is attached to each [GitHub Release](../../releases):

```bash
curl -LO https://github.com/jotadcc/hfai/releases/download/v0.1.0/hfai_0.1.0_amd64.deb
curl -LO https://github.com/jotadcc/hfai/releases/download/v0.1.0/sha256sum.txt
# sha256sum.txt lists every release artifact; --ignore-missing checks the ones you downloaded.
sha256sum -c --ignore-missing sha256sum.txt
sudo apt install ./hfai_0.1.0_amd64.deb

hfai --version
hfai update
hfai
```

Use `hfai_0.1.0_arm64.deb` on ARM machines. An APT repository is not
available; releases are `.deb` and tarball downloads only. See
`docs/release.md` for artifact names and how to verify them.

### `go install`

```bash
go install github.com/jotadcc/hfai/cmd/hfai@v0.1.0
```

This requires [Go](https://go.dev/doc/install) 1.27.3 or later (see `go.mod`).
It is only needed if you install this way or build from source; a released
`hfai` binary does not require Go.

### Build from source

Go is required only to compile HFAI from this repository, not to run a
released binary. Install Go 1.27.3 or later (see `go.mod`) by following the
[Go installation instructions](https://go.dev/doc/install), then:

```bash
git clone https://github.com/jotadcc/hfai
cd hfai
go build -o hfai ./cmd/hfai
./hfai --version
```

### After installing

The binary itself is small. The vulnerability database is downloaded
separately:

```bash
hfai update
hfai
```

Only one update can run at a time; a competing `hfai update` exits 1 with a
notice. Scans can continue during an update, while `hfai clean` waits for you
to retry after the update finishes. Locks are released automatically if a
process exits.

`hfai update` fills the local cache (about 250 MB on the first run). Then
`hfai` scans the machine. See [Data sources and their limits](#data-sources-and-their-limits)
for how that cache is kept.

## Usage

```
$ hfai --help
Usage: hfai [scan|share|update|clean] [flags]

Commands:
  scan       assess this host (default)
  share      create a share card
  update     download or refresh the local NVD (National Vulnerability Database, run by NIST)
  clean      delete the local NVD database (or the whole cache with --all)

Flags:
  --no-nvd               (scan) skip NVD severity enrichment
  --update               (scan) if no local NVD database is present, run update
                         without asking, then scan
  --quiet                (scan) suppress live scan and update progress
  --json                 (scan) output JSON
  --detailed             (scan) show the full explanation
  --no-color             (scan) disable color and icons
  --recent DURATION      (scan) filter by a positive number of days or hours (e.g. 7d)
  --tracker-cross-check  (scan) opt into the Ubuntu CVE Tracker cross-check (off by
                         default; Canonical states that API is a work in progress,
                         not intended for production/automated use — HFAI uses it
                         only as a fail-soft cross-check)
  --rescan               (share) ignore the saved scan and assess again
  -o, --output PATH      (share) write the card to PATH (default ./hfai-card.png)
  --yes                  (clean) do not ask for confirmation
  --all                  (clean) delete the entire HFAI feed cache, not only NVD
  --version, -version    print version information
  --help, -h             show this help
```

The intended flow is: install the binary → `hfai update` (downloads the NVD
knowledge base once) → `hfai scan` (never downloads NVD; it enriches from the
local database). A scan with no local NVD database still runs — it just leaves
NVD-only findings at the uncertainty floor and, when run interactively, offers
to fetch the database first.

| Command | What it does |
|---|---|
| `hfai` | Equivalent to `hfai scan`: assesses the host and prints the score, level and verdict |
| `hfai scan` | Runs the assessment explicitly. Never downloads NVD: it enriches from the local NVD database if present. If none is present and the terminal is interactive, it asks whether to run `hfai update` first; otherwise it continues without NVD and notes the gap |
| `hfai scan --update` | If no local NVD database is present, run `hfai update` without asking, then scan. With a database already present it just scans (staleness is a warning, not an automatic refresh) |
| `hfai scan --no-nvd` | Skips NVD CVSS severity enrichment for this scan (no prompt, no download). Scan-only — `hfai share --no-nvd` is rejected with a usage error (exit 1) |
| `hfai scan --quiet` | Suppresses the terminal activity indicator and live update progress on stderr. The indicator adapts to terminal width. |
| `hfai scan --json` | Writes a single JSON object to stdout instead of the terminal summary, with two top-level keys: `result` (the score — see `internal/score.Result`) and `findings` (the correlation findings — see `internal/correlate.Finding`). In `--json` mode HFAI never prompts; a missing NVD database is reported in the result coverage/notes. `--recent` only narrows the *terminal* summary; `--json` always includes every finding regardless of `--recent`. Scan-only — `hfai share --json` is rejected with a usage error (exit 1) |
| `hfai scan --detailed` | Shows data-quality notes, the full score breakdown, and all priority packages. JSON output is unchanged. |
| `hfai scan --no-color` | Disables terminal colors and icons. A non-empty `NO_COLOR` also disables them. |
| `hfai scan --recent 7d` | Narrows the *displayed* findings in the terminal summary to those disclosed in the last 7 days — the score itself is unchanged |
| `hfai scan --tracker-cross-check` | Opt in to the Ubuntu CVE Tracker cross-check (see [below](#the---tracker-cross-check-flag)); off unless passed |
| `hfai update` | Downloads or refreshes the local NVD JSON 2.0 yearly feeds, writing status to stderr and the final summary to stdout. The only command that contacts `nvd.nist.gov`. See [Limitations](#limitations) for what it downloads and the incremental behaviour |
| `hfai clean` | Deletes the local NVD database (`<cache>/nvd/`), reporting the space freed, after a confirmation prompt (skip with `--yes`) |
| `hfai clean --all` | Deletes the entire HFAI feed cache (OSV, OVAL, KEV, NVD, …), not only NVD |
| `hfai share` | Reuses the last scan (or runs a new one) and writes a shareable PNG card |
| `hfai share --rescan` | Forces a fresh scan instead of reusing the saved one |
| `hfai share -o PATH` | Writes the card to `PATH` instead of `./hfai-card.png` |
| `hfai --version` / `--help` | Version and help, and exit immediately |

Update status is written to stderr and the final summary to stdout. A progress bar with estimated time remaining is shown when stderr is a terminal and adapts to terminal resizing; non-interactive runs print plain status lines.

The subcommand, if given, must be the first argument; flags follow it
(e.g. `hfai scan --recent 7d`, not `hfai --recent 7d scan`).

The default view shows a concise score explanation, priority packages, a limited findings list, and a short data-quality warning when needed. Use `--detailed` for the full explanation, data-quality notes, and informational section. Both flags also work with the default command, for example `hfai --detailed --no-color`.

## Sample output

The excerpt below is **synthetic fixture output**, not a real host scan —
every CVE ID is `CVE-SYNTHETIC-000N` and every package name is a
placeholder (`pkg-N`) or a kernel source name used for illustration. It is
generated by running the real renderer against a fixture, not hand-written
— see [`examples/`](examples/) for the full output (including the
`--recent` view and the share card) and how to regenerate it.

```text
HFAI — CVE security check

Risk score: 85 / 100  CRITICAL
Confidence: MEDIUM
Critical 1   High 1   Medium 2

  This one doesn't wait for a quiet weekend — start with the findings below.

Warning: Some data is incomplete or out of date (see --detailed)

Why this score
  1. linux (CVE-SYNTHETIC-0001): high severity, the vendor lists a fix
  2. pkg-1 (CVE-SYNTHETIC-0003): critical severity, actively exploited, the
    vendor lists no fix yet
  3. pkg-4 (CVE-SYNTHETIC-0006): medium severity, the vendor lists a fix
  4. pkg-2 (CVE-SYNTHETIC-0004): low severity, fix status unknown

How to fix
  For packages with available fixes, check for updates:
    sudo apt update && sudo apt upgrade

  Priority packages
  linux: 2 CVEs, kernel ABI 0:6.8.0-149 or later within the validated kernel
    series
  pkg-1: 1 CVE, no fixed version known yet
  pkg-2: 1 CVE, no fixed version known yet
  pkg-4: 1 CVE, no fixed version known yet

Findings
  CVE-SYNTHETIC-0001 linux              vulnerable fix available high
  CVE-SYNTHETIC-0003 pkg-1              vulnerable no fix        critical
  CVE-SYNTHETIC-0002 linux              vulnerable fix available medium
  CVE-SYNTHETIC-0006 pkg-4              vulnerable fix available medium
  CVE-SYNTHETIC-0004 pkg-2              unknown                  low
```

## How the score works

At a high level:

1. HFAI lists the packages installed on the machine, keyed on their **source package** and version, and matches them against the vendor's own data for your Ubuntu or Debian release.
2. Each finding keeps its **exact state** (`VULNERABLE_FIX_AVAILABLE`, `VULNERABLE_NO_FIX`, `VULNERABLE_DEFERRED`, `IGNORED_NO_FIX`, `PENDING`, `UNKNOWN`, ...). Uncertain states are never turned into "clean".
3. Every finding gets base points from the vendor's priority (falling back to a CVSS base score when a feed carries one but no priority — see [Data sources and their limits](#data-sources-and-their-limits) for where CVSS does and doesn't come from today), then modifiers: known-exploited (CISA KEV) doubles it, a gated or unverified remediation path adds a little, and the absence of any fix at all discounts it — ease of fixing never discounts risk, only its absence does.
4. Findings are capped per-finding, then combined across packages with diminishing returns (so one outdated kernel with thousands of CVEs doesn't dominate the score on its own).
   - Only the **running kernel image** is scored. A host often keeps older fallback kernels installed; scoring those too would double-count kernel risk the machine isn't actually running. Other installed kernel images are listed for information only ("Other installed kernel images (not scored)") and carry no points. If the running kernel can't be resolved, it still shows up as `UNKNOWN` (never silently clean).
5. A **known-exploited, still-exposed** CVE (CISA KEV) always floors the score at 85+ (`CRITICAL`), regardless of what the rest of the math says.
6. The result is a **0–100 score** and a level: 0–24 `LOW`, 25–49 `MODERATE`, 50–79 `HIGH`, 80–100 `CRITICAL` — always shown with a **Confidence** (`HIGH`/`MEDIUM`/`LOW`) reflecting how much of the scan resolved to a definite state and how fresh the feed data is.

The full formula, every constant, and worked examples live in
[`docs/scoring.md`](docs/scoring.md) — this section is a summary, not the
spec. Vendor data (Canonical on Ubuntu, Debian on Debian) decides what's
affected or fixed; KEV and NVD enrich the picture but never overrule it.
Uncertainty is never treated as clean.

## Data sources and their limits

The vendor's own data is the authority (Canonical on Ubuntu, Debian on Debian); everything else only enriches it.

| Source | Role | Status in HFAI today |
|---|---|---|
| Ubuntu USN/LSN OSV feed | Primary: affected/fixed versions per release | Always fetched on Ubuntu |
| Ubuntu OVAL | Primary: installed-vs-fixed version comparison | Always fetched on Ubuntu |
| Ubuntu CVE Tracker JSON API | Cross-check for status nuance OSV/OVAL don't carry (`ignored`, `deferred`, `needs-triage`, `pending`) | **Opt-in**, off by default — see [below](#the---tracker-cross-check-flag) |
| Debian security-tracker JSON | Primary on Debian 12 and 13: status of record | Always fetched on Debian 12 and 13 |
| Debian OSV archive | Primary on Debian: affected/fixed versions. On Debian 11 this is the only Debian-published primary, because the tracker dropped bullseye | Always fetched on Debian |
| CISA KEV | Flags CVEs known to be exploited in the wild | Enabled |
| NVD | CVSS severity fallback / enrichment | Read from the **local** NVD database for findings without vendor severity; `hfai scan` never downloads it (`hfai update` does), and `--no-nvd` disables the enrichment |
| Launchpad (published-archive check) | Remediation evidence: is a fix actually live in a pocket right now | **Not enabled by the CLI.** Without it, remediation for a vulnerable finding usually reports as "fix path not verified" rather than confirming a specific `apt` source |
| Host `apt-cache policy` candidate check | Remediation evidence: is a fix selectable on *this* host | Not implemented |
| FIRST EPSS | Exploitation-probability score | **Not used in v0.1.0** |

See [`docs/data-sources.md`](docs/data-sources.md) for the detail behind
each source (URLs, formats, rate limits, licensing) and
[`docs/feasibility.md`](docs/feasibility.md) for the research behind these
choices.

## The `--tracker-cross-check` flag

`hfai scan --tracker-cross-check` (equivalently `hfai --tracker-cross-check`)
opts into querying the Ubuntu CVE Tracker JSON API as a cross-check. It is
**off by default** because Canonical states that API is a work in
progress and not intended for production or automated use — HFAI only
calls it as a fail-soft cross-check scoped to packages a primary feed
already reports as `needed`, never as a dependency of the scan.

- **On:** if the tracker reports `ignored` for a package/CVE that OSV/OVAL
  only report as `needed`, the finding becomes `IGNORED_NO_FIX` instead of
  `VULNERABLE_NO_FIX`. It is still scored (the same ×0.25 no-fix weight),
  and the KEV floor still applies to it — `ignored` is never "clean".
- **Off (default):** the tracker is never consulted; the same CVE stays
  `VULNERABLE_NO_FIX`, which scores identically.
- **Scope:** the cross-check skips kernel source packages (`linux`,
  `linux-signed*`, `linux-meta*`, `linux-hwe-*`, the cloud/hardware
  flavours) — they carry thousands of CVEs, one detail request each, and
  the running kernel's exposure is already established by OSV/OVAL.
- **Fail-soft and visible:** the tracker endpoint rejects a page larger
  than 20 CVEs, so HFAI paginates at that maximum. If a package's
  cross-check fails anyway (HTTP error, unparsable response, or network
  failure), the scan still scores from OSV/OVAL and the skipped
  cross-check is shown under **Data quality**, never silently dropped. It
  does not make the assessment unavailable.
- `hfai share` does not pass this flag: a share-triggered re-scan never
  enables the cross-check.

See `docs/architecture.md` §Cross-source conflict resolution for the full
policy.

## Privacy and the share card

- **The scan is local.** HFAI reads your installed dpkg packages on your
  own machine. Outbound HTTP calls go only to the public feed endpoints in
  `docs/data-sources.md`. A **`hfai scan`** fetches the vendor's primary
  feeds for the host — Ubuntu OSV and OVAL, or Debian OSV and (on Debian 12
  and 13) the Debian security-tracker JSON — and the CISA KEV catalog, and
  enriches severity from the
  **local** NVD database if one is present — it **never** contacts
  `nvd.nist.gov`. Downloading the NVD database is a separate, explicit step:
  **`hfai update`** is the only command that talks to
  `https://nvd.nist.gov/feeds/json/cve/2.0/` (no API key; it downloads whole
  yearly files, not a query, so no package names, versions, hostname or
  inventory are ever sent). The local package list, hostname and other
  host-identifying data are not sent by any command. `--no-nvd` skips the
  local NVD enrichment for a scan; the primary vendor feeds and KEV are still
  fetched. If you pass `--tracker-cross-check`, HFAI also queries the Ubuntu
  CVE Tracker with the *source package names* that a primary feed already
  reported as `needed` (as the `package` query parameter). It still does not
  send hostname, IP addresses, package versions, or the full inventory. The
  flag is off by default.
- **The share card is safe to post.** `hfai share` writes a vertical
  1080×1350 PNG, charcoal background, titled "My score", with the header
  `hfai_` / "HOW FRAGILE AM I?" / "CVE SECURITY CHECK". It may only ever
  contain: the numeric score and level, the verdict line, aggregate
  finding counts by severity tier, the HFAI version, a generation
  timestamp, the confidence/freshness flag, and (for example data only) an
  "Example data" marker. It never contains a hostname, IP/MAC address,
  username, file path, kernel version, OS/distribution/release version, or
  any installed package name or version.
- **Default output** is `./hfai-card.png` (change it with `-o`/`--output`).
- **The last scan is saved locally** at
  `$XDG_STATE_HOME/hfai/scan.json` (or `~/.local/state/hfai/scan.json` if
  that variable isn't set or is set to a relative path), in a 0700
  directory holding a single 0600 file, written atomically (temp file +
  rename), so `hfai share` can reuse it without a full re-scan. That file
  holds the score, level, verdict, counts and confidence needed to render
  the card — it does not store your full package inventory. For findings
  enriched by NVD, it does store the CVE ID, source package, installed
  version and CVSS provenance. That data is not limited to the file: it
  also appears in `hfai scan --json` output on stdout, and finding
  details can show up in the terminal summary. It never appears on the
  share card, whose allow-list (above) is unchanged.
- You decide what to share; HFAI does not post anything for you.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scored — any level, including `CRITICAL`. A bad result is not a program error |
| 1 | Usage error (bad flags/arguments) |
| 2 | System/inventory detection failed (e.g. unsupported OS, can't read dpkg state) |
| 3 | Assessment unavailable (no feed source and no usable cache); no numeric score is printed — `hfai share` still writes a card in this case |
| 4 | Unexpected internal or write error |

A failure to persist the scan to local storage is logged as a warning only
and never changes the exit code — the scan itself still succeeded.

## Limitations

- **Supported Ubuntu and Debian releases only (amd64/arm64).** Any other
  distro, a release outside the registry (including end-of-life releases
  a vendor no longer publishes usable data for), or an unsupported
  architecture fails system detection (exit code 2). An unknown distro or
  release gets a message naming every currently supported release, a
  rejected release gets its rejection reason, and an unsupported
  architecture is named in the error. Derivatives (Linux Mint, Pop!_OS,
  Kali, Raspberry Pi OS, ...) are not matched against their parent's feeds:
  `ID_LIKE` is ignored. See
  [Supported distros and roadmap](#supported-distros-and-roadmap).
- **Remediation evidence is incomplete.** Without Launchpad or a host
  `apt-cache policy` check, HFAI usually can't confirm that a fix is
  *actually* selectable on your machine right now; it reports "fix path
  not verified" instead of guessing.
- **FIRST EPSS (exploitation probability) is not used in v0.1.0.**
- **NVD is downloaded by `hfai update`, not by a scan.** The intended flow
  is install → `hfai update` → `hfai scan`. A `hfai scan` never contacts
  `nvd.nist.gov`: it enriches CVSS severity from the local NVD database if
  one is present, and otherwise leaves those findings at the uncertainty
  floor (noting the gap, and offering to run `update` when interactive).
  `hfai update` downloads every published NVD JSON 2.0 yearly feed from 2002
  through the current calendar year (plus any later year once NVD publishes
  it). As a measurement on 2026-12-01 (an illustration, not a guarantee):
  the 2002–2015 feeds were about 1–6 MB each compressed, 2024 about 25 MB,
  2025 about 26 MB, 2026 about 51 MB, totalling about 254 MB compressed.
  `update` prints the estimated download size before starting. After the
  first download, `update` retrieves changes through the NVD API in 30-day
  chunks and reuses intact yearly feeds. Missing or corrupt yearly feeds are
  repaired; `hfai update --full` rebuilds the entire database. If an update
  fails, the last published data remains available for scans. `hfai clean` frees the local NVD database (and
  `hfai clean --all` the whole cache). Use `hfai scan --no-nvd` to skip NVD
  enrichment entirely. See `docs/data-sources.md` §NVD JSON 2.0 yearly feeds.
- A low score is a score band, not a guarantee: it can still include real,
  unresolved findings (e.g. several `UNKNOWN` states). It says nothing
  about non-dpkg software (snaps, containers, manually built binaries) or
  misconfiguration. See `docs/scoring.md` §What the score is not.

## Supported distros and roadmap

| Order | Distro | Status |
|---|---|---|
| 1 | **Ubuntu 24.04**, 25.10, 26.04 and 26.10 (amd64, arm64) | Supported |
| 2 | **Debian 12 (bookworm) and 13 (trixie)** (amd64, arm64) | Supported |
| 3 | **Debian 11 (bullseye)** (amd64, arm64) | Supported, end-of-life |
| 4 | Amazon Linux 2023 | Planned |
| 5 | RHEL, Rocky Linux, AlmaLinux | Planned |
| 6 | Fedora, Arch Linux | Planned |

Ubuntu 25.10, 26.04 and 26.10 are fully assessed the same way as 24.04:
both OSV and OVAL are fetched and matched against the exact ecosystem
strings and file names `internal/distro`'s registry lists for each release.
Ubuntu 25.10 is past its standard support window and carries an
unsupported-release notice with a MODERATE score floor (`docs/scoring.md`
§End-of-life releases).

Debian 12 (bookworm) and 13 (trixie) are assessed from Debian's own data:
the security-tracker JSON (status of record) and the Debian OSV archive are
the two primary sources, reconciled the same way Ubuntu's OSV and OVAL are.
Debian OVAL is not used (it is generated from the same tracker data and
carries no DLAs), and Freexian ELTS is not used in v0.1.0. Debian 11
(bullseye) reached end of standard security support on 2026-08-31: it is
still scanned (from the Debian OSV `Debian:11` records, since the tracker
dropped bullseye), every finding is shown, and the result carries an
unsupported-release notice and a MODERATE score floor
(`docs/scoring.md` §End-of-life releases) — it is not treated as a coverage
gap. On Debian the running kernel is always reported as a single `UNKNOWN`
kernel finding in v0.1.0: HFAI does not yet collect the boot-time evidence
needed to prove which package-owned image is running.

Ubuntu releases Canonical no longer publishes usable vendor data for
(24.10, 25.04 at the time of writing) are rejected with a clear reason
rather than silently scored empty; `internal/distro` is the source of
truth for exactly which releases are supported right now.

Distribution: a `.deb` and a tarball in GitHub Releases from v0.1.0
onward; an APT repository is a later, not-yet-decided possibility.

Order and timing may change.

## How it compares

HFAI doesn't try to replace general-purpose scanners such as [Trivy](https://github.com/aquasecurity/trivy), [Grype](https://github.com/anchore/grype) or [debsecan](https://salsa.debian.org/security-tools-team/debsecan). They are mature tools with a much wider scope. HFAI has a narrower aim: a vendor-authoritative, backport-aware answer to "how exposed is *this Ubuntu or Debian host*?", with an explainable score and uncertain states kept visible. If you need to scan container images, SBOMs or many ecosystems, use those tools. They can sit alongside HFAI.

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for build/test/lint commands,
fixture policy, and branch/PR conventions. Issues and ideas are welcome;
please open an issue to discuss a larger change before sending a big pull
request.

## Security

See [`SECURITY.md`](SECURITY.md) for how to report a vulnerability.

## License

Licensed under the [Apache License 2.0](LICENSE). See [`NOTICE`](NOTICE) for attribution.

NVD updates use the CVE API after the initial download. Intact yearly feeds are
reused; `hfai update --full` explicitly rebuilds them. Failed updates exit 1
and leave the last completed generation available to scans.

During a scan, terminal stderr shows the current activity and elapsed time. Without a terminal (piped or non-interactive stderr, or `TERM=dumb`), a scan prints no activity lines; the plain status lines mentioned above are written only by `hfai update`.
