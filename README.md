<p align="center">
  <img src="assets/banner.png" alt="How F#cked Am I? (hfai): know how exposed you are to known CVEs" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
  <img alt="Status: in development" src="https://img.shields.io/badge/status-in%20development-orange">
  <img alt="Pre-release" src="https://img.shields.io/badge/release-pre--release-lightgrey">
  <img alt="Platform: Ubuntu 24.04 LTS" src="https://img.shields.io/badge/platform-Ubuntu%2024.04%20LTS-E95420">
  <img alt="Language: Go" src="https://img.shields.io/badge/built%20with-Go-00ADD8">
</p>

<h3 align="center">One command. One honest number. Zero denial.</h3>

<p align="center">
  <b>HFAI</b> (<i>How F#cked Am I?</i>) is an open-source CLI that tells you how exposed your Ubuntu machine is to known CVEs, using the vendor's own data instead of guesswork.
</p>

> [!IMPORTANT]
> **HFAI is in development and has no release yet.** Everything below describes the planned behavior of v0.1.0 unless it says otherwise. Features marked 🚧 are not built yet. Private beta is planned for around **Dec 10, 2026** and v0.1.0 for around **Dec 17–20, 2026**. Those are targets, not promises.

---

## Contents

- [What it is](#what-it-is)
- [Why](#why)
- [Features](#features)
- [Quick start](#quick-start)
- [Usage](#usage)
- [Sample output](#sample-output)
- [How the score works](#how-the-score-works)
- [Data sources](#data-sources)
- [Privacy](#privacy)
- [Supported distros and roadmap](#supported-distros-and-roadmap)
- [How it compares](#how-it-compares)
- [Contributing](#contributing)
- [License](#license)

## What it is

HFAI is a single Go binary for **Ubuntu 24.04 LTS** (amd64 and arm64). It reads the packages installed on the machine, checks them against what Canonical says about each CVE for your release, and gives you:

- an **explainable score from 0 to 100**,
- a **level**: `LOW`, `MODERATE`, `HIGH` or `CRITICAL`,
- a **verdict** with a sense of humor, because bad news is easier to share when it is funny.

You get a number you can reason about and trace back to specific findings, with no black-box "risk index".

## Why

"Am I affected by this CVE?" sounds like a yes/no question. In practice it is surprisingly hard to answer:

- **Distros backport fixes.** Ubuntu often patches a vulnerability without bumping the upstream version. A tool that compares your package against the *upstream* fixed version can tell you that you are vulnerable when you are not.
- **"Unknown" is not "fine".** Vendors track CVEs in states such as *ignored*, *deferred*, *needs-triage* or *pending*. Collapsing these into "clean" gives you false comfort.
- **Exposed and fixable are different questions.** Knowing you are exposed is one thing. Knowing whether a fix is available to *your* machine is another (it may sit behind a different pocket or an Ubuntu Pro/ESM entitlement).
- **The news cycle is loud.** When a big CVE lands, you want a fast answer for your machine, not a 400-line report.

HFAI is built around those problems.

<p align="center"><i>Made with mate 🧉 and ❤️ from Argentina <img src="assets/flag-ar.svg" alt="Argentina flag" height="14" align="absmiddle"></i></p>

## Features

> 🚧 Planned for v0.1.0. Nothing here is released yet.

- 🎯 **Vendor-authoritative.** Canonical's data decides whether a package is affected or fixed. NVD and CISA KEV enrich the picture, and they never overrule the vendor.
- 🩹 **Backport-aware.** Your installed version is compared with Ubuntu's *fixed* version for your release, using Debian version-comparison rules, not upstream version numbers.
- 🧭 **Honest about uncertainty.** `ignored`, `deferred`, `needs-triage`, `pending` and unrecognized states are never reported as clean.
- 🔀 **Exposure and remediation are separate.** First "are you exposed?", then, as a separate answer, "is a fix available to this machine?".
- 🔍 **Explainable score.** 0–100 with LOW / MODERATE / HIGH / CRITICAL levels. Every point can be traced to a finding.
- 🕒 **Recent-CVE mode.** `hfai --recent 7d` focuses on what was disclosed lately.
- 🖼️ **Shareable card.** `hfai share` renders a vertical 1080×1350 (4:5) PNG card, easy to read on a phone, with no sensitive host data.
- 🏠 **Local-first.** The scan runs on your machine and reads your installed dpkg packages locally.
- 📦 **Single binary.** Built in Go, shipped for amd64 and arm64.

## Quick start

> 🚧 **Not available yet.** The packages below ship with **v0.1.0** (planned around Dec 17–20, 2026). The commands are a preview of the intended install flow. The version is a placeholder.

A `.deb` package will be attached to each [GitHub Release](../../releases):

```bash
# Planned: available at v0.1.0. X.Y.Z is a placeholder.
curl -LO https://github.com/jotadcc/hfai/releases/download/vX.Y.Z/hfai_X.Y.Z_amd64.deb
sudo apt install ./hfai_X.Y.Z_amd64.deb

hfai --version
hfai
```

Use the `arm64` package on ARM machines. An APT repository is planned for later, so you can get updates through `apt`.

## Usage

> 🚧 Planned interface for v0.1.0.

```bash
hfai                 # run the default assessment and print your score and verdict
hfai scan            # run the scan explicitly
hfai --recent 7d     # focus on CVEs disclosed in the last 7 days
hfai share           # render a vertical 1080×1350 PNG card with no sensitive host data
hfai --version       # print the version
hfai --help          # list commands and flags
```

| Command | What it does |
|---|---|
| `hfai` | Scores your machine and prints the verdict |
| `hfai scan` | Runs the scan |
| `hfai --recent 7d` | Narrows the view to recently disclosed CVEs |
| `hfai share` | Creates a shareable PNG card |
| `hfai --version` / `--help` | Version and help |

## Sample output

> ⚠️ **Illustrative mockup, not real data.** This is a sketch of the intended look. It is not produced by a real run, and the CVE IDs, packages and numbers are fake placeholders. The final format may differ.

```text
$ hfai

  How F#cked Am I?                              (illustrative mockup, not real data)
  ──────────────────────────────────────────────────────────────────────────────
  Score: NN / 100        Level: LEVEL

  "<a humorous verdict goes here>"

  Why this score
    • CVE-XXXX-XXXX   example-package   exposed, fix available      (known exploited: yes/no)
    • CVE-XXXX-XXXX   example-package   exposed, no fix yet
    • CVE-XXXX-XXXX   example-package   status unknown, not counted as clean

  Remediation (reported separately from exposure)
    • example-package: fix available for this machine
    • example-package: could not verify a remediation path
```

## How the score works

At a high level:

1. HFAI lists the packages installed on the machine and keys them on their **source package** and version.
2. It matches them against Canonical's data for your Ubuntu release to find which CVEs apply.
3. Each finding keeps its **exact state**. Uncertain states are never turned into "clean".
4. Findings are weighed into a **0–100 score** and a level (`LOW`, `MODERATE`, `HIGH`, `CRITICAL`). Enrichment signals, such as whether a CVE is known to be exploited (CISA KEV), are planned to inform the weighting. Exploit probability (EPSS) comes later.
5. The score always comes with the findings behind it, so you can see why you got that number.

> 🚧 The full scoring specification is coming in `docs/`. Until it lands, treat the description above as direction, not a contract.

## Data sources

Canonical's vendor data is the authority. The other sources only enrich it.

| Source | Role | Status |
|---|---|---|
| Ubuntu USN / LSN security notices (OSV feed) | Primary source for affected and fixed versions | Planned for v0.1.0 |
| Ubuntu OVAL | Primary source; checks the installed version against the fixed version | Planned for v0.1.0 |
| Ubuntu CVE Tracker | Cross-check for status detail that the feeds don't carry (`ignored`, `deferred`, `needs-triage`, `pending`). Canonical marks this API as not intended for automation, so HFAI uses it sparingly | Planned for v0.1.0 |
| CISA KEV | Flags CVEs known to be exploited in the wild | Planned for v0.1.0 |
| NVD | Severity and CVE metadata | Planned for v0.1.0 |
| FIRST EPSS | Exploitation probability | Later |

For the research behind these choices, see [`docs/feasibility.md`](docs/feasibility.md) and [`docs/data-sources.md`](docs/data-sources.md).

## Privacy

- **The scan is local.** HFAI reads your installed dpkg packages on your own machine.
- **The share card is safe to post.** `hfai share` creates a vertical 1080×1350 PNG with **no hostnames, no IP addresses, no package lists and no OS or distribution version**.
- You decide what to share. HFAI does not post anything for you.

## Supported distros and roadmap

| Order | Distro | Status |
|---|---|---|
| 1 | **Ubuntu 24.04 LTS** (amd64, arm64) | 🚧 In development, first target |
| 2 | Ubuntu 22.04 LTS and 26.04 | Planned |
| 3 | Debian 12 and 13 | Planned |
| 4 | RHEL, Rocky Linux, AlmaLinux | Planned |
| 5 | Amazon Linux 2023 | Planned |
| 6 | Fedora, Arch Linux | Planned |

Distribution: a `.deb` in GitHub Releases for v0.1.0, and an APT repository later.

Order and timing may change.

## How it compares

HFAI doesn't try to replace general-purpose scanners such as [Trivy](https://github.com/aquasecurity/trivy), [Grype](https://github.com/anchore/grype) or [debsecan](https://salsa.debian.org/security-tools-team/debsecan). They are mature tools with a much wider scope. HFAI has a narrower aim: a vendor-authoritative, backport-aware answer to "how exposed is *this Ubuntu host*?", with an explainable score and uncertain states kept visible. If you need to scan container images, SBOMs or many ecosystems, use those tools. They can sit alongside HFAI.

## Contributing

HFAI is pre-release, so the codebase and conventions are still taking shape. Issues and ideas are welcome. Please open an issue to discuss a change before sending a large pull request. Contribution guidelines will be added as the project settles.

## License

Licensed under the [Apache License 2.0](LICENSE). See [`NOTICE`](NOTICE) for attribution.
