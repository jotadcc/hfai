# Release notes template

Copy this into the GitHub Release body for a new tag and fill in each
section. Keep the tone factual; avoid hype and avoid anything on the
output-language denylist (`docs/scoring.md` §Verdict and output language
rule).

## Highlights

- One or two sentences on what this release adds or changes, written for
  someone deciding whether to upgrade.
- Call out any behavior change that affects exit codes, flags, or the
  installed file layout.

## Security data sources

- List the feeds this build was correlated against and their status for
  this release (e.g. Ubuntu USN/LSN OSV feed, Ubuntu OVAL, Ubuntu CVE
  Tracker cross-check, CISA KEV, NVD).
- Note any change to how a source is used (e.g. a new opt-in flag, a
  change to the cross-check behavior).

## Known limitations

- Supported platform and architectures for this build (Ubuntu 24.04, 25.10, 26.04 and 26.10,
  amd64/arm64; 25.10 has an end-of-life notice and MODERATE floor).
- Anything explicitly out of scope for this release (e.g. Ubuntu 24.10 and 25.04, other distributions, EPSS integration).
- Any open question carried from `docs/architecture.md` that affects this
  release (e.g. checksum signing not yet decided).

## Verification (checksums)

```bash
sha256sum -c sha256sum.txt
```

Every artifact listed in `sha256sum.txt` should report `OK` before you
install it.

## Install

One-line installer (Linux amd64/arm64; verifies `sha256sum.txt`):

```bash
curl -fsSL https://raw.githubusercontent.com/jotadcc/hfai/main/install.sh | sh
# optional: HFAI_VERSION=vX.Y.Z curl -fsSL ... | sh
hfai update
hfai
```

`.deb` packages (amd64/arm64):

```bash
# amd64
curl -LO https://github.com/jotadcc/hfai/releases/download/vX.Y.Z/hfai_X.Y.Z_amd64.deb
sudo apt install ./hfai_X.Y.Z_amd64.deb

# arm64
curl -LO https://github.com/jotadcc/hfai/releases/download/vX.Y.Z/hfai_X.Y.Z_arm64.deb
sudo apt install ./hfai_X.Y.Z_arm64.deb
```

## Upgrade notes

- How to upgrade from the previous release (usually: download the new
  `.deb` and `apt install ./...` over the old one).
- Any change to on-disk state (`$XDG_STATE_HOME/hfai/scan.json`) or cache
  (`$XDG_CACHE_HOME/hfai`) format that requires a one-time re-scan or cache
  clear.
