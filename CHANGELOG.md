# Changelog

All notable changes to HFAI are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

- Keep scan activity within the terminal width when resizing.

- Clear update progress correctly when the terminal is resized.

- Reject incomplete NVD generation manifests and direct users to rebuild them.
- Explain missing or damaged NVD yearly feeds and how to repair them.
- Show a live activity indicator during terminal scans.

- Show update progress and estimated time remaining on terminals.
- Show update progress on stderr with terminal-width-aware display and print the final summary on stdout.
- Suppress live update progress during scans with `--quiet` or `--json`.

- Avoid listing the cache root for default clean and treat preserved lock files as an empty cache.

- Keep NVD API keys on the original host across redirects, avoid creating cache locks for an empty cache, and report lock failures accurately.

- Serialize NVD updates with a separate lock and prevent cleaning during an update; scans remain concurrent.

- Reuse intact NVD yearly feeds and incrementally publish API changes; add `hfai update --full` for a complete rebuild.

- Improve installer PATH setup and explain NVD in user-facing text.
- Add a compact default scan summary, `--detailed` for the full breakdown, and `--no-color` for plain output. The plain-language “How to fix” section shows the update command for supported distributions when fixes are available.
- Read CVE-1999, CVE-2000, and CVE-2001 severity from the 2002 NVD yearly feed.
- Clarify the “How to fix” wording so a listed fix version is described as the distribution source-package version rather than an ambiguous “fixed upstream” version.

Nothing has been tagged yet. The following exists on `main` ahead of
v0.1.0:

### Added

- `hfai update`: explicit download and maintenance of the local NVD JSON
  2.0 yearly feeds (no API key). A cold update downloads every published
  yearly feed from 2002 through the current calendar year (discovering
  later years by probing their `.meta`), prints the estimated download size
  (sum of `gzSize`) before downloading, and keeps the existing per-year
  guarantees (atomic validated replacement, last-known-good fallback,
  compact index). Subsequent updates retrieve changes through the NVD CVE
  API in chunks and reuse intact yearly feeds. The manifest records coverage
  and local checksums; `hfai update --full` rebuilds all yearly feeds.
- `hfai clean` deletes the local NVD database (`<cache>/nvd/`) and reports
  the space freed, after a `[y/N]` confirmation (skip with `--yes`);
  `hfai clean --all` deletes the entire HFAI feed cache. Deletion never
  follows a symlink out of the resolved cache root.
- `hfai scan --update`: when no local NVD database is present, run the
  update without asking and then scan.

- `hfai scan` / bare `hfai`: system and dpkg inventory collection,
  correlation against Ubuntu's own CVE data (OSV feed and OVAL as primary
  sources, CVE Tracker as an opt-in cross-check via `--tracker-cross-check`,
  and CISA KEV enrichment), and an
  explainable 0–100 score with a LOW/MODERATE/HIGH/CRITICAL level and
  verdict.
- `hfai --recent DURATION`: view filter that narrows the terminal summary
  to recently disclosed CVEs without changing the underlying score.
- `hfai share`: renders a vertical 1080×1350 PNG share card from the most
  recent scan, restricted to a fixed allow-list of non-identifying fields
  (score, level, verdict, severity counts, version, timestamp,
  confidence/freshness flag).
- Local scan persistence (`internal/scanstore`) so `hfai share` can reuse
  the last scan without a full re-scan, with directory/file safety checks
  and a capped, schema-versioned on-disk format.
- Offline feed cache (`internal/cache`) under the XDG cache directory, with
  freshness metadata, conditional requests, and corruption recovery so a
  scan always proceeds using whatever cache is available.
- NVD JSON 2.0 yearly-feed CVSS fallback (`internal/feeds`) for findings
  with no Canonical priority or CVSS, with validated per-year caching
  (gzip size, uncompressed size and SHA-256 checked before replacing the
  cache), a compact per-year severity index, per-finding provenance in
  `--json` output and the saved scan, and a `--no-nvd` flag to skip it.
- `.goreleaser.yaml` and `nfpm` packaging producing `.deb` packages for
  `linux/amd64` and `linux/arm64`, with SHA-256 checksums for every
  release artifact.
- Ubuntu release support beyond 24.04: a static release registry
  (`internal/distro`) adds 25.10 (questing), 26.04 (resolute) and 26.10
  (stonking), detected the same way as 24.04 (exact `ID`/`VERSION_ID`/
  `VERSION_CODENAME` match, `ID_LIKE` ignored). 24.10 (oracular) and 25.04
  (plucky) are recognized and explicitly rejected: Canonical no longer
  publishes usable OSV/OVAL data for either. 25.10 is past standard
  security support; it is scanned normally (not a coverage gap) and every
  scan of it carries an unsupported-release notice and a MODERATE score
  floor (see below). Ubuntu 24.04 behaviour (states, weights, score) is
  unchanged.
- Debian 11 (bullseye), 12 (bookworm) and 13 (trixie) support on
  amd64/arm64. A family-aware feed provider (`internal/feeds`) assesses
  Debian from Debian's own data: the security-tracker JSON (status of
  record, streamed from the cache file keeping only the host codename and
  installed source packages) and the Debian OSV archive (`Debian:<major>`
  ecosystems, read from the zip through `io.ReaderAt` and filtered by
  package before decode). The two are reconciled like Ubuntu's OSV and
  OVAL: the more exposed reading wins, `not-affected` is a release-level
  verdict an affected OSV range can override, and DSA/DLA ids are kept as
  annotations. Debian `unimportant` findings are listed as informational
  with zero weight only under the guarded conditions in `docs/scoring.md`.
  Debian OVAL and Freexian ELTS are not used in v0.1.0.
- End-of-life score floor: a release past its standard support window
  (Ubuntu 25.10, Debian 11) is scanned normally and its final score is
  `max(computed, 25)` — the lowest MODERATE score — recorded in
  `Explain.eol_floor` and applied after the KEV floor. A score already at
  or above MODERATE (including one the KEV floor raised) is unchanged. The
  result carries an unsupported-release notice (terminal and JSON) and the
  share card shows a generic "unsupported release" marker with no release
  name, version or date.
- The OSV loader (`internal/feeds/osv.go`) matches each record against the
  target release's exact OSV ecosystem(s) from `internal/distro`'s
  registry instead of the two noble ecosystem literals it used to
  hard-code, so 25.10, 26.04 and 26.10 are now fully assessed against
  OSV, the same way 24.04 already was.

### Changed

- `hfai scan` no longer downloads NVD. NVD severity enrichment now reads
  only the local database built by `hfai update` (the compact per-year
  index, rebuilt from the validated `.gz` if needed, plus the
  modified/recent overlay) and makes no NVD network request. With no local
  database, an interactive scan (stdin and stderr are terminals, not
  `--json`) offers to run `hfai update` first; otherwise it continues
  without NVD, leaving those findings at the uncertainty floor and noting
  the gap in the summary, notes and `--json` coverage. A stale local base
  (coverage older than eight days, or with no update-state) is enriched from
  as-is with a staleness notice, never re-downloaded mid-scan. The
  first-scan "~250 MB NVD download" cost is gone from the scan path; it now
  belongs to the explicit `hfai update`.
- The expanded product name is now "How Fragile Am I?". The `hfai`
  command, Go module, and repository name are unchanged. The share-card
  header and README banner use the new wording. Policy docs no longer
  carve out an exception for the name; output stays fully clean.

### Documentation

- Added `install.sh`, an official Linux amd64/arm64 installer that
  downloads `hfai_<version>_linux_<arch>.tar.gz` and `sha256sum.txt`
  from a GitHub Release, verifies the SHA-256 checksum, and installs
  the binary to `/usr/local/bin` or `~/.local/bin`. The README documents
  the one-line installer, the manual tarball path (download, verify,
  install), and the install → `hfai update` → scan flow. The script
  only works once a public v0.1.0 release exists; until then, build
  from source. Offline tests live in `scripts/test-install.sh`. Artifact
  names follow the existing GoReleaser contract in `docs/release.md`.
- Rewrote `README.md` to describe the CLI as it actually behaves on
  `main` (install, usage, scoring summary, data sources and their current
  gaps, `--tracker-cross-check`, share-card privacy, exit codes,
  limitations), removing the earlier "planned interface"/mockup framing
  for features that already ship.
- Added `CONTRIBUTING.md` (build/test/lint, fixture policy, branch/PR
  conventions) and trimmed `AGENTS.md` to point at it instead of
  duplicating it.
- Added `SECURITY.md` describing how to report a vulnerability via
  GitHub's private vulnerability reporting.
- Added `examples/` (a synthetic terminal summary, its `--recent` view,
  and a share-card PNG marked "Example data") plus `hack/gen-examples`,
  the generator that produces them from the same fixture
  `internal/render`'s golden tests use.
- Closed several README/CONTRIBUTING gaps against `main`: documented
  `--no-nvd` and `--json` in the Usage table, added NVD to the default
  outbound feed list and the local scan-persistence details in Privacy
  and the share card, noted the first-scan NVD download cost, corrected
  the hero image alt text and the supported-distros roadmap wording, and
  removed the stale "optional NVD API key" example from
  `CONTRIBUTING.md`.
- Corrected the README privacy bullet on saved scan data: the NVD
  provenance stored in `scan.json` is not limited to that file, since
  `hfai scan --json` and the terminal summary can also surface finding
  details; the share card is unaffected. Also documented that the
  `~/.local/state/hfai/scan.json` fallback applies both when
  `XDG_STATE_HOME` is unset and when it is set to a relative path, and
  fixed the roadmap table so Ubuntu 24.04 LTS is listed only as
  Supported, not also as Planned.
- None of this makes the repository public or tags a release; see
  `docs/backlog.md` #13 for what's still owner-gated.

### Notes

- No release has been tagged. Everything above is unreleased and subject
  to change before v0.1.0.
- Whether release checksums are also signed is an open decision for the
  repository owner (see `docs/architecture.md` §Packaging).
