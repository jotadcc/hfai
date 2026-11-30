# Changelog

All notable changes to HFAI are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

Nothing has been tagged yet. The following exists on `main` ahead of
v0.1.0:

### Added

- `hfai scan` / bare `hfai`: system and dpkg inventory collection,
  correlation against Ubuntu's own CVE data (OSV feed and OVAL as primary
  sources, CVE Tracker as an opt-in cross-check via `--tracker-cross-check`,
  and CISA KEV enrichment — NVD per-CVE enrichment exists in
  `internal/feeds` but `cmd/hfai` does not wire it in yet), and an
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

- The expanded product name is now "How Fragile Am I?". The `hfai`
  command, Go module, and repository name are unchanged. The share-card
  header and README banner use the new wording. Policy docs no longer
  carve out an exception for the name; output stays fully clean.

### Documentation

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
- None of this makes the repository public or tags a release; see
  `docs/backlog.md` #13 for what's still owner-gated.

### Notes

- No release has been tagged. Everything above is unreleased and subject
  to change before v0.1.0.
- Whether release checksums are also signed is an open decision for the
  repository owner (see `docs/architecture.md` §Packaging).
