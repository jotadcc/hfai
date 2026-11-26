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
  CISA KEV and NVD enrichment), and an explainable 0–100 score with a
  LOW/MODERATE/HIGH/CRITICAL level and verdict.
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

### Notes

- No release has been tagged. Everything above is unreleased and subject
  to change before v0.1.0.
- Whether release checksums are also signed is an open decision for the
  repository owner (see `docs/architecture.md` §Packaging).
