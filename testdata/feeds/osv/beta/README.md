# OSV beta fixtures

These are trimmed public Canonical OSV records used by the amd64 beta
regression tests (`docs/beta/amd64-2026-11-20.md`). They contain no host
identifiers.

## `LSN-0113-1-noble-pro-minimal.json`

A Livepatch Security Notice, used by
`internal/feeds` `TestBetaLivepatchNoticeIsNotContradictory` (F1).

- Public source:
  `https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/osv/lsn/LSN-0113-1.json`
  (also in the bulk tarball at
  `https://security-metadata.canonical.com/osv/osv-all.tar.xz`).
- Captured: 2026-11-20 (amd64 private beta, issue #11).
- Trimmed: the long per-release `versions` list of the single `affected`
  entry was removed; everything the test reads (`id`, the `affected` package
  `ecosystem`/`purl`, the `ranges` events and `ecosystem_specific`) is kept
  verbatim from the public record.
