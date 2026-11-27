# OSV beta fixtures

These are trimmed public Canonical OSV records used by the beta regression
tests (`docs/beta/amd64-2026-11-20.md` and `docs/beta/arm64-2026-11-26.md`).
They contain no host identifiers.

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

## `UBUNTU-CVE-2024-6716-withdrawn-noble-tiff.json`

A canonical OSV CVE record carrying a top-level `withdrawn` timestamp (the
entry was retracted by Canonical). Used by `internal/feeds`
`TestBetaWithdrawnOSVRecordEmitsNoAdvisory` and
`TestBetaWithdrawnOSVRecordSkippedInArchive` (F6). Before the fix HFAI
ignored `withdrawn` and reported tiff `4.5.1+git230720-4ubuntu2.5` as
`VULNERABLE_FIX_AVAILABLE` from the bogus `{"fixed":"2024-08-16"}` range,
although the Ubuntu CVE tracker says tiff is not-affected in noble.

- Public source:
  `https://security-metadata.canonical.com/osv/osv-all.tar.xz`, path
  `osv/cve/2024/UBUNTU-CVE-2024-6716.json`.
- Captured: 2026-11-26 (arm64 private beta).
- Trimmed: reduced to the single noble `tiff` `affected` entry, the
  `details` field removed, and `references` cut to the first one; the
  top-level `withdrawn` timestamp and everything else the test reads is kept
  verbatim from the public record.
