# Ubuntu release fixtures (questing, resolute, stonking)

Small real captures cut by `hack/cut-fixtures/ubuntu-releases.py` on
2026-11-27 from the live Canonical feeds (see `internal/distro` for the
registry these releases came from). Each `<codename>/` directory has:

- one real OSV record for the release's main archive ecosystem, trimmed to
  the single matching `affected` entry with its `versions` list dropped
  (not read by `internal/feeds/osv.go`'s `osvAffected`; same trim as
  `testdata/feeds/osv/beta`'s fixtures). Source:
  `https://security-metadata.canonical.com/osv/osv-all.tar.xz`.
- one real OVAL `vulnerability` definition plus the single `dpkginfo_test`/
  object/state it references, bzip2-compressed, same shape as
  `testdata/feeds/oval/com.ubuntu.noble.cve.oval-excerpt-CVE-2024-11003.xml.bz2`.
  Source: `https://security-metadata.canonical.com/oval/com.ubuntu.<codename>.cve.oval.xml.bz2`.

| Codename | OSV record | OVAL CVE |
|---|---|---|
| questing | `UBUNTU-CVE-2026-57964.json` (`Ubuntu:25.10`) | CVE-2025-52534 (amd64-microcode) |
| resolute | `USN-8424-1.json` (`Ubuntu:26.04:LTS`) | CVE-2026-63347 (suricata-update) |
| stonking | `UBUNTU-CVE-2026-62157.json` (`Ubuntu:26.10`) | CVE-2026-124757 (needrestart) |

`resolute/oddity-UBUNTU-CVE-2026-7246.json` additionally carries the bare
`Ubuntu:26.04` ecosystem (no `:LTS` suffix) next to `Ubuntu:26.04:LTS` above
-- the exact-match oddity `internal/distro.go`'s `OSVEcosystem` doc comment
warns about: a handful of records under the LTS release's bare `X.Y` name
that a loose/prefix ecosystem match would wrongly fold into the LTS stream.

Re-running the script against the same archive snapshot reproduces these
files byte-for-byte (smallest matching real record/definition, ties broken
by id).
