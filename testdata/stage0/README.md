# Stage 0 fixtures

Real, trimmed excerpts retrieved **2026-11-19** while doing the Stage 0 feasibility
assessment (see `../../docs/feasibility.md` and `../../docs/data-sources.md`). Every
file is a verbatim (or truncated-for-size) copy of a live response; nothing here is
synthetic unless explicitly marked. These are meant to become Go test fixtures in a
later stage — do not hand-edit field values, only trim array/string length.

## ubuntu-cve-tracker/ — `https://ubuntu.com/security/cves/<CVE-ID>.json`

Per-CVE detail from the Ubuntu CVE Tracker web API. Full, untrimmed responses.

| File | Source package | noble status | fixed version (noble) |
|---|---|---|---|
| CVE-2024-11003.json | needrestart | released | 3.6-7ubuntu4.3 |
| CVE-2026-124757.json | needrestart | released | 3.6-7ubuntu4.6 |
| CVE-2026-121876.json | systemd | deferred | (none — description holds a deferral date) |
| CVE-2024-3094.json | xz-utils | not-affected | n/a (vulnerable code never reached a released archive) |
| CVE-2026-97699.json | mistune | needs-triage | (none yet) |

Retrieved with: `curl https://ubuntu.com/security/cves/<id>.json`

These are saved snapshots as of their retrieval date (2026-11-19), not a standing
record of current status. In particular, `CVE-2026-124757.json`'s `released`
status is a point-in-time capture — Canonical's live record for a CVE can be
revised after capture (re-triage, further backports, corrections). Do not treat
this fixture as proof of the CVE's current status; re-query
`https://ubuntu.com/security/cves/CVE-2026-124757.json` live before relying on it
for any remediation decision.

## ubuntu-usn-osv/ — `https://ubuntu.com/security/notices.json` and the OSV export in
`https://github.com/canonical/ubuntu-security-notices` (also mirrored as a tarball at
`https://security-metadata.canonical.com/osv/osv-all.tar.xz`, CC-BY-SA 4.0 per the
`LICENSE` file at that same path)

- `notices-sample.json` — first 2 records of `notices.json?limit=2`, full/untrimmed.
- `USN-9151-1.json` — OSV record for USN-9151-1 (needrestart / CVE-2026-124757).
  Shows the `Ubuntu:24.04:LTS` (main archive, noble) ecosystem next to
  `Ubuntu:Pro:*` (ESM) ecosystems for the same source package. Full/untrimmed.
- `USN-9150-1.json` — OSV record for USN-9150-1 (swupdate): every affected entry
  is `Ubuntu:Pro:*` with `distro=esm-apps/<codename>` in the purl and a `+esmN`
  version suffix. This establishes that *this advisory's* fix channel is
  ESM-only — it does not by itself establish that `swupdate` never existed, or
  never ships, in the main noble archive; confirming that would require checking
  the archive directly (e.g. Launchpad or `packages.ubuntu.com` for noble), which
  was not done for this fixture. Full/untrimmed.
- `LSN-0113-1.json` — Livepatch Security Notice OSV record, retrieved from
  `osv/lsn/LSN-0113-1.json`. The `versions` arrays were truncated to 5 entries each
  (originally hundreds of kernel ABI versions) — truncation marked inline with a
  `"... (truncated, see full file upstream) ..."` sentinel.

## ubuntu-oval/ — `https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2`

`noble-cve-oval-excerpt-CVE-2024-11003.xml` is a hand-trimmed excerpt of the full
11.8 MB / 278 MB-decompressed noble CVE OVAL feed (retrieved whole, then trimmed).
It contains exactly one `<definition>` (CVE-2024-11003 / needrestart) plus the
`<test>`/`<object>`/`<state>` triple it references — the minimum self-contained unit
needed to evaluate "installed dpkg EVR < fixed EVR" logic. Note OVAL expresses fixed
status purely as a version-comparison predicate; it does not carry the
needs-triage/deferred/ignored/pending labels the CVE-tracker JSON has — none of
which may be read as "not exposed" (see `../../docs/feasibility.md`).

## nvd/ — `https://services.nvd.nist.gov/rest/json/cves/2.0`

`CVE-2024-3094.json` — full response for `?cveId=CVE-2024-3094`, NVD API 2.0 format.

## cisa-kev/ — `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`

`kev-sample.json` — first 5 of 1786 entries from the full catalog (full catalog is
~1.86 MB, `catalogVersion: 2026.11.18`, retrieved 2026-11-19).

## first-epss/ — `https://api.first.org/data/v1/epss`

`epss-CVE-2024-3094.json` — full response for `?cve=CVE-2024-3094`.

## dpkg/ — local `dpkg-query` output (this sandbox, Debian 13/trixie — field semantics
are identical on Ubuntu 24.04/noble since both use dpkg)

`dpkg-query-sample.txt` — pipe-separated
`${binary:Package}|${Version}|${Architecture}|${source:Package}|${source:Version}|${db:Status-Abbrev}`
rows. First three rows captured live via
`dpkg-query -W -f='${binary:Package}|${Version}|${Architecture}|${source:Package}|${source:Version}|${db:Status-Abbrev}\n' bash coreutils dpkg`.
The remaining three rows (acl, bsdutils, cpp) were copied from the same live
`dpkg-query -W` output on this machine and demonstrate, with real version strings,
why `${Version}` (binary) must never be compared against a source-package fixed
version: binNMU suffixes (`+b1`), epoch mismatches (`1:...` on the binary but not the
source), and completely decoupled versioning schemes (`cpp` binary version `4:14.2.0-1`
built from source package `gcc-defaults` version `1.220`).
