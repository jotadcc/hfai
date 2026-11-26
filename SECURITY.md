# Security policy

## Scope

This policy covers the HFAI CLI in this repository: a read-only Go
program for Ubuntu 24.04 LTS (amd64, arm64) that reads local dpkg state
and makes outbound HTTP requests only to public CVE feed endpoints (see
`docs/architecture.md` §Security and privacy). No release has been
tagged yet; the repository is also not yet public, so reports should
currently come from people the maintainer has already given access to.

## Reporting a vulnerability

Please report security issues through
[GitHub's private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing/privately-reporting-a-security-vulnerability)
for this repository (the repository's **Security** tab → **Report a
vulnerability**). This opens a private advisory visible only to the
maintainer and keeps details out of public issues until a fix is ready.

Please do not open a public GitHub issue for a suspected vulnerability.

<!-- TODO(owner): add a secondary contact channel here if GitHub private
     vulnerability reporting is ever unavailable or insufficient. Do not
     publish a personal email address in this file. -->

## What to include

- The HFAI version or commit, and the OS/architecture you ran it on.
- Steps to reproduce, and what you expected vs. observed.
- Whether the issue involves local data (e.g. the on-disk scan at
  `$XDG_STATE_HOME/hfai`) or a network interaction with a feed source.

## Scope notes

- HFAI does not accept untrusted input beyond the local dpkg database and
  the public feed responses described in `docs/data-sources.md`; issues in
  parsing either are in scope.
- Supply-chain concerns about release artifacts (checksums, packaging) are
  in scope once `docs/release.md`'s process has produced a tagged release;
  nothing has been tagged as of this writing.
