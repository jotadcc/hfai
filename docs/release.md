# HFAI — Release process

How a tagged build turns into checksummed `.deb` packages for `linux/amd64`
and `linux/arm64`. See `docs/architecture.md` §Packaging for the design
decision and `docs/backlog.md` #12 for the open question this leaves for
the owner.

## Overview

Releases are built by [GoReleaser](https://goreleaser.com) (v2 config,
`.goreleaser.yaml`) using [`nfpm`](https://nfpm.goreleaser.com) for `.deb`
packaging. The committed GitHub Actions release workflow runs when the **owner**
(jotadcc) pushes a `v*` tag and creates a draft release for review.

## Local dry run

Anyone can validate the packaging config locally without a tag, a GitHub
token, or any publishing step:

```bash
goreleaser check
goreleaser release --snapshot --clean --skip=publish
```

- `goreleaser check` validates `.goreleaser.yaml` against the GoReleaser v2
  schema.
- `--snapshot` builds without requiring a git tag (it fabricates a
  `0.0.0-next`-style version) and `--skip=publish` guarantees nothing is
  uploaded or released, even if a `GITHUB_TOKEN` happens to be set in the
  environment.
- `--clean` wipes and recreates `dist/` (gitignored) before building.

### Artifacts produced

A successful run leaves the following in `dist/`:

- `hfai_<version>_linux_amd64.tar.gz`, `hfai_<version>_linux_arm64.tar.gz` —
  tar.gz archives containing the `hfai` binary, `LICENSE`, `NOTICE` and
  `README.md`.
- `hfai_<version>_amd64.deb`, `hfai_<version>_arm64.deb` — Debian packages.
- `sha256sum.txt` — SHA-256 checksums covering every archive and `.deb`
  above. This file is **required** for every release; whether it is also
  signed is an open decision left to the owner (see
  `docs/architecture.md` §Packaging).

## Verifying a release

From inside `dist/` (or wherever the release artifacts were downloaded):

```bash
sha256sum -c sha256sum.txt
```

Every listed file should report `OK`.

Inspect a `.deb` before installing it:

```bash
dpkg-deb -I hfai_X.Y.Z_amd64.deb   # package metadata: name, version, arch, maintainer
dpkg-deb -c hfai_X.Y.Z_amd64.deb   # file listing: /usr/bin/hfai, /usr/share/doc/hfai/*
```

## Installing

```bash
sudo apt install ./hfai_X.Y.Z_amd64.deb
```

Use the `arm64` package on ARM machines. `apt` resolves the package's
declared dependencies; `hfai` itself does not require anything beyond what
a minimal Ubuntu 24.04 install already provides.

## Install script

`install.sh` at the repository root is the official one-line installer:

```bash
curl -fsSL https://raw.githubusercontent.com/jotadcc/hfai/main/install.sh | sh
```

It only works once a GitHub Release has been published with the artifacts
listed above (and once the repository is public, so the raw script URL
and the release assets are reachable). It does not change how those
artifacts are built.

The script's contract with a release is:

- Linux only, `amd64` or `arm64`.
- Version: the latest published release, or `HFAI_VERSION=vX.Y.Z`.
- Download `hfai_<version>_linux_<arch>.tar.gz` and `sha256sum.txt` from
  `https://github.com/jotadcc/hfai/releases/download/vX.Y.Z/`. The tag
  includes the `v`; the version in the tarball name does not, matching
  GoReleaser's `archives.name_template` and `checksum.name_template` in
  `.goreleaser.yaml`.
- Verify the tarball's SHA-256 against the line for that file in
  `sha256sum.txt`. A mismatch aborts the install.
- Install the `hfai` binary from the archive root to `/usr/local/bin` when
  running as root, otherwise `~/.local/bin`, or
  `HFAI_INSTALL_DIR` if set. The script never invokes `sudo`. A
  system-wide re-run must elevate `sh` (`curl ... | sudo sh`), not
  `curl`. Environment variables such as `HFAI_VERSION` and
  `HFAI_INSTALL_DIR` must be set on the `sh` side of the pipe.
- If the destination is absent from PATH, append an idempotent export to
  `.bashrc`, `.zshrc`, or `.profile` under HOME based on the login shell.
  `HFAI_NO_MODIFY_PATH` skips edits; show the export for the current shell.
- After a successful install, suggest running `hfai update` and then
  `hfai`.

Do not rename those artifacts or the checksum file without updating
`install.sh`, this document, and the README together. The `.deb`
packages stay available for `apt` installs; `install.sh` does not use
them.

Offline checks for the script live in `scripts/test-install.sh`. They
stand up a local `python3 -m http.server` with the same path layout and
do not use the real network.

## Owner-only steps

After `.github/workflows/release.yml` is on `main`, only the owner
(jotadcc) cuts a release by pushing a `vX.Y.Z` tag. The resulting GitHub
Release is a draft for the owner to review and publish.

Whether `sha256sum.txt` or the artifacts themselves are cryptographically
signed remains an open decision for the owner; `.goreleaser.yaml` does not
assume a signing key exists.

### Release workflow

The committed [release workflow](../.github/workflows/release.yml) runs on
pushes of `v*` tags. Its actions are pinned to full commit SHAs, and only
the GoReleaser job receives `contents: write` permission. GoReleaser uses
`release.draft: true` and `release.prerelease: auto` from
`.goreleaser.yaml` to create a draft GitHub Release.

## Local validation

The config in `.goreleaser.yaml` was validated locally with
`goreleaser check` (schema valid, no errors) and
`goreleaser release --snapshot --clean --skip=publish`, which produced:

- `hfai_<snapshot-version>_amd64.deb` and `hfai_<snapshot-version>_arm64.deb`
- `hfai_<snapshot-version>_linux_amd64.tar.gz` and the `arm64` equivalent
- `sha256sum.txt` covering all four archives/packages

`sha256sum -c sha256sum.txt` reported `OK` for every entry. `dpkg-deb -I`
confirmed each `.deb`'s `Architecture` field (`amd64` / `arm64`) matches its
file name, and `dpkg-deb -c` confirmed both packages install the binary to
`/usr/bin/hfai` and the license/notice to `/usr/share/doc/hfai/copyright`
and `/usr/share/doc/hfai/NOTICE`. The amd64 binary extracted from `dist/`
ran `--version` successfully and printed a version string built from the
`-ldflags` substitutions (`main.version`/`main.commit`/`main.date`).
