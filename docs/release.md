# HFAI — Release process

How a tagged build turns into checksummed `.deb` packages for `linux/amd64`
and `linux/arm64`. See `docs/architecture.md` §Packaging for the design
decision and `docs/backlog.md` #12 for the open question this leaves for
the owner.

## Overview

Releases are built by [GoReleaser](https://goreleaser.com) (v2 config,
`.goreleaser.yaml`) using [`nfpm`](https://nfpm.goreleaser.com) for `.deb`
packaging. Nothing in this repository publishes a release automatically:
the GitHub Actions workflow below only runs when the **owner** (jotadcc)
pushes a `v*` tag, and that workflow file is not checked in here (see
"Owner-only steps").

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

## Owner-only steps

These steps are not available to a contributor working from a branch; they
require repository-admin access and are listed here so the process is
documented, not to imply any of this happens automatically from a local
checkout:

1. **Add the release workflow, merged to `main`.** The GitHub Actions
   workflow in the next section is **not committed under `.github/`** in
   this change, because the credentials available to this work cannot push
   a workflow file (GitHub blocks non-admin tokens from writing to
   `.github/workflows/`). The owner adds it by hand, once, directly on the
   repository (e.g. via the GitHub web UI or a local push with sufficient
   permissions), and merges it to `main` **before** the next step. This
   order matters: a tag push can only trigger a workflow that already
   exists in the tagged commit, so tagging first would cut a release that
   never runs.
2. **Grant the token permission.** The workflow needs `contents: write` on
   `GITHUB_TOKEN` (set via the workflow's `permissions:` block, shown
   below) so GoReleaser can create the draft GitHub Release and upload
   artifacts to it.
3. **Create the tag.** Only once the workflow above is on `main` does the
   owner (jotadcc) cut a release, by pushing a `vX.Y.Z` tag to the `hfai`
   repository. This repo does not tag itself.
4. **Signing decision.** Whether `sha256sum.txt` (or the artifacts
   themselves) are also cryptographically signed is left open for the
   owner to decide later; it is not required for v0.1.0 and nothing in
   `.goreleaser.yaml` assumes a signing key exists.

### Release workflow (add by hand under `.github/workflows/release.yml`)

```yaml
name: release

on:
  push:
    tags:
      - "v*"

permissions:
  contents: write

jobs:
  goreleaser:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod

      - uses: goreleaser/goreleaser-action@v6
        with:
          version: "~> v2"
          args: release --clean
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

This workflow only triggers on a pushed `v*` tag. GoReleaser is configured
with `release.draft: true` and `release.prerelease: auto` in
`.goreleaser.yaml`, so even an owner-triggered run lands as a **draft**
GitHub Release — a human still has to review and publish it, nothing goes
live unattended.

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
