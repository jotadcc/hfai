# Contributing to HFAI

HFAI is an Apache-2.0 Go CLI that assesses a host's exposure to known
CVEs on Ubuntu and Debian, using the vendor's own data as the
authority. This guide covers repo conventions for contributors.

## Repo layout

```
cmd/hfai            CLI entry point
internal/system     os-release, architecture, kernel detection
internal/dpkg       dpkg-query parsing, source package/version resolution
internal/feeds      Ubuntu and Debian feed retrieval (OSV, OVAL, CVE Tracker, security-tracker, Launchpad) + enrichment (CISA KEV, NVD)
internal/cache      offline cache (XDG), freshness metadata
internal/correlate  package state engine (exposure classification)
internal/score      scoring formula
internal/render     terminal output
internal/share      PNG card renderer
internal/scanstore  last-scan persistence (XDG state dir)
poc/                Stage 0 proof of concept — reference only, not production code
examples/           synthetic sample output (terminal summary, share card)
hack/               small development/generator tools, not shipped in the CLI
testdata/           fixtures (real, with source + capture date, or labeled synthetic)
docs/               architecture, scoring, data sources, feasibility, backlog
install.sh          official Linux installer (amd64/arm64)
scripts/            offline tests for install.sh
```

See `docs/architecture.md` for package responsibilities and the shared
types each package depends on, and `docs/scoring.md` for the scoring
formula.

## Build, test, lint

```sh
go build ./...
go test ./...
go test -race ./...
go vet ./...
gofmt -l .          # must print nothing
staticcheck ./...   # if configured for this repo; not yet required otherwise
sh scripts/test-install.sh   # offline installer tests; no real network
```

Run the Go commands before opening a pull request; if you touch
`install.sh` or `scripts/test-install.sh`, also run the installer tests.
The committed `.github/workflows/ci.yml` runs build, vet, test, and
race tests, plus shellcheck and `scripts/test-install.sh`. The installer test
starts a local `python3 -m http.server` with a fake GitHub Releases
layout and, when `shellcheck` is on `PATH`, also lints the scripts.

To validate release packaging locally (no tag, no token, no publish —
see `docs/release.md`):

```sh
goreleaser check
goreleaser release --snapshot --clean --skip=publish
```

## Code style

- Idiomatic Go: short functions, early returns, errors wrapped with `%w`
  and enough context to locate the failure (package + what was being
  parsed/fetched).
- No panics in library code (`internal/...`); return an error. Panics are
  acceptable only for programmer errors that should never happen at
  runtime (e.g. a provably-unreachable `switch` default).
- Prefer explicit types over `interface{}`/`any` for the shared domain
  types (`Inventory`, `Finding`, `ExposureState`, etc. — see
  `docs/architecture.md`). Treat their shape as a frozen contract once a
  "contract freeze" PR lands; change them deliberately, not incidentally.
- Keep `internal/` packages decoupled: a package should depend on the
  shared types, not reach into another package's internals.

## Branches and pull requests

- Branch prefixes: `feat/`, `fix/`, `docs/`, `test/`.
- Keep pull requests small and scoped to one issue where practical.
  Reference the issue in the description: `Closes #N` when the PR fully
  resolves it, `Refs #N` when it only addresses part of a larger issue.
- Never push directly to `main`.
- Commit messages: short, neutral, descriptive summary line (e.g. "add
  Debian version comparison for backports"); no required prefix
  convention beyond being clear about what changed and why.
- Never commit secrets, API keys, or `.env` files. If a dependency ever
  needs a credential, document it as an environment variable, never a
  committed default. (None of HFAI's current feed sources — OSV, OVAL,
  CVE Tracker, Launchpad, CISA KEV, NVD — require one today.)

## Data and fixtures

- **Never invent CVE IDs, version strings, or endpoint URLs.** Every
  fixture must either be a real, verbatim (or clearly truncated-for-size)
  capture with its source URL and capture date recorded, or explicitly
  labeled as synthetic/hypothetical in a comment or accompanying README
  (e.g. `CVE-SYNTHETIC-0001`).
- Prefer adding to `testdata/` fixtures over inventing values inline in a
  test when the real source is cheap to capture.
- Keep fixtures append-only where possible; don't hand-edit a captured
  field's value — if a fixture needs to change, re-capture it or add a
  new one.
- The same rule applies to anything under `examples/`: it is generated
  from a synthetic fixture by `hack/gen-examples` (see
  `examples/README.md`), never hand-written or captured from a real scan.

## Tests

- Table-driven tests for anything with more than two cases, especially
  version comparison and exposure-state mapping.
- No network calls in tests. Anything that talks to a feed source must be
  tested against a fixture, not a live endpoint.
- Golden files for rendered output (terminal summary, PNG metadata/text)
  where practical, so rendering regressions are caught by diff.
- Cross-check Debian version comparisons against `dpkg --compare-versions`
  where the tool is available in the test environment; skip with a stated
  reason otherwise, never fail the build.

## Critical-code rules

- **Fail closed.** Any input HFAI cannot positively resolve — an
  unparsable version, an unrecognized status, a feed source that's
  unavailable with no usable cache — must become `UNKNOWN`, never a
  "clean"/not-exposed result.
- **`UNKNOWN` is never clean.** Code and tests must treat `UNKNOWN`,
  `PENDING`, and `IGNORED_NO_FIX` as distinct, non-zero-risk states. A
  pull request that collapses any of these into "not exposed" should be
  rejected in review.
- **Exposure and remediation are separate fields.** Never write code that
  infers or asserts a remediation action (e.g. "run `apt upgrade`") from
  an exposure state alone.

## Output language

No profanity or insults — censored or not (including softened forms) — in
verdict lines, score output text, tests, fixtures, or share-card images.
The product name is "How Fragile Am I?". No profanity or insults appear
in the name either, and it is never reused as a word inside product
output. See `docs/scoring.md` §Verdict and output language rule, and add
denylist checks when touching scoring or rendering output strings.
