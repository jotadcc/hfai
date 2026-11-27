# Agent guide for HFAI

The full contributor guide — repo layout, build/test/lint commands, code
style, branch and PR conventions, and fixture policy — lives in
[`CONTRIBUTING.md`](CONTRIBUTING.md). Read that first; it applies to
human and automated contributors alike. The rules below are the small set
of invariants that are easy to violate by accident and expensive to get
wrong, so they are repeated here rather than left to a single read of
`CONTRIBUTING.md`.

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
