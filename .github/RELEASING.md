# Releasing go-smtp

Releases are deliberate compatibility events. Do not tag from an unreviewed
working tree or treat a green unit-test run as the complete checklist.

## Modules, versions and tag format

- The stable root module uses Semantic Versioning and an annotated tag named
  `vMAJOR.MINOR.PATCH`, for example `v1.1.0`.
- The independently versioned nested server module uses the directory-prefixed
  tag `smtpserver/vMAJOR.MINOR.PATCH`, for example `smtpserver/v0.1.0`.
- Release candidates use `vMAJOR.MINOR.PATCH-rc.N`, beginning with `.1`.
- `smtpserver` release candidates retain the same prefix, for example
  `smtpserver/v0.2.0-rc.1`.
- Server v0 releases may break their exported API, but each break must be called
  out in `smtpserver/CHANGELOG.md`. The root v1 API remains additive-only and is
  governed by `CHANGELOG.md` plus the root apidiff gate.
- The tag and GitHub release must point at the same reviewed commit. Never move
  or reuse a published tag.

A nested server release does not advance the root module's apidiff baseline.
When server work also requires a new released root version, release and tag the
root first, then bump `smtpserver/go.mod`, record only the controlled root-module
entries in `smtpserver/go.sum`, and release the server. Development uses
`go.work`; neither module may commit a `replace` directive.

## Pre-tag checklist

Run this checklist on the exact candidate commit:

1. The worktree is clean and every commit follows Conventional Commits.
2. The module's changelog has a dated version section. Every exported symbol
   addition or change says **Exported API**, and every server pre-v1
   incompatibility says **Breaking exported API change (pre-v1)**.
3. `docs/RFC-COVERAGE.md` has no stray `planned` or `in progress` row intended
   for this release. Deferred rows remain explicit and justified.
4. CI passes for both modules on Go 1.24 (the `go.mod` floor) and 1.26 (the current release),
   including race, gofmt, vet under every interop tag set, the zero-dependency
   gate, Staticcheck 2026.1 (`v0.7.0`), compiled examples, and the API-surface
   gates. CI runs on Linux only: also run `go test -race -count=1 ./...` for both
   modules and both Go versions on macOS.
5. Run the discovered fuzz campaign for 10 minutes per target. Prefer
   `gh workflow run 'Fuzz (long)' --ref <candidate>` — it shards eight ways at
   `FUZZ_PARALLEL=1`, which is the duration policy at the concurrency the
   campaign is designed for, and it uploads the artifacts the release notes
   cite. Locally the equivalent is `.github/scripts/fuzz.sh 10m`, optionally
   sharded with `SHARD_INDEX`/`SHARD_TOTAL`; raising `FUZZ_PARALLEL` starves
   each target of executions and provokes the deadline artifact that script
   documents. Review every failure and ensure the discovered-target count
   matches the result count.
6. Re-run the interop matrix and inspect visible skips:
   `gh workflow run Interop --ref <candidate>`, which runs the native profiles
   and — because the Tier 3 job is skipped only on `push` — the emulated ones
   too, natively on amd64 runners. For a major or final v1 release Tier 3 is
   required, not optional. The local equivalents are
   `.github/scripts/run-interop.sh interop` and
   `.github/scripts/run-interop.sh 'interop interop_emulated'`; on an arm64 host
   the latter genuinely emulates and is slow.
7. For a root release, run the pinned apidiff tool against the latest root
   release tag and review both
   compatible and incompatible changes. Before v1, reconcile every incompatible
   line with CHANGELOG.md. At and after v1, there must be no incompatibilities —
   with one narrow, objective exception: an **alias-preserving move** of a symbol
   between packages is reported as incompatible while breaking nobody. Such a
   report may be overruled if and only if `smtpclient/alias_compat_test.go`
   carries a compile-time identity assertion for every symbol apidiff names, and
   that file compiles and passes. No assertion, no overrule. See
   `docs/API-STABILITY.md` §10.
   For a server release, review the full exported surface with `api-guardian`
   and compare it with the latest `smtpserver/v*` baseline when one exists. CI
   does the comparison on every pull request. A v0 incompatibility is permitted
   only when the nested changelog labels it; from v1 on it fails the build.
   A root release must also keep the released `smtpserver` versions working: the
   CI job `released smtpserver` tests them against the current root module.
8. Confirm there are no unreviewed dependency additions. Root `go.sum` remains
   absent; nested `smtpserver/go.sum` may contain only the hashes for its exact
   released root-module dependency. Confirm there is no committed `replace`, no
   unpinned CI tool or container image, and no generated-file drift.

## Cutting a nested server release

1. If the server needs root changes not present in a released version, cut the
   root release first using the normal process. This is an independent root
   compatibility event, not an effect of the server tag.
2. Set `smtpserver/go.mod` to that released root version, remove every
   `replace`, and refresh only the controlled root entries in
   `smtpserver/go.sum`.
3. Move nested Unreleased entries to a dated section in
   `smtpserver/CHANGELOG.md`, restore an empty Unreleased section, and obtain the
   full-surface `api-guardian` verdict.
4. From `smtpserver/`, run tests, race, vet, staticcheck, examples, and a
   standalone `GOWORK=off` build. From the repository root, run the
   zero-dependency gate, combined discovered fuzz campaign, and required
   interop checks.
5. Commit with `chore(smtpserver): prepare vX.Y.Z`, then create the annotated
   tag `git tag -a smtpserver/vX.Y.Z -m 'go-smtp smtpserver vX.Y.Z'`.
6. Push the commit and prefixed tag only after approval, then create the GitHub
   release from `smtpserver/CHANGELOG.md`. Do not create or move a root tag for
   a server-only release.

The nightly jobs are evidence, not a substitute for this rerun: record links to
the candidate commit's CI, fuzz, and interop runs in the release notes.

## Cutting a release candidate

1. Decide the target version and move Unreleased entries to a heading such as
   `## [1.0.0-rc.1] - YYYY-MM-DD`; restore an empty Unreleased heading above it.
2. Commit with `chore(release): prepare v1.0.0-rc.1` and obtain review.
3. Complete the full checklist above on that commit.
4. Create the annotated tag: `git tag -a v1.0.0-rc.1 -m 'go-smtp v1.0.0-rc.1'`.
5. Push the commit and tag only after approval, then create a GitHub prerelease
   whose notes reproduce the matching changelog section and evidence links.
6. Collect interoperability and API feedback. A later RC increments `N`; never
   replace the previous tag.

## Cutting the final release

Repeat the candidate process with the final version. Review apidiff both against
the latest stable tag and against the final RC so the stable compatibility
baseline and RC-only changes are both understood. Create an annotated final tag
and a non-prerelease GitHub release, then verify that the next pull request's
apidiff report names that tag as its baseline.

After publishing, add comparison links for the new changelog sections and keep
the next Unreleased section open.
