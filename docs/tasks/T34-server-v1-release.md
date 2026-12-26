# T34 — `smtpserver` v1.0.0

**Agent:** docs-release + api-guardian · **Milestone:** M8 · **Depends on:** T31, T32, T33

**Owns:** the release sections of `smtpserver/CHANGELOG.md`, the version
statements listed below, the nested-module part of the `apidiff` gate, and the
release itself.

## Part 1 — `smtpserver/v0.2.0`

T32's breaking changes ship first as v0.2.0, so that users see them in a version
that may still change. The nested `go.mod` requires the current root release.

## Part 2 — when v1 is allowed

- T32 and T33 are done, and T33 left no open finding.
- v0.2.0 has been public for the period the human sets (proposed: four weeks)
  without a needed breaking change.
- No open issue asks for a breaking change of the contract.
- CI, Fuzz (long) and Interop are green on the exact tree to be tagged.

## Part 3 — the gate

`.github/scripts/run-apidiff.sh` compares only the root module. Extend it to
compare `smtpserver` with its latest `smtpserver/v*` tag: report-only while that
tag is v0, failing the build once it is v1. Show that it works by planting an
incompatible change in a test branch. Without the gate, "stable" is only a
sentence in the README.

The gate has a blind spot. `smtpserver` and `backendtest` import the root
module's `internal/smtpwire`, and `smtpserver` also `internal/smtpsasl`. Go picks
the newest root version a build asks for, so a root release that changes those
packages can break an `smtpserver` that is already released, and `apidiff`
ignores internal packages. Before v1, one of these is needed:

- a CI job that builds and tests the latest `smtpserver/v*` tag against the
  current root (proposed), or
- copies of the two packages inside `smtpserver`.

## Part 4 — the words

These places say v0.x today and must change together: `README.md` (status block
and server section), `smtpserver/doc.go`, `smtpserver/CHANGELOG.md`,
`.github/RELEASING.md`, `docs/API-STABILITY.md` (the exception ends: the text
stays as history, with the end date) and `docs/SERVER-DESIGN.md` §9. The last two
record decisions of the human and need their approval.

`smtpserver` stays a nested module. Merging it into the root module would change
the module that provides the import path and break existing `go.mod` files.

## Done when

- `smtpserver/v1.0.0` is tagged with the human's approval, and the evidence run
  IDs are in the release notes.
- A clean external module with `GOWORK=off` downloads the tag and runs an
  example.
