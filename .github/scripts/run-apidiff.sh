#!/usr/bin/env bash
#
# Compares the exported API of each module with its latest release tag. At v1 and
# later an incompatible change fails the run. At v0 it is only reported.
set -euo pipefail

output=${1:-apidiff-report.md}
tmp=$(mktemp -d "${TMPDIR:-/tmp}/go-smtp-apidiff.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
status=0

{
  echo '<!-- go-smtp-apidiff -->'
  echo '## API compatibility report'
} >"$output"

# interop/** is dropped from every snapshot before apidiff ever sees it. It is
# harness/test tooling housed inside the root module's directory tree, not the
# released API this gate protects, and at least one profile
# (interop/servers/gosmtp) has an ordinary, non-test-file import of the nested
# smtpserver module, which a module on its own cannot resolve. Removing it from
# the copies sidesteps that rather than trying to teach apidiff a package
# exclusion it has no flag for.
mkdir "$tmp/new"
# A plain copy, not a git archive: this must see uncommitted local changes too,
# so that a developer can run it before committing.
rsync -a --exclude=.git --exclude=.state --exclude=interop -- ./ "$tmp/new/"

# compare DIRECTORY TAG_PREFIX GOWORK
compare() {
  local directory=$1 prefix=$2 gowork=$3
  local module baseline major verdict snapshots
  module=$(cd "$directory" && GOWORK=off go list -m -f '{{.Path}}')
  baseline=$(git tag --list "${prefix}v[0-9]*" --sort=-v:refname | head -n 1)
  {
    echo
    echo "### \`$module\`"
    echo
  } >>"$output"
  if [[ -z "$baseline" ]]; then
    echo "**Baseline:** none. No \`${prefix}v*\` release tag exists yet, so there was nothing to compare." >>"$output"
    return
  fi

  snapshots=$(mktemp -d "$tmp/snapshots.XXXXXX")
  mkdir "$snapshots/old"
  git archive "$baseline" | tar -x -C "$snapshots/old"
  rm -rf -- "$snapshots/old/interop"
  (cd "$snapshots/old/$directory" && GOWORK=$gowork apidiff -m -w "$snapshots/old.export" "$module")
  (cd "$tmp/new/$directory" && GOWORK=$gowork apidiff -m -w "$snapshots/new.export" "$module")
  apidiff -m "$snapshots/old.export" "$snapshots/new.export" >"$snapshots/all.txt"
  apidiff -m -incompatible "$snapshots/old.export" "$snapshots/new.export" >"$snapshots/incompatible.txt"

  major=${baseline#"${prefix}v"}
  major=${major%%.*}
  verdict='No incompatible change.'
  if [[ -s "$snapshots/incompatible.txt" ]]; then
    if (( major >= 1 )); then
      verdict='**Incompatible changes. They block this pull request.**'
      status=1
      echo "incompatible API changes relative to $baseline" >&2
      cat "$snapshots/incompatible.txt" >&2
    else
      verdict='**Incompatible changes.** They are allowed before v1, but the changelog must label them.'
    fi
  fi
  {
    echo "**Baseline:** \`$baseline\`. $verdict"
    echo
    if [[ -s "$snapshots/all.txt" ]]; then
      echo '```text'
      sed -n '1,600p' "$snapshots/all.txt"
      echo '```'
    else
      echo 'No exported API differences.'
    fi
  } >>"$output"
}

# GOWORK=off shows the root module the way a consumer without the workspace file
# sees it. smtpserver needs the workspace: its go.mod may ask for a root version
# whose tag is created only after the pull request is merged.
compare . '' off
compare smtpserver smtpserver/ ''
exit "$status"
