#!/usr/bin/env bash
#
# Checks released smtpserver versions against the root module in this checkout.
#
# smtpserver is a module of its own but imports the root module's
# internal/smtpwire and internal/smtpsasl. Go picks the newest root version that
# a build asks for, so a root release can break a server that is already
# released. apidiff does not see that: it ignores internal packages.
#
# The latest release must pass its own tests. Older ones with the same major
# version must still compile, because users may update only the root module.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"
mapfile -t tags < <(git tag --list 'smtpserver/v[0-9]*' --sort=-v:refname)
if (( ${#tags[@]} == 0 )); then
  # Also the result of a shallow checkout without tags, which must not pass.
  echo 'no smtpserver/v* tag found; the checkout needs fetch-depth: 0' >&2
  exit 1
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/go-smtp-released.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
# On macOS the temporary directory is behind a symlink, which go.work rejects.
tmp=$(cd "$tmp" && pwd -P)

latest=${tags[0]}
major=${latest%%.*}
status=0
for tag in "${tags[@]}"; do
  [[ "${tag%%.*}" == "$major" ]] || continue
  tree="$tmp/${tag#smtpserver/}"
  mkdir "$tree"
  git archive "$tag" smtpserver | tar -x -C "$tree"
  # A workspace instead of a replace directive leaves both go.mod files alone.
  printf 'go 1.24\n\nuse (\n\t%s\n\t%s\n)\n' "$root" "$tree/smtpserver" >"$tree/go.work"
  if [[ "$tag" == "$latest" ]]; then
    check=(go test -race -count=1 ./...)
  else
    check=(go build ./...)
  fi
  echo "== $tag with the root module of this checkout: ${check[*]}"
  if ! (cd "$tree/smtpserver" && GOWORK="$tree/go.work" "${check[@]}"); then
    echo "FAIL: $tag does not work with this root module" >&2
    status=1
  fi
done
exit "$status"
