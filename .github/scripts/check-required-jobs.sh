#!/usr/bin/env bash
#
# Fails unless every job in the `needs` context reported "success".
#
# usage: check-required-jobs.sh NEEDS_JSON
#
# This is an allow-list on purpose. The gate used to look for "failure" and
# "cancelled". When jobs never got a runner, GitHub reported "abandoned", which
# its documentation does not list, and the gate was green six times without the
# macOS tests having run.
set -euo pipefail

needs=${1:?usage: check-required-jobs.sh NEEDS_JSON}

jq -r 'to_entries[] | "\(.key): \(.value.result)"' <<<"$needs"
if ! jq -e 'length > 0 and all(.[]; .result == "success")' <<<"$needs" >/dev/null; then
  echo 'Not every required job succeeded.' >&2
  exit 1
fi
