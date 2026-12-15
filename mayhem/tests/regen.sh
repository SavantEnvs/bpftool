#!/usr/bin/env bash
# Regenerate mayhem/tests/expected/ from the plain bpftool build (run after mayhem/build.sh, review the diff).
set -euo pipefail
cd "${SRC:-/mayhem}"
BPFTOOL="$PWD/mayhem/out/test/bpftool"; IN="$PWD/mayhem"; T=$(mktemp -d)
. mayhem/tests/cases.sh
for c in "${CASES[@]}"; do
  name="${c%%|*}"; cmd="${c#*|}"
  out=$(eval "$cmd")
  printf '%s\n' "$out" > "mayhem/tests/expected/$name.out"
done
rm -rf "$T"
