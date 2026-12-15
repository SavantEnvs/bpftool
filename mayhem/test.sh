#!/usr/bin/env bash
# Known-answer tests for bpftool's offline commands (btf dump file, gen skeleton/subskeleton/object/
# min_core_btf) on the committed seed objects: each command's stdout must equal the committed golden
# output in mayhem/tests/expected/. Runs the plain build mayhem/build.sh left in mayhem/out/test/.
# (Upstream bpftool's own tests live in the kernel's selftests and need a running BPF kernel.)
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

BPFTOOL="$SRC/mayhem/out/test/bpftool"
if [ ! -x "$BPFTOOL" ]; then
  echo "test.sh: $BPFTOOL missing — run mayhem/build.sh first" >&2
  emit_ctrf "bpftool-golden" 0 1
  exit 1
fi
IN="$SRC/mayhem"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
. "$SRC/mayhem/tests/cases.sh"

passed=0 failed=0
for c in "${CASES[@]}"; do
  name="${c%%|*}"; cmd="${c#*|}"
  exp="$SRC/mayhem/tests/expected/$name.out"
  if out=$(eval "$cmd" 2>"$T/err") && [ -s "$exp" ] && diff -u "$exp" <(printf '%s\n' "$out") > "$T/diff"; then
    echo "PASS $name"; passed=$((passed + 1))
  else
    echo "FAIL $name"; head -20 "$T/diff" "$T/err" 2>/dev/null; failed=$((failed + 1))
  fi
done
emit_ctrf "bpftool-golden" "$passed" "$failed"
