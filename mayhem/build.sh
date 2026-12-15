#!/usr/bin/env bash
# Builds bpftool twice, out of tree under mayhem/out/ (gitignored):
#   out/fuzz  bpftool + its libbpf with $SANITIZER_FLAGS and SanCov, linked into the libFuzzer
#             harnesses (and their -standalone reproducers) in out/bin/
#   out/test  a plain bpftool (the project's normal flags) for mayhem/test.sh
# Air-gapped and re-runnable: libbpf is the in-tree submodule, libelf/zlib come from apt.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
: "${CC:=clang}"
SANITIZER_FLAGS="${SANITIZER_FLAGS-}"
: "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${COVERAGE_FLAGS:=}"
: "${MAYHEM_JOBS:=$(nproc)}"
cd "$SRC"

OUT="$SRC/mayhem/out"
FUZZ="$OUT/fuzz"
BIN="$OUT/bin"
mkdir -p "$FUZZ" "$OUT/test" "$BIN"

# No BPF skeletons (prog profile / pids): they need a vmlinux BTF from the build host.
MAKE_ARGS=(SKIP_LLVM=1 SKIP_LIBBFD=1 SKIP_CRYPTO=1 VMLINUX_BTF= VMLINUX_H= V=1)

# 1. Functional-test build, normal flags.
make -C src -j"$MAYHEM_JOBS" OUTPUT="$OUT/test/" CC="$CC" "${MAKE_ARGS[@]}" \
  EXTRA_CFLAGS="$COVERAGE_FLAGS" EXTRA_LDFLAGS="$COVERAGE_FLAGS"

# 2. Sanitized + coverage-instrumented build of bpftool and libbpf (EXTRA_CFLAGS reaches libbpf's make).
# UBSan relaxed for two checks only: libbpf's offsetof()/offsetofend() (libbpf/include/linux/kernel.h,
# libbpf_internal.h) expand to the
# classic `(size_t)&((T *)0)->F` offsetof, which clang-19's `null` and `object-size` checks both
# report as a null member access on every BTF parse (btf_parse_hdr). ASan still traps real null
# dereferences and out-of-bounds accesses; the rest of UBSan stays on and halting.
# Also off, as in OSS-Fuzz's UBSan set (libbpf is fuzzed there with it): alignment (ELF/BTF are parsed
# in place at any file offset), nonnull-attribute (memcpy/qsort with a NULL, 0-length buffer) and
# pointer-overflow (NULL + 0). Each fired within seconds on benign code and would hide everything else.
RELAX="-fno-sanitize=null,object-size,alignment,nonnull-attribute,pointer-overflow"
FUZZ_CFLAGS="$SANITIZER_FLAGS $RELAX -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
make -C src -j"$MAYHEM_JOBS" OUTPUT="$FUZZ/" CC="$CC" "${MAKE_ARGS[@]}" \
  EXTRA_CFLAGS="$FUZZ_CFLAGS" EXTRA_LDFLAGS="$SANITIZER_FLAGS $RELAX -fsanitize=fuzzer-no-link"

# bpftool's objects minus main(), which is renamed so libFuzzer's main links.
llvm-objcopy --redefine-sym main=bpftool_main "$FUZZ/main.o" "$OUT/main-nomain.o"
OBJS=()
for o in "$FUZZ"/*.o; do
  [ "$(basename "$o")" = main.o ] || OBJS+=("$o")
done
OBJS+=("$OUT/main-nomain.o")
LIBBPF="$FUZZ/libbpf/libbpf.a"
LIBS=(-lelf -lz)
if grep -q '^feature-libelf-zstd=1' "$FUZZ/FEATURE-DUMP.bpftool" 2>/dev/null; then LIBS+=(-lzstd); fi
INC=(-I"$FUZZ" -I"$FUZZ/libbpf/include" -Isrc -Isrc/kernel/bpf -Iinclude -Iinclude/uapi -D__EXPORTED_HEADERS__)
CFL=($SANITIZER_FLAGS $RELAX $DEBUG_FLAGS -O1)

$CC "${CFL[@]}" -c mayhem/lsan_off.c -o "$OUT/lsan_off.o"
$CC "${CFL[@]}" -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

link() { # <name> <harness objects...>
  local name="$1"; shift
  $CC "${CFL[@]}" $LIB_FUZZING_ENGINE "$@" "$OUT/lsan_off.o" "${OBJS[@]}" "$LIBBPF" "${LIBS[@]}" -o "$BIN/$name"
  $CC "${CFL[@]}" "$@" "$OUT/standalone_main.o" "$OUT/lsan_off.o" "${OBJS[@]}" "$LIBBPF" "${LIBS[@]}" -o "$BIN/$name-standalone"
}

n=1
for t in btf-dump-file gen-skeleton gen-subskeleton gen-object gen-min-core-btf btf-dump-split; do
  $CC "${CFL[@]}" -fsanitize=fuzzer-no-link "${INC[@]}" -DBPFTOOL_CMD=$n -c mayhem/harnesses/bpftool_cli_fuzzer.c -o "$OUT/cli-$t.o"
  link "$t" "$OUT/cli-$t.o"
  n=$((n + 1))
done

$CC "${CFL[@]}" -fsanitize=fuzzer-no-link "${INC[@]}" -c mayhem/harnesses/xlated_dump_fuzzer.c -o "$OUT/xlated.o"
link xlated-dump "$OUT/xlated.o"

# libbpf's own harness (libbpf/fuzz/bpf-object-fuzzer.c): bpf_object__open_mem on the input.
$CC "${CFL[@]}" -fsanitize=fuzzer-no-link -Ilibbpf/src -Ilibbpf/include -Ilibbpf/include/uapi \
  -c libbpf/fuzz/bpf-object-fuzzer.c -o "$OUT/bpf-object-fuzzer.o"
$CC "${CFL[@]}" $LIB_FUZZING_ENGINE "$OUT/bpf-object-fuzzer.o" "$OUT/lsan_off.o" "$LIBBPF" "${LIBS[@]}" -o "$BIN/bpf-object-fuzzer"
$CC "${CFL[@]}" "$OUT/bpf-object-fuzzer.o" "$OUT/standalone_main.o" "$OUT/lsan_off.o" "$LIBBPF" "${LIBS[@]}" -o "$BIN/bpf-object-fuzzer-standalone"

ls -l "$BIN"
