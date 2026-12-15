# Known-answer cases for mayhem/test.sh and mayhem/tests/regen.sh: "<name>|<shell command>".
# $BPFTOOL is the plain (test) build, $IN the seed directory root (mayhem/), $T a scratch dir.
CASES=(
  'btf_dump_raw_maps|$BPFTOOL btf dump file $IN/btf-dump-file/testsuite/maps.btf format raw'
  'btf_dump_c_maps|$BPFTOOL btf dump file $IN/btf-dump-file/testsuite/maps.btf format c'
  'btf_dump_c_elf|$BPFTOOL btf dump file $IN/btf-dump-file/testsuite/maps.bpf.o format c'
  'btf_dump_json_core|$BPFTOOL -j btf dump file $IN/btf-dump-file/testsuite/core.btf'
  'gen_skeleton_maps|$BPFTOOL gen skeleton $IN/gen-skeleton/testsuite/maps.bpf.o name maps'
  'gen_skeleton_core|$BPFTOOL gen skeleton $IN/gen-skeleton/testsuite/core.bpf.o name core'
  'gen_subskeleton_maps|$BPFTOOL gen subskeleton $IN/gen-subskeleton/testsuite/maps.bpf.o name maps'
  'gen_object_maps|$BPFTOOL gen object $T/linked.o $IN/gen-object/testsuite/maps.bpf.o && $BPFTOOL btf dump file $T/linked.o format raw'
  'btf_dump_split_maps|S=$IN/btf-dump-split/testsuite/maps-split; n=$(od -An -tu4 -N4 $S | tr -d " "); head -c $((4 + n)) $S | tail -c +5 > $T/base.btf && tail -c +$((5 + n)) $S > $T/split.btf && $BPFTOOL -B $T/base.btf btf dump file $T/split.btf format raw && $BPFTOOL -B $T/base.btf btf dump file $T/split.btf format c'
  'min_core_btf_core|$BPFTOOL gen min_core_btf $IN/btf-dump-file/testsuite/core.btf $T/min.btf $IN/gen-skeleton/testsuite/core.bpf.o && $BPFTOOL btf dump file $T/min.btf format raw'
)
