// libFuzzer harness for bpftool's instruction dumpers: `bpftool prog dump xlated` (plain),
// `bpftool -j prog dump xlated` (JSON) and `bpftool prog dump xlated visual` (control-flow graph).
//
// No offline public path reaches this code: the CLI only feeds it instructions fetched from the
// kernel with BPF_OBJ_GET_INFO_BY_FD (src/prog.c, prog_dump()), which needs a loaded program and
// CAP_BPF. So this harness calls the same three functions prog_dump() calls (xlated_dumper.h,
// cfg.h) on the fuzz input, with the zero-initialised `struct dump_data` prog_dump() uses when the
// program has no BTF, func_info, line_info or kernel symbols. It reaches the disassembler
// (kernel/bpf/disasm.c print_bpf_insn) and the CFG builder (cfg.c).
//
// Input: byte 0 = the `opcodes` keyword (bit 0); the rest is the instruction array (whole
// 8-byte struct bpf_insn only, like the kernel's xlated_prog_len).
//
// Precondition (the kernel's contract on what it hands back): every program the kernel returns
// passed the verifier (kernel/bpf/verifier.c), so inputs it would have rejected are rejected here
// with -1. Only the structural checks the dumpers rely on are applied:
//  - a BPF_LD|BPF_IMM|BPF_DW has its second half, with code, registers and off all zero
//    ("invalid bpf_ld_imm64 insn", resolve_pseudo_ldimm64);
//  - a bpf-to-bpf call (BPF_PSEUDO_CALL) lands inside the program ("function call to invalid
//    destination", check_subprogs); its target starts a subprogram, as in cfg.c;
//  - a jump lands inside its own subprogram and a conditional jump is not the last instruction
//    of its subprogram ("jump out of range", "last insn is not an exit or jmp", check_subprogs).
// The instruction field read for each target is the one cfg.c reads (insn->off).
//
// State: the JSON writer is created and destroyed per input; stdout goes to /dev/null.
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <linux/bpf.h>

#include "cfg.h"
#include "json_writer.h"
#include "xlated_dumper.h"

extern json_writer_t *json_wtr;
extern bool json_output;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  int fd = open("/dev/null", O_WRONLY);
  if (fd >= 0) {
    dup2(fd, STDOUT_FILENO);
    close(fd);
  }
  return 0;
}

static bool is_jmp(const struct bpf_insn *insn) {
  return BPF_CLASS(insn->code) == BPF_JMP || BPF_CLASS(insn->code) == BPF_JMP32;
}

static bool verifier_shaped(const struct bpf_insn *insns, size_t n) {
  bool ok = false;
  bool *start = calloc(n + 1, sizeof(*start));
  if (!start)
    abort();
  start[0] = true;
  start[n] = true;
  for (size_t i = 0; i < n; i++) {
    const struct bpf_insn *insn = &insns[i];
    if (insn->code == (BPF_LD | BPF_IMM | BPF_DW)) {
      const struct bpf_insn *hi = &insns[i + 1];
      if (i + 1 == n || hi->code || hi->dst_reg || hi->src_reg || hi->off)
        goto out;
      i++;
      continue;
    }
    if (insn->code == (BPF_JMP | BPF_CALL) && insn->src_reg == BPF_PSEUDO_CALL) {
      long t = (long)i + insn->off + 1;
      if (t < 0 || t >= (long)n)
        goto out;
      start[t] = true;
    }
  }
  // Subprogram [lo, hi) for each instruction; check every jump against it.
  size_t lo = 0;
  for (size_t i = 0; i < n; i++) {
    if (start[i])
      lo = i;
    size_t hi = i + 1;
    while (!start[hi])
      hi++;
    const struct bpf_insn *insn = &insns[i];
    if (insn->code == (BPF_LD | BPF_IMM | BPF_DW)) {
      i++;
      continue;
    }
    if (!is_jmp(insn) || BPF_OP(insn->code) == BPF_CALL || BPF_OP(insn->code) == BPF_EXIT)
      continue;
    long t = (long)i + insn->off + 1;
    if (t < (long)lo || t >= (long)hi)
      goto out;
    if (BPF_OP(insn->code) != BPF_JA && i + 1 >= hi)
      goto out;
  }
  ok = true;
out:
  free(start);
  return ok;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1)
    return -1;
  bool opcodes = data[0] & 1;
  size_t n = (size - 1) / sizeof(struct bpf_insn);
  if (n == 0)
    return -1;
  struct bpf_insn *insns = malloc(n * sizeof(*insns));
  if (!insns)
    abort();
  memcpy(insns, data + 1, n * sizeof(*insns));

  if (!verifier_shaped(insns, n)) {
    free(insns);
    return -1;
  }

  unsigned int len = (unsigned int)(n * sizeof(*insns));
  struct dump_data dd;

  memset(&dd, 0, sizeof(dd));
  json_output = false;
  dump_xlated_plain(&dd, insns, len, opcodes, false);

  memset(&dd, 0, sizeof(dd));
  json_wtr = jsonw_new(stdout);
  if (!json_wtr)
    abort();
  json_output = true;
  dump_xlated_json(&dd, insns, len, opcodes, false);
  jsonw_destroy(&json_wtr);
  json_output = false;

  memset(&dd, 0, sizeof(dd));
  dump_xlated_cfg(&dd, insns, len, opcodes, false);

  fflush(stdout);
  free(insns);
  return 0;
}
