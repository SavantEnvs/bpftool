// libFuzzer harness over bpftool's offline, file-reading subcommands.
//
// bpftool has no library API: its public interface is the command line. This harness drives the
// same command handlers main() dispatches to (do_btf / do_gen, src/main.c `commands[]`) with the
// argv a user would type, on a file holding the fuzz input. One source, one binary per command,
// selected at compile time with -DBPFTOOL_CMD=<n>:
//
//   1 btf-dump-file     bpftool btf dump file F format raw ; bpftool -j btf dump file F ;
//                       bpftool btf dump file F format c
//   2 gen-skeleton      bpftool gen skeleton F name fuzz
//   3 gen-subskeleton   bpftool gen subskeleton F name fuzz
//   4 gen-object        bpftool gen object OUT F
//   5 gen-min-core-btf  bpftool gen min_core_btf SRC OUT OBJ   (input = u32 LE len | SRC | OBJ)
//   6 btf-dump-split    bpftool -B BASE btf dump file SPLIT format raw ;
//                       bpftool -B BASE btf dump file SPLIT format c  (input = u32 LE len | BASE | SPLIT)
//
// State: main() resets json_output/pretty_output before each command; we do the same per input, and
// create/destroy the JSON writer around the -j run exactly as main() does. base_btf is NULL except in
// btf-dump-split, which sets it as main()'s -B does (btf__parse_split(BASE, NULL)) and frees it and
// resets it to NULL after each input, as main() does on exit. Every scratch file lives in a per-input mkstemp() file under $TMPDIR and is unlinked.
// Generated C code goes to stdout, which is pointed at /dev/null once at start-up, and libbpf's
// log callback is set once to a silent one (a process-wide setting no input changes).
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <bpf/btf.h>
#include <bpf/libbpf.h>

#ifndef BPFTOOL_CMD
#error "define BPFTOOL_CMD"
#endif

typedef struct json_writer json_writer_t;
extern json_writer_t *json_wtr;
extern bool json_output;
extern bool pretty_output;
extern const char *bin_name;
extern struct btf *base_btf;
json_writer_t *jsonw_new(FILE *f);
void jsonw_destroy(json_writer_t **self_p);
void jsonw_pretty(json_writer_t *self, bool on);
int do_btf(int argc, char **argv);
int do_gen(int argc, char **argv);
static int quiet(enum libbpf_print_level level, const char *fmt, va_list ap) {
  (void)level;
  (void)fmt;
  (void)ap;
  return 0;
}

static char *write_tmp(const uint8_t *data, size_t size) {
  const char *dir = getenv("TMPDIR");
  char *path;
  if (!dir || !*dir)
    dir = "/tmp";
  if (asprintf(&path, "%s/bpftool-fuzz-XXXXXX", dir) < 0)
    abort();
  int fd = mkstemp(path);
  if (fd < 0)
    abort();
  size_t off = 0;
  while (off < size) {
    ssize_t n = write(fd, data + off, size - off);
    if (n <= 0)
      abort();
    off += (size_t)n;
  }
  close(fd);
  return path;
}

static void drop_tmp(char *path) {
  unlink(path);
  free(path);
}

static int run(int (*fn)(int, char **), int argc, char **argv, bool json) {
  json_output = false;
  pretty_output = false;
  if (json) {
    json_wtr = jsonw_new(stdout);
    if (!json_wtr)
      abort();
    jsonw_pretty(json_wtr, false);
    json_output = true;
  }
  int ret = fn(argc, argv);
  if (json) {
    jsonw_destroy(&json_wtr);
    json_output = false;
  }
  fflush(stdout);
  return ret;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  bin_name = "bpftool";
  // libbpf's warnings (bpftool prints them unless -d) are silenced once: set before any input.
  libbpf_set_print(quiet);
  int fd = open("/dev/null", O_WRONLY);
  if (fd >= 0) {
    dup2(fd, STDOUT_FILENO);
    close(fd);
  }
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
#if BPFTOOL_CMD == 1
  char *f = write_tmp(data, size);
  char *raw[] = {"dump", "file", f, "format", "raw", NULL};
  char *json[] = {"dump", "file", f, NULL};
  char *c[] = {"dump", "file", f, "format", "c", NULL};
  run(do_btf, 5, raw, false);
  run(do_btf, 3, json, true);
  run(do_btf, 5, c, false);
  drop_tmp(f);
#elif BPFTOOL_CMD == 6
  // Two files from one input: a little-endian u32 length, the base BTF, then the split BTF.
  if (size < 4)
    return -1;
  uint32_t n = (uint32_t)data[0] | (uint32_t)data[1] << 8 | (uint32_t)data[2] << 16 |
               (uint32_t)data[3] << 24;
  data += 4;
  size -= 4;
  if (n > size)
    return -1;
  char *base = write_tmp(data, n);
  char *f = write_tmp(data + n, size - n);
  // main(): `-B BASE` -> base_btf = btf__parse_split(BASE, NULL); on failure it exits before the command.
  base_btf = btf__parse_split(base, NULL);
  if (base_btf) {
    char *raw[] = {"dump", "file", f, "format", "raw", NULL};
    char *c[] = {"dump", "file", f, "format", "c", NULL};
    run(do_btf, 5, raw, false);
    run(do_btf, 5, c, false);
    btf__free(base_btf);
    base_btf = NULL;
  }
  drop_tmp(f);
  drop_tmp(base);
#elif BPFTOOL_CMD == 2 || BPFTOOL_CMD == 3
  char *f = write_tmp(data, size);
  char *av[] = {BPFTOOL_CMD == 2 ? "skeleton" : "subskeleton", f, "name", "fuzz", NULL};
  run(do_gen, 4, av, false);
  drop_tmp(f);
#elif BPFTOOL_CMD == 4
  char *f = write_tmp(data, size);
  char *out = write_tmp(NULL, 0);
  char *av[] = {"object", out, f, NULL};
  run(do_gen, 3, av, false);
  drop_tmp(out);
  drop_tmp(f);
#elif BPFTOOL_CMD == 5
  // Two files from one input: a little-endian u32 length, the source BTF, then the BPF object.
  if (size < 4)
    return -1;
  uint32_t n = (uint32_t)data[0] | (uint32_t)data[1] << 8 | (uint32_t)data[2] << 16 |
               (uint32_t)data[3] << 24;
  data += 4;
  size -= 4;
  if (n > size)
    return -1;
  char *src = write_tmp(data, n);
  char *obj = write_tmp(data + n, size - n);
  char *out = write_tmp(NULL, 0);
  char *av[] = {"min_core_btf", src, out, obj, NULL};
  run(do_gen, 4, av, false);
  drop_tmp(out);
  drop_tmp(obj);
  drop_tmp(src);
#else
#error "unknown BPFTOOL_CMD"
#endif
  return 0;
}
