// Seed program for the gen-* and btf-dump-file targets: maps, globals in .data/.bss/.rodata,
// a subprogram, a struct type with bitfields, an enum and a union.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

enum color { RED = 1, GREEN = 2, BLUE = 4 };
union num { int i; unsigned long long u; };
struct rec { int a; char name[16]; unsigned int flag : 3; unsigned int more : 5; enum color c; union num n; };

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, int);
	__type(value, struct rec);
} recs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, int);
	__type(value, long);
} counts SEC(".maps");

int counter = 1;
long total;
const volatile int limit = 7;
struct rec last_rec;

static __noinline int bump(int x)
{
	return x * limit + counter;
}

SEC("tracepoint/syscalls/sys_enter_write")
int on_write(void *ctx)
{
	int k = 0;
	struct rec *r = bpf_map_lookup_elem(&recs, &k);
	long *v = bpf_map_lookup_elem(&counts, &k);

	if (r) {
		r->a = bump(r->a);
		last_rec = *r;
	}
	if (v)
		__sync_fetch_and_add(v, 1);
	total += counter;
	return 0;
}

SEC("xdp")
int pass(struct xdp_md *ctx)
{
	return ctx->data_end > ctx->data ? XDP_PASS : XDP_DROP;
}
