// Seed program with CO-RE relocations (field offsets, existence, type ids) for gen-min-core-btf.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

struct task_struct {
	int pid;
	int tgid;
	struct task_struct *parent;
	char comm[16];
} __attribute__((preserve_access_index));

int seen_pid;
int has_tgid;

SEC("kprobe/do_nanosleep")
int probe(void *ctx)
{
	struct task_struct *t = (void *)bpf_get_current_task();

	seen_pid = BPF_CORE_READ(t, parent, pid);
	has_tgid = bpf_core_field_exists(t->tgid);
	return bpf_core_type_id_kernel(struct task_struct);
}
