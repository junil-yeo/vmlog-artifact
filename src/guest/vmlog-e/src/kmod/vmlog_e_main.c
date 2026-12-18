// SPDX-License-Identifier: GPL-2.0
/*
 * vmlog_e_main.c — the kfunc the eBPF recorder calls, and the plumbing that
 * gives it something to read.
 *
 * The eBPF program assembles a record into a per-CPU scratch map and then calls
 * bpf_vmlog_emit() with a chunk count.  This file turns that count into a run of
 * domain crossings.
 *
 * WHY A COUNT AND NOT A POINTER
 *   A pointer argument would let any caller name any kernel address and have its
 *   contents copied into the log, and a wrong one would fault with interrupts
 *   disabled.  The kfunc therefore derives the scratch address itself; the only
 *   thing the caller controls is how many chunks to take, and that is bounded.
 *
 * WHY THE LOOP IS HERE AND NOT IN THE eBPF PROGRAM
 *   One call per record instead of one per chunk keeps the whole record inside a
 *   single interrupt-free region, which is what VMLog does, and keeps the eBPF
 *   program small enough that the verifier is not asked to unroll a call per
 *   chunk.
 *
 * WHY local_irq_save AND NOT cli
 *   VMLog is forced onto the bare instructions because its recorder sits on an
 *   execute-only page where lockdep and tracing cannot run, and pays for it with
 *   an unconditional sti that leaves the caller's interrupt flag set regardless
 *   of what it was.  This path is ordinary module text, so it can put the flag
 *   back the way it found it.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/percpu.h>
#include <linux/irqflags.h>
#include <linux/sched.h>
#include <linux/thread_info.h>
#include <linux/seq_file.h>
#include <linux/sched/signal.h>
#include "vmlog_e.h"
#include "vmlog_e_crossing.h"
#include "vmlog_abi.h"   /* VMCALL numbers: the host contract, not local constants */
#include "vmlog_e_protect.h"

/*
 * The eBPF side cannot include vmlog_abi.h, so vmlog_e.h restates the
 * base-chunk layout.  This module sees both, which makes it the one place a
 * divergence can be caught — at build time, rather than as a record that decodes
 * into the wrong fields.
 */
static_assert(VL_CHUNK_SIZE     == BPF_CHUNK_SIZE,      "chunk size drifted");
static_assert(VL_BASE_HDR_SIZE  == BASE_HDR_SIZE,       "base header size drifted");
static_assert(VL_OFF_META       == BASE_OFF_META,       "meta offset drifted");
static_assert(VL_OFF_TS         == BASE_OFF_TS,         "ts offset drifted");
static_assert(VL_OFF_WIDTH_DESC == BASE_OFF_WIDTH_DESC, "width_desc offset drifted");
static_assert(VL_OFF_PAYLOAD    == BASE_OFF_PAYLOAD,    "payload offset drifted");
static_assert(VL_PAYLOAD_CAP    == BASE_PAYLOAD_CAP,    "payload cap drifted");
static_assert(VL_RECORD_ID_MASK == RECORD_ID_MASK,      "record id mask drifted");
static_assert(VL_BODY_FLAG      == BODY_FLAG,           "body flag drifted");
static_assert(VL_BODY_HDR_SIZE  == BODY_HDR_SIZE,       "body header size drifted");
static_assert(VL_BODY_PAYLOAD   == BODY_PAYLOAD_SIZE,   "body payload size drifted");
static_assert(VL_BODY_OFF_TID   == BODY_OFF_OWNER_TID,  "body tid offset drifted");
static_assert(VL_BODY_OFF_META  == BODY_OFF_META,       "body meta offset drifted");
static_assert(VL_BODY_OFF_IDXLO == BODY_OFF_IDXLO,      "body idxlo offset drifted");
static_assert(VL_BODY_MAGIC     == BODY_MAGIC,          "body magic drifted");
static_assert(VL_BODY_TYPE_SHIFT== BODY_TYPE_SHIFT,     "body type shift drifted");
static_assert(VL_BODY_TRUNC     == BODY_TRUNC,          "body trunc drifted");
static_assert(VL_BODY_END       == BODY_END,            "body end drifted");
static_assert(VL_BODY_TYPE_S    == BODY_TYPE_S,         "body type S drifted");
static_assert(VL_BODY_TYPE_D    == BODY_TYPE_D,         "body type D drifted");
static_assert(VL_BODY_TYPE_SA   == BODY_TYPE_SA,        "body type SA drifted");
static_assert(VL_MAX_DATA_LEN   == MAX_DATA_LEN,        "max data len drifted");

#define TAG "vmlog-e: "

/*
 * setup_ept=0 loads the module without asking the host for EPT[1].  Every emit
 * is then refused, which is the safe way to exercise the kfunc binding and the
 * scratch handover on a host that has not been brought up.
 */
static bool setup_ept = true;
module_param(setup_ept, bool, 0444);
MODULE_PARM_DESC(setup_ept, "issue VMCALL 101 at load (default 1); 0 keeps delivery refused");


/*
 * Until the host has patched the crossing stub, the stub still carries the
 * sentinel immediate and loading it into CR3 takes the guest down with no oops
 * and no log.  Nothing may cross before VMCALL 101 has returned zero, so the
 * emit path is gated on this and the gate is set nowhere else.
 */
static bool ept_ready;

static struct bpf_map *scratch_map;   /* held; outlives the loader */
/* The open file that armed the protection, so its close can take it back. */
static struct file *prot_owner;
/*
 * The prog arrays that keep the protected programs from being freed.
 *
 * Held for as long as the protection is, and put by "disarm" — never by the
 * release handler, because a program still referenced here still holds a
 * reference to this module, so putting them is the step that makes rmmod
 * possible again.  See the maps' comment in vmlog_e.bpf.c.
 */
#define VL_HOLD_MAX 3
static struct bpf_map *hold_maps[VL_HOLD_MAX];
static u32 hold_n;

static void ve_release_holders(void)
{
	u32 i;

	for (i = 0; i < hold_n; i++) {
		if (hold_maps[i])
			bpf_map_put(hold_maps[i]);
		hold_maps[i] = NULL;
	}
	if (hold_n)
		pr_info(TAG "%u program holder(s) released\n", hold_n);
	hold_n = 0;
}
static atomic64_t st_records = ATOMIC64_INIT(0);
static atomic64_t st_chunks  = ATOMIC64_INIT(0);
static atomic64_t st_refused = ATOMIC64_INIT(0);

/* This CPU's scratch value, or NULL before the loader has handed the map over. */
static inline void *ve_scratch_this_cpu(void)
{
	struct bpf_array *arr;

	if (unlikely(!scratch_map))
		return NULL;
	arr = container_of(scratch_map, struct bpf_array, map);
	return this_cpu_ptr(arr->pptrs[0]);
}

/* ---- the kfunc ---------------------------------------------------------- */
__diag_push();
__diag_ignore_all("-Wmissing-prototypes",
		  "a kfunc is reached only from BPF and needs no prototype");

/*
 * Emit the first n_chunks chunks of this CPU's OUTPUT zone.
 * Returns the number emitted, so a caller that is refused can tell.
 */
/*
 * Its own page-aligned section, with a marker after it, so the execute-only
 * region can be exactly this function and nothing else.  Without the section
 * the region would have to be [symbol, symbol + size), and a module cannot ask
 * how long its own function is — kallsyms_lookup_size_offset is not exported.
 * The kmod Makefile also stops the compiler splitting this into a .cold half,
 * which would otherwise sit at an unrelated address and outside the region.
 */
__attribute__((section(".vmlog_xom"), aligned(4096)))
__bpf_kfunc int bpf_vmlog_emit(__u32 n_chunks)
{
	const __u64 *out;
	unsigned long flags;
	void *scratch;
	__u32 i;

	if (unlikely(!READ_ONCE(ept_ready))) {
		atomic64_inc(&st_refused);
		return -ENODEV;      /* host has not built EPT[1]; crossing would be fatal */
	}
	if (unlikely(n_chunks == 0))
		return 0;
	if (unlikely(n_chunks > VL_MAX_CHUNKS)) {
		atomic64_inc(&st_refused);
		return -EINVAL;
	}

	scratch = ve_scratch_this_cpu();
	if (unlikely(!scratch)) {
		atomic64_inc(&st_refused);
		return -ENODEV;
	}
	out = (const __u64 *)((char *)scratch + VL_OUTPUT_OFF);

	/*
	 * One interrupt-free region for the whole record, so its chunks reach the
	 * ingress ring as a unit.  The crossing stub carries no interrupt
	 * discipline of its own, which is what allows the region to span the loop.
	 */
	local_irq_save(flags);
	for (i = 0; i < n_chunks; i++, out += VL_CHUNK_SIZE / sizeof(*out))
		vmlog_e_crossing(out[0], out[1], out[2], out[3], out[4]);
	local_irq_restore(flags);

	atomic64_inc(&st_records);
	atomic64_add(n_chunks, &st_chunks);
	return n_chunks;
}

/* The end of the execute-only region.  Page-aligned so the region ends on a
 * page boundary and covers no code that is not the kfunc. */
__attribute__((section(".vmlog_xom"), aligned(4096), used))
void vmlog_e_xom_end(void)
{
}

__diag_pop();

/* BTF_KFUNCS_START, not BTF_SET8_START, wherever the kernel has it.
 *
 * Linux 6.7 added BTF_SET8_KFUNCS and made register_btf_kfunc_id_set() reject a
 * set that does not carry it.  Only BTF_KFUNCS_START sets the flag; the older
 * spelling still compiles and still produces valid BTF, so the mistake is
 * invisible until insmod, where it surfaces as a bare -EINVAL that this module
 * used to report as "module BTF missing?" -- a misdiagnosis, since the BTF was
 * there all along.  6.6 has no BTF_KFUNCS_START, hence the feature test rather
 * than a version test. */
#ifdef BTF_KFUNCS_START
BTF_KFUNCS_START(vmlog_e_kfuncs)
BTF_ID_FLAGS(func, bpf_vmlog_emit)
BTF_KFUNCS_END(vmlog_e_kfuncs)
#else
BTF_SET8_START(vmlog_e_kfuncs)
BTF_ID_FLAGS(func, bpf_vmlog_emit)
BTF_SET8_END(vmlog_e_kfuncs)
#endif

static const struct btf_kfunc_id_set vmlog_e_kfunc_set = {
	.owner = THIS_MODULE,
	.set   = &vmlog_e_kfuncs,
};

/* ---- host bring-up: VMCALL 101 ------------------------------------------ */
/*
 * Register the crossing stub with the host, which then verifies the sentinel at
 * a fixed page offset, overwrites it with this VM's randomized bounce-CR3 base,
 * and builds EPT[0]'s mini-PT, the per-vCPU EPT[1], and the per-vCPU counter and
 * ingress pages.  Calling convention copied from the production front end rather
 * than reconstructed: rax = 101, rbx = stub GVA, rcx = stub GPA, result in rax.
 */
static long ve_vmcall(unsigned long nr, unsigned long rbx, unsigned long rcx)
{
	long ret;

	asm volatile("mov %1, %%rax\n\t"
		     "mov %2, %%rbx\n\t"
		     "mov %3, %%rcx\n\t"
		     "vmcall\n\t"
		     "mov %%rax, %0\n\t"
		     : "=r"(ret)
		     : "r"(nr), "r"(rbx), "r"(rcx)
		     : "rax", "rbx", "rcx", "memory");
	return ret;
}

static int ve_setup_ept(void)
{
	unsigned long stub_gva = (unsigned long)&vmlog_e_crossing;
	struct page *stub_page;
	unsigned long stub_gpa;
	long ret;

	/* The stub must be page-aligned: the host lays the EPT[1] image over the
	 * whole page and patches at offsets measured from its base. */
	if (stub_gva & ~PAGE_MASK) {
		pr_err(TAG "crossing stub is not page-aligned (gva=0x%lx)\n", stub_gva);
		return -EINVAL;
	}
	stub_page = vmalloc_to_page((void *)stub_gva);
	if (!stub_page) {
		pr_err(TAG "vmalloc_to_page failed for stub gva=0x%lx\n", stub_gva);
		return -EFAULT;
	}
	stub_gpa = page_to_pfn(stub_page) << PAGE_SHIFT;

	ret = ve_vmcall(VMCALL_SET_EPT, stub_gva, stub_gpa);
	if (ret) {
		pr_err(TAG "VMCALL %d failed: %ld (host dmesg says why; -EBUSY means a "
		       "previous setup was never torn down, a sentinel mismatch means "
		       "the stub bytes drifted)\n", VMCALL_SET_EPT, ret);
		return (int)ret;
	}
	pr_info(TAG "EPT[1] active (stub gva=0x%lx gpa=0x%lx)\n", stub_gva, stub_gpa);

	/* Only here, and only after a zero return. */
	smp_store_release(&ept_ready, true);
	return 0;
}

/* ---- receiving the scratch map from the loader --------------------------- */
static ssize_t ve_proc_write(struct file *f, const char __user *ub,
			     size_t len, loff_t *off)
{
	struct bpf_map *map;
	char buf[64], *p;
	int fd;

	if (len == 0 || len >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ub, len))
		return -EFAULT;
	buf[len] = '\0';
	p = strim(buf);

	/*
	 * Three things arrive through this one file, distinguished by their first
	 * word.  A bare number is the scratch map's descriptor and is what the
	 * loader has always written; the other two carry the protection request.
	 *
	 *   <fd>                 the scratch map
	 *   prog <addr> <len>    a JIT'd program's kernel text, to write-protect
	 *   arm                  issue the hypercall for everything registered
	 *
	 * The addresses come from the loader because a module cannot get them:
	 * bpf_prog_get is not exported.  See vmlog_e_protect.c.
	 */
	if (!strncmp(p, "prog ", 5)) {
		u64 addr; u32 plen; char *sp;
		int r;

		p += 5;
		sp = strchr(p, ' ');
		if (!sp)
			return -EINVAL;
		*sp++ = '\0';
		if (kstrtou64(strim(p), 0, &addr) || kstrtou32(strim(sp), 0, &plen))
			return -EINVAL;
		r = ve_protect_add_prog(addr, plen);
		if (r)
			return r;
		pr_info(TAG "prog text registered: 0x%llx + %u\n", addr, plen);
		return len;
	}
	/*
	 * A prog array whose entries are the programs being protected.  Taking a
	 * reference to the map takes one to each program in it, which is what stops
	 * a killed loader from freeing text the host is denying writes to.
	 */
	if (!strncmp(p, "hold ", 5)) {
		struct bpf_map *hm;
		int hfd;

		if (hold_n >= VL_HOLD_MAX)
			return -ENOSPC;
		if (kstrtoint(strim(p + 5), 10, &hfd))
			return -EINVAL;
		hm = bpf_map_get((u32)hfd);
		if (IS_ERR(hm))
			return PTR_ERR(hm);
		if (hm->map_type != BPF_MAP_TYPE_PROG_ARRAY) {
			bpf_map_put(hm);
			return -EINVAL;
		}
		hold_maps[hold_n++] = hm;
		pr_info(TAG "program holder %u taken\n", hold_n);
		return len;
	}
	if (!strcmp(p, "arm")) {
		int r = ve_protect_arm();

		if (!r)
			/* Whoever armed it owns taking it back.  Recorded so the
			 * release handler below can tell this descriptor from the
			 * short-lived ones the map handover uses. */
			WRITE_ONCE(prot_owner, f);
		return r ? r : (ssize_t)len;
	}
	/*
	 * Before the programs are freed, and that is not the same moment as this
	 * module being unloaded.  A BPF program's text is written on the way out —
	 * bpf_jit_binary_pack_free puts the pack back — and doing that inside a
	 * range the host is denying writes to injects #GP into a kernel path with
	 * no handler.  The first run that armed protection took the guest down
	 * exactly there, twelve seconds in, when the loader detached.
	 */
	if (!strcmp(p, "disarm")) {
		ve_protect_disarm();
		WRITE_ONCE(prot_owner, NULL);
		/* Only now: while these are held the programs cannot be freed, which
		 * is the point, and they hold this module too — so this is also what
		 * makes rmmod possible again. */
		ve_release_holders();
		return len;
	}

	if (kstrtoint(p, 10, &fd))
		return -EINVAL;
	if (scratch_map)
		return -EBUSY;

	/* Runs in the loader's context, so its fd table is the one consulted. */
	map = bpf_map_get((u32)fd);
	if (IS_ERR(map)) {
		pr_err(TAG "bpf_map_get(%d): %ld\n", fd, PTR_ERR(map));
		return PTR_ERR(map);
	}
	if (map->map_type != BPF_MAP_TYPE_PERCPU_ARRAY ||
	    map->max_entries != 1 || map->value_size != VL_SCRATCH_SIZE) {
		pr_err(TAG "scratch must be a 1-entry per-CPU array of %u bytes; got type=%u entries=%u value=%u\n",
		       VL_SCRATCH_SIZE, map->map_type, map->max_entries, map->value_size);
		bpf_map_put(map);
		return -EINVAL;
	}

	/* Publish last: the kfunc reads this without a lock. */
	smp_store_release(&scratch_map, map);
	pr_info(TAG "scratch map held (%u B/CPU, output at +%u)\n",
		VL_SCRATCH_SIZE, VL_OUTPUT_OFF);
	return len;
}

/*
 * The loader dying is not the loader detaching.
 *
 * If it is killed with the protection armed, nothing writes "disarm": the
 * kernel closes its descriptors, frees the programs, and the free *writes their
 * text* — inside the range the host is denying.  That is a #GP in a kernel path
 * with no handler, and it is fatal.  VMLog never faces this because the text
 * it protects belongs to no one but itself; here it belongs to the loader.
 *
 * This closes it.  The loader holds the descriptor it armed with for as long as
 * the protection is meant to last, so any way it goes away — exit, ^C, SIGKILL,
 * an oops in the loader — the kernel calls this, synchronously, while it is
 * closing that process's files.  Freeing a BPF program is deferred to a
 * workqueue behind an RCU grace period (bpf_prog_free -> schedule_work), so a
 * synchronous release runs first with room to spare.
 *
 * Only the descriptor that armed it counts: the scratch-map handover opens and
 * closes this same file, and disarming on those closes would take the
 * protection off a second after it went on.
 */
static int ve_proc_release(struct inode *ino, struct file *f)
{
	if (READ_ONCE(prot_owner) != f)
		return 0;
	WRITE_ONCE(prot_owner, NULL);
	if (ve_protect_is_armed()) {
		pr_warn(TAG "the process holding the protection is gone; "
			    "taking it back before its programs are freed\n");
		ve_protect_disarm();
	}
	return 0;
}

static const struct proc_ops ve_proc_ops = {
	.proc_write   = ve_proc_write,
	.proc_release = ve_proc_release,
};

static int __init ve_init(void)
{
	int ret;

	/*
	 * Registered for BPF_PROG_TYPE_TRACING, which is what a tp_btf program
	 * loads as.  A raw_tracepoint program maps to no kfunc hook at all in
	 * this kernel and could not call this.
	 */
	ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_TRACING,
					&vmlog_e_kfunc_set);
	if (ret) {
		pr_err(TAG "kfunc registration failed: %d "
		       "(module BTF missing? see src/kmod/Makefile)\n", ret);
		return ret;
	}
	if (!proc_create(VL_PROC_NAME, 0200, NULL, &ve_proc_ops))
		return -ENOMEM;

	if (setup_ept) {
		ret = ve_setup_ept();
		if (ret) {
			remove_proc_entry(VL_PROC_NAME, NULL);
			return ret;   /* refuse to load rather than sit armed-but-broken */
		}
	} else {
		pr_warn(TAG "setup_ept=0: delivery stays refused (-ENODEV) for every event\n");
	}
	pr_info(TAG "loaded; write the scratch map fd to %s\n", VL_PROC_PATH);
	return 0;
}

static void __exit ve_exit(void)
{
	long r;


	remove_proc_entry(VL_PROC_NAME, NULL);
	if (scratch_map)
		bpf_map_put(scratch_map);

	/*
	 * Give EPT[1] back.  Without this the host keeps the VM registered and the
	 * next load is refused with -EBUSY, which is what it did the first time
	 * this module was reloaded.
	 *
	 * The number comes from the shared ABI header, not from the host's log
	 * message: that message still names an older number, and following it
	 * would have called the protection teardown instead.
	 *
	 * Doing this in __exit is safe here in a way it is not for the ftrace front
	 * end.  A BPF program that can reach the kfunc holds a reference to this
	 * module, so rmmod cannot run while anything is attached; by the time this
	 * executes, nothing can cross.
	 */
	/* Before anything else this module gives back: the protection names this
	 * module's own text, and freeing text the host still writes-tracks leaves
	 * it trapping on whatever the guest puts there next. */
	ve_protect_disarm();
	ve_release_holders();

	if (READ_ONCE(ept_ready)) {
		WRITE_ONCE(ept_ready, false);
		r = ve_vmcall(VMCALL_UNSET_EPT, 0, 0);
		if (r)
			pr_err(TAG "VMCALL %d (teardown) failed: %ld — the next load will "
			       "be refused\n", VMCALL_UNSET_EPT, r);
		else
			pr_info(TAG "EPT[1] torn down\n");
	}
	pr_info(TAG "records=%lld chunks=%lld refused=%lld\n",
		atomic64_read(&st_records), atomic64_read(&st_chunks),
		atomic64_read(&st_refused));
}

module_init(ve_init);
module_exit(ve_exit);
/*
 * bpf_map_get moved into a symbol namespace, so a module that calls it has to
 * say so: 6.6 exports it plainly, 6.8 exports it into BPF_INTERNAL and modpost
 * refuses the build without this ("uses symbol bpf_map_get from namespace
 * BPF_INTERNAL, but does not import it").  Importing a namespace nothing
 * exports from is inert, so this is unconditional rather than version-gated.
 */
MODULE_IMPORT_NS(BPF_INTERNAL);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("VMLog-E: eBPF front end, kfunc delivery into the VMLog host domain");
