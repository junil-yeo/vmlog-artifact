// SPDX-License-Identifier: GPL-2.0
/*
 * clean_vmlog.ko — moduleless VMLog teardown (self-discovery, no host handoff).
 *
 * After `rmmod vmlog`, the module is gone but its hooks keep firing: the direct
 * ftrace hooks (individual persistent kzalloc'd ftrace_ops) + the module_alloc'd
 * XOM copy (crossing stub + per-hook trampolines + workers) + the host EPT[1] +
 * WP/XOM protection all survive.  This module — loaded as a SEPARATE, LATER phase
 * — tears that down cleanly WITHOUT any information handed over from vmlog: it
 * self-discovers everything by walking ftrace's own registered-ops list.
 *
 * Order (safety-critical):
 *   1. VMCALL 103 UNSET_PROT   — host releases ALL WP+XOM+ranges (host-tracked;
 *                                needs no page list).  Makes fentry writable (so
 *                                unregister's text-poke works) and the copy
 *                                readable/freeable.
 *   2. Walk ftrace_ops_list, collect the DIRECT ops whose direct_call trampoline
 *      lives in a vmalloc region owned by NO loaded module (our orphan XOM copy).
 *      The copy is the region holding the MOST such trampolines — all 86-99 hooks
 *      share the single copy block.  (We use register_ftrace_direct, NOT BPF; the
 *      density test is just cheap insurance against any OTHER kernel direct-call
 *      user, of which our config has none.)
 *   3. unregister_ftrace_direct(op, op->direct_call) + kfree(op) for each.  This
 *      restores each fentry and drains in-flight crossings (the cli/sti crossing
 *      is non-preemptible, so ftrace's task-RCU sync waits for it).
 *   3b. Redirect the returns of tasks asleep inside a hooked body.  An exit or
 *      entry+exit trampoline calls the body, so a task blocked in it (recvfrom,
 *      vfork, a sleeping vfs call) holds a return address into the copy that no
 *      RCU-tasks flavour waits for: a voluntary sleep counts as quiescent.  With
 *      every CPU stopped, each such address on any task's stack is replaced by a
 *      stub that unwinds the trampoline's frame and returns to the body's caller
 *      without recording -- the hooks are off by now.
 *   4. module_memfree(copy_base) — ONE call frees the whole XOM copy block.
 *   5. VMCALL 104 UNSET_EPT     — tear down EPT[1] (now safe: no hooks, drained).
 *      Skipped when init had to leak the copy: a crossing can still run then.
 *
 * Usage:
 *   rmmod vmlog             # moduleless: hooks/XOM/EPT[1] left active
 *   insmod clean_vmlog.ko   # this: full self-discovered teardown
 *   rmmod clean_vmlog       # frees the XOM copy (if init saved it), then VMCALL 104 UNSET_EPT
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/ftrace.h>
#include <linux/vmalloc.h>
#include <linux/slab.h>
#include <linux/rcupdate.h>
#include <linux/stop_machine.h>
#include <linux/sched/signal.h>

#define VMCALL_UNSET_PROT   103   /* remove ALL protection (host-tracked)   */
#define VMCALL_UNSET_EPT    104   /* tear down EPT[1] + crossing pages      */

#define CLEAN_MAX_HOOKS     256   /* headroom over vmlog's attachment count  */
#define CLEAN_MIN_DENSITY   8     /* our copy holds 86-99; a stray direct   */
				  /* trampoline holds 1 -> unambiguous      */

/* ftrace direct-call unregister API portability (6.1 vs 6.6/6.8): the ops-based
 * helper was renamed in 6.6 (dropping _multi) and gained a free_filters arg.
 *   >= 6.6 : unregister_ftrace_direct(ops, addr, free)   [3-arg]
 *   <  6.6 : unregister_ftrace_direct_multi(ops, addr)   [2-arg]
 * On < 6.6 the bare "unregister_ftrace_direct" symbol is the OLD ip-based call,
 * so we must resolve the _multi name for our ops-registered hooks (6.1). */
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
#define CVM_UNREG_SYM              "unregister_ftrace_direct"
typedef int (*cvm_unreg_t)(struct ftrace_ops *, unsigned long, bool);
#define CVM_UNREG(fn, ops, addr)   ((fn)((ops), (addr), true))
#else
#define CVM_UNREG_SYM              "unregister_ftrace_direct_multi"
typedef int (*cvm_unreg_t)(struct ftrace_ops *, unsigned long);
#define CVM_UNREG(fn, ops, addr)   ((fn)((ops), (addr)))
#endif

/* Per-ops direct trampoline addr.  6.6+ exposes it as ftrace_ops.direct_call; 6.1
 * has no such field (and struct ftrace_hash is opaque in the public headers), so
 * mirror the long-stable hash layout to reach the ops's filter ip and resolve the
 * registered addr via the kallsyms'd ftrace_find_rec_direct.  A bad layout guess
 * or an unresolved helper returns 0 -> that ops is skipped (clean leaves the copy
 * mapped), never a crash. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
static inline unsigned long cvm_direct_addr(struct ftrace_ops *op)
{
	return op->direct_call;
}
#else
struct cvm_ftrace_hash {
	unsigned long		size_bits;
	struct hlist_head	*buckets;
	unsigned long		count;
	unsigned long		flags;
	struct rcu_head		rcu;
};
static unsigned long (*cvm_p_find_rec_direct)(unsigned long);
static unsigned long cvm_direct_addr(struct ftrace_ops *op)
{
	struct cvm_ftrace_hash *h;
	struct ftrace_func_entry *e;
	int i;

	if (!op->func_hash || !cvm_p_find_rec_direct)
		return 0;
	h = (struct cvm_ftrace_hash *)rcu_dereference_raw(op->func_hash->filter_hash);
	if (!h || !h->buckets || h->size_bits == 0 || h->size_bits > 16)
		return 0;
	for (i = 0; i < (1 << h->size_bits); i++)
		hlist_for_each_entry(e, &h->buckets[i], hlist)
			return cvm_p_find_rec_direct(e->ip);
	return 0;
}
#endif

/* nr -> rax, rbx, rcx; returns rax. */
static long clean_vmcall(unsigned int nr, unsigned long rbx, unsigned int rcx)
{
	long ret;

	asm volatile("mov %1, %%rax\n\t"
		     "mov %2, %%rbx\n\t"
		     "mov %3, %%rcx\n\t"
		     "vmcall\n\t"
		     "mov %%rax, %0\n\t"
		     : "=r"(ret)
		     : "r"((unsigned long)nr), "r"(rbx), "r"((unsigned long)rcx)
		     : "rax", "rbx", "rcx", "memory");
	return ret;
}

static unsigned long clean_kln_resolve(void)
{
	struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
	unsigned long addr;

	if (register_kprobe(&kp))
		return 0;
	addr = (unsigned long)kp.addr;
	unregister_kprobe(&kp);
	return addr;
}

/* ── 3b: returns into the copy from tasks asleep in a hooked body ──────────
 * Every wrapping trampoline (exit, entry+exit, kernel-internal) sets up
 *     push %rbp; mov %rsp,%rbp; ... call <body continuation>
 * and, once the body returns, records and unwinds with
 *     mov %rbp,%rsp; pop %rbp; add $8,%rsp; ret
 * (the add discards fentry's own return slot).  The stub is that unwind and
 * nothing else; %rax still holds the body's return value.  It lives in a page of
 * its own that is never freed, since a redirected task may wake at any time. */
static const u8 cvm_stub_code[] = {
	0x48, 0x89, 0xec,               /* mov %rbp,%rsp */
	0x5d,                           /* pop %rbp      */
	0x48, 0x83, 0xc4, 0x08,         /* add $8,%rsp   */
	0xc3,                           /* ret           */
};
#define CVM_TRAMP_SCAN 128              /* bytes of each trampoline searched for its body call */

static unsigned long cvm_rets[CLEAN_MAX_HOOKS];  /* the address after each body call */
static int cvm_nrets;
static unsigned long cvm_lo, cvm_hi, cvm_stub, cvm_text_lo, cvm_text_hi;
static unsigned long cvm_redirected, cvm_tasks_redirected;

/* The body call: E8 rel32 whose target is kernel text outside the copy (the
 * calls to the dispatcher land inside it).  The copy is readable again once
 * VMCALL 103 has released the execute-only mapping.  The search stops where the
 * next trampoline begins (end), so an entry trampoline -- which jumps to its
 * body instead of calling it -- does not pick up its neighbour's call. */
static void cvm_find_rets(unsigned long tramp, unsigned long end)
{
	unsigned long p, tgt;
	int i;

	if (end > tramp + CVM_TRAMP_SCAN)
		end = tramp + CVM_TRAMP_SCAN;
	if (end > cvm_hi)
		end = cvm_hi;
	for (p = tramp; p + 5 <= end; p++) {
		if (*(u8 *)p != 0xe8)
			continue;
		tgt = p + 5 + (long)*(s32 *)(p + 1);
		if (tgt >= cvm_lo && tgt < cvm_hi)
			continue;
		if (tgt < cvm_text_lo || tgt >= cvm_text_hi)
			continue;
		for (i = 0; i < cvm_nrets; i++)
			if (cvm_rets[i] == p + 5)
				return;
		if (cvm_nrets < CLEAN_MAX_HOOKS)
			cvm_rets[cvm_nrets++] = p + 5;
		return;
	}
}

static bool cvm_is_ret(unsigned long v)
{
	int i;

	if (v < cvm_lo || v >= cvm_hi)
		return false;
	for (i = 0; i < cvm_nrets; i++)
		if (cvm_rets[i] == v)
			return true;
	return false;
}

/* Runs with every CPU stopped, so no stack moves under it. */
static int cvm_redirect(void *arg)
{
	struct task_struct *g, *t;

	rcu_read_lock();
	for_each_process_thread(g, t) {
		unsigned long *s = t->stack, i, n = 0;

		if (!s)
			continue;
		for (i = 0; i < THREAD_SIZE / sizeof(*s); i++)
			if (cvm_is_ret(s[i])) {
				s[i] = cvm_stub;
				n++;
			}
		if (n) {
			cvm_redirected += n;
			cvm_tasks_redirected++;
		}
	}
	rcu_read_unlock();
	return 0;
}

/* Deferred to __exit: the XOM copy to free + how to free it (resolved in init).
 * NULL copy => nothing to free (no dense moduleless region, or a fentry restore
 * failed and we deliberately leaked the copy). */
static void *saved_copy_base;
/* init leaked the copy (fail > 0): a crossing can still run, so EPT[1] stays */
static bool ept_must_stay;
static void (*saved_module_memfree)(void *);

static int __init clean_vmlog_init(void)
{
	unsigned long (*kln)(const char *);
	struct ftrace_ops * __rcu *ops_list_ptr;   /* &ftrace_ops_list          */
	struct ftrace_ops *list_end;               /* &ftrace_list_end sentinel */
	struct vm_struct *(*p_find_vm_area)(const void *);
	void (*p_module_memfree)(void *);
	struct module *(*p_module_address)(unsigned long);
	cvm_unreg_t p_unreg;
	void (*p_sync_rcu_tasks)(void);
	void (*p_sync_rcu_tasks_plain)(void);
	void *(*p_module_alloc)(unsigned long);
	int (*p_set_memory_rox)(unsigned long, int);
	unsigned long p_stext, p_etext;
	struct ftrace_ops *op;
	/* static (not on the kernel stack): 3 x 256 pointer-sized entries is too big a frame */
	static struct ftrace_ops *cand_op[CLEAN_MAX_HOOKS];
	static void              *cand_base[CLEAN_MAX_HOOKS];
	static unsigned long      cand_dc[CLEAN_MAX_HOOKS];   /* direct addr, cached */
	int ncand = 0, i, j;
	void *copy_base = NULL;
	int   best = 0;
	long r;

	kln = (void *)clean_kln_resolve();
	if (!kln) { pr_err("clean_vmlog: kallsyms_lookup_name resolve failed\n"); return -ENOENT; }

	ops_list_ptr     = (void *)kln("ftrace_ops_list");
	list_end         = (void *)kln("ftrace_list_end");
	p_find_vm_area   = (void *)kln("find_vm_area");
	p_module_memfree = (void *)kln("module_memfree");
	p_module_address = (void *)kln("__module_address");
	p_unreg          = (void *)kln(CVM_UNREG_SYM);
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
	cvm_p_find_rec_direct = (void *)kln("ftrace_find_rec_direct");   /* 6.1 direct addr */
#endif
	/* RUDE variant: forces every CPU through a context switch (IPI), which is the
	 * only thing that drains a task still executing our NON-PREEMPTIBLE (cli/sti)
	 * crossing deep inside the copy — the plain synchronize_rcu_tasks only waits
	 * for voluntary scheduling and misses it.  (This is exactly what ftrace uses
	 * to free trampolines a CPU may be running.) */
	p_sync_rcu_tasks = (void *)kln("synchronize_rcu_tasks_rude");
	p_sync_rcu_tasks_plain = (void *)kln("synchronize_rcu_tasks");
	p_module_alloc   = (void *)kln("module_alloc");
	p_set_memory_rox = (void *)kln("set_memory_rox");
	p_stext          = kln("_stext");
	p_etext          = kln("_etext");
	if (!ops_list_ptr || !list_end || !p_find_vm_area || !p_module_memfree ||
	    !p_module_address || !p_unreg) {
		pr_err("clean_vmlog: symbol resolve failed (list=%d end=%d fva=%d mmf=%d ma=%d unreg=%d)\n",
		       !!ops_list_ptr, !!list_end, !!p_find_vm_area, !!p_module_memfree,
		       !!p_module_address, !!p_unreg);
		return -ENOSYS;
	}

	/* 1) Release ALL protection (host-tracked, one shot). */
	r = clean_vmcall(VMCALL_UNSET_PROT, 0, 0);
	pr_info("clean_vmlog: VMCALL 103 UNSET_PROT released %ld pages\n", r);

	/* 2) Self-discover the moduleless direct hooks: DIRECT ops whose trampoline
	 * is in a vmalloc region owned by no loaded module (our orphan XOM copy). */
	rcu_read_lock();
	for (op = rcu_dereference_raw(*ops_list_ptr);
	     op && op != list_end && ncand < CLEAN_MAX_HOOKS;
	     op = rcu_dereference_raw(op->next)) {
		unsigned long dc = cvm_direct_addr(op);
		struct vm_struct *area;

		if (!(op->flags & FTRACE_OPS_FL_DIRECT) || !dc)
			continue;
		area = p_find_vm_area((void *)dc);
		if (!area)                       /* not vmalloc-backed */
			continue;
		if (p_module_address(dc))        /* belongs to a loaded module -> not ours */
			continue;
		cand_op[ncand]   = op;
		cand_base[ncand] = area->addr;   /* the whole allocation's base */
		cand_dc[ncand]   = dc;           /* cache: reused for unregister below */
		ncand++;
	}
	rcu_read_unlock();

	/* 2b) Pick the DENSEST region (the base shared by the most trampolines) — our
	 * XOM copy holds all 86-99 hooks; a stray direct trampoline holds one. */
	for (i = 0; i < ncand; i++) {
		int cnt = 0;
		for (j = 0; j < ncand; j++)
			if (cand_base[j] == cand_base[i])
				cnt++;
		if (cnt > best) { best = cnt; copy_base = cand_base[i]; }
	}
	pr_info("clean_vmlog: self-discovered %d direct hook(s); densest region @%p x%d\n",
		ncand, copy_base, best);

	if (best < CLEAN_MIN_DENSITY) {
		pr_warn("clean_vmlog: no dense moduleless region (best=%d < %d) — skipping hook/copy free\n",
			best, CLEAN_MIN_DENSITY);
		copy_base = NULL;
	}

	/* 3) Unregister every hook that targets the copy region.  unregister_ftrace_
	 * direct() restores each fentry (removes the `call <copy trampoline>`) and
	 * drains the trampoline synchronously.  We CHECK the return: if any fails the
	 * fentry still points into the copy, so freeing the copy would fault that
	 * fentry on the next syscall — in that case we leave the copy mapped. */
	if (copy_base) {
		int want = 0, ok = 0, fail = 0;

		for (i = 0; i < ncand; i++) {
			int rc;

			if (cand_base[i] != copy_base)
				continue;
			want++;
			rc = CVM_UNREG(p_unreg, cand_op[i], cand_dc[i]);
			if (rc) {
				pr_warn("clean_vmlog: unregister op %d failed (%d) — fentry still hooked\n", i, rc);
				fail++;
				cand_op[i] = NULL;   /* not safe to free */
			} else {
				ok++;
			}
		}
		pr_info("clean_vmlog: unregistered %d/%d hooks (%d failed)\n", ok, want, fail);

		/* Drain: ensure no task is still inside a (soon-to-be-freed) trampoline
		 * and any ftrace deferred work + RCU readers of the ops have quiesced
		 * BEFORE we kfree the ops or unmap the copy. */
		if (p_sync_rcu_tasks)
			p_sync_rcu_tasks();
		/* A task preempted inside a trampoline's own instructions (before its
		 * cli, or between the body's return and the cli) is not quiescent for
		 * the plain RCU-tasks flavour, which waits for it. */
		if (p_sync_rcu_tasks_plain)
			p_sync_rcu_tasks_plain();

		/* 3b) Tasks asleep inside a hooked body return through the stub. */
		{
			struct vm_struct *area = p_find_vm_area(copy_base);
			void *stub = p_module_alloc ? p_module_alloc(PAGE_SIZE) : NULL;

			cvm_lo = (unsigned long)copy_base;
			cvm_hi = area ? cvm_lo + get_vm_area_size(area) : cvm_lo;
			cvm_text_lo = p_stext;
			cvm_text_hi = p_etext;
			for (i = 0; i < ncand; i++) {
				unsigned long end = cvm_hi;

				if (cand_base[i] != copy_base)
					continue;
				for (j = 0; j < ncand; j++)
					if (cand_base[j] == copy_base &&
					    cand_dc[j] > cand_dc[i] && cand_dc[j] < end)
						end = cand_dc[j];
				cvm_find_rets(cand_dc[i], end);
			}
			if (stub && p_set_memory_rox) {
				memcpy(stub, cvm_stub_code, sizeof(cvm_stub_code));
				p_set_memory_rox((unsigned long)stub, 1);
				cvm_stub = (unsigned long)stub;
				stop_machine(cvm_redirect, NULL, NULL);
				pr_info("clean_vmlog: %d body call(s) found; %lu return(s) on %lu task stack(s) redirected to the stub @%p\n",
					cvm_nrets, cvm_redirected, cvm_tasks_redirected, stub);
			} else {
				pr_warn("clean_vmlog: no stub page -- a task asleep in a hooked body could return into the copy; LEAKING it\n");
				fail++;
			}
		}

		/* Free the ops (now RCU-quiescent — they are plain heap, unrelated to the
		 * loader path, so this is always safe here). */
		for (i = 0; i < ncand; i++)
			if (cand_base[i] == copy_base && cand_op[i])
				kfree(cand_op[i]);

		/* DEFER the XOM-copy free + EPT teardown to __exit (see below).  Doing it
		 * HERE is unsafe by construction: clean_vmlog is loaded via finit_module,
		 * which is one of the hooks — so THIS very call chain crossed into the copy
		 * on the way in, and freeing the copy under our own feet #PF's the running
		 * finit_module.  By __exit (operator `rmmod clean_vmlog`) that finit_module
		 * has fully returned AND every hook is already unregistered (above), so NO
		 * execution path can reach the copy: the free is deterministically safe. */
		if (!fail) {
			saved_copy_base    = copy_base;
			saved_module_memfree = p_module_memfree;
			pr_info("clean_vmlog: hooks off + protection released; XOM copy @%p + EPT[1] will be freed on rmmod\n",
				copy_base);
		} else {
			ept_must_stay = true;
			pr_warn("clean_vmlog: %d fentry restore(s) failed — LEAKING XOM copy @%p to stay safe\n",
				fail, copy_base);
		}
	}

	return 0;
}

static void __exit clean_vmlog_exit(void)
{
	long r;

	/* Deterministic-safe resource reclaim: we are in the delete_module (rmmod
	 * clean_vmlog) path, and __init already unregistered EVERY hook — so no
	 * syscall can cross into the XOM copy, and the finit_module that loaded us is
	 * long gone.  Nothing references the copy or EPT[1], so freeing them now can
	 * fault nothing. */
	if (saved_copy_base && saved_module_memfree) {
		saved_module_memfree(saved_copy_base);
		pr_info("clean_vmlog: module_memfree(XOM copy @%p)\n", saved_copy_base);
	}
	/* A copy init had to leak can still be entered (a hook left in place, or a
	 * task asleep in a body with no stub to return through); its VMFUNC would
	 * #UD inside the cli window once EPT[1] is gone. */
	if (ept_must_stay) {
		pr_warn("clean_vmlog: XOM copy leaked, hooks may still cross — leaving EPT[1] up (no VMCALL 104)\n");
		return;
	}
	r = clean_vmcall(VMCALL_UNSET_EPT, 0, 0);
	pr_info("clean_vmlog: VMCALL 104 UNSET_EPT returned %ld — teardown complete\n", r);
}

module_init(clean_vmlog_init);
module_exit(clean_vmlog_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("VMLog moduleless teardown: self-discover hooks via ftrace_ops_list, free XOM copy, tear down EPT[1]");
