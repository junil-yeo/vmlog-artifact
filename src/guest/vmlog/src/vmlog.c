// SPDX-License-Identifier: GPL-2.0
/*
 * vmlog.c — XOM log-generation region + crossing stub (one TU).
 *
 * This is the whole vmlog.ko module: the log-generation logic, the naked
 * xom_vmfunc crossing stub, the in-module hook trigger layer (direct_hook
 * ftrace-direct trampolines), and self-protection — module init/exit is the
 * entire pipeline (no separate loader or protection module).
 * Everything is placed in the .vmfunc_critical section so the log-gen pages and
 * the crossing-stub page form ONE contiguous execute-only (XOM) region (see
 * vmlog_abi.h "XOM log-generation region layout"):
 *
 *   [ xom_vmfunc stub (page-aligned, offset 0) | page-walk readers |
 *     xom_emitter | per-hook trampolines/shims | xom_dispatcher | per-record builders ]
 *
 * The whole region is discovered at init from the module's own sysfs base and
 * the ELF size of .vmfunc_critical, and the crossing stub is located via
 * &xom_vmfunc (VMCALL 101), so the exact position of any symbol within the
 * section does not matter for correctness. The stub is nonetheless pinned to
 * offset 0 (forward-declared ahead of the other .vmfunc_critical functions,
 * which makes GCC emit it first) purely as a SPACE optimization: an
 * aligned(4096) stub placed after other code wastes up to one padding page. A
 * toolchain that orders differently just yields a 1-page-larger region — still
 * correct.
 *
 * Why these layer boundaries (they are the minimum the constraints allow, not an
 * arbitrary split): the per-hook TRAMPOLINE is naked asm (CALL_DEPTH_ACCOUNT + the
 * zero-pc-relative-reloc self-copy rule), so it cannot hold C; the DISPATCHER is
 * exactly the per-record-id C logic (task_pt_regs, sign-extend, arg pick) the naked
 * trampoline cannot contain, kept as ONE shared function so its ~99-way switch is
 * not duplicated into every trampoline (XOM page budget); the EMITTER is the sole
 * crossing call-site; the SLICER and the
 * string/data BUILDERS are de-inlined shared bodies for that same page budget. No
 * layer here can be folded away without breaking one of these constraints.
 *
 * Control flow per hook:
 *   fentry -> per-hook naked XOM trampoline   (register_ftrace_direct; NO BPF
 *                                              kfunc, NO shared fprobe dispatch)
 *     cli   (first instruction of the worker — offset 0x0)
 *     xom_dispatcher reads args (task_pt_regs, nofault) -> builds 40B chunk(s)
 *        each chunk -> xom_emitter(c0..c4) -> xom_vmfunc(...)   (crosses to EPT[1])
 *     sti
 *     ret
 *
 * Invariants this file MUST preserve (see vmlog_abi.h):
 *   - CLI is held from the per-hook trampoline/shim across every vmfunc; hence ONE
 *     interrupt-free region.
 *   - EPT denies data reads on these X-only pages, therefore:
 *       * built with -fno-jump-tables (Makefile): no rodata jump table in .text;
 *       * NO data loads from this file's own text (no string literals / const
 *         tables referenced from the hot path);
 *       * every guest-memory dereference uses a *_nofault primitive: cli is
 *         held, so a sleeping fault would BUG; nofault fails closed instead.
 *   - `current` is safe here (fentry runs in process context); the timestamp is
 *     a raw inline rdtsc (no external call, no fault, safe under cli).
 */

#include <linux/kernel.h>
#include <linux/module.h>       /* module_init/exit, MODULE_* (merged crossing stub) */
#include <linux/moduleparam.h>  /* module_param (teardown_on_exit) */
#include <linux/gfp.h>          /* __get_free_pages for the manifest page */
#include <linux/vmalloc.h>      /* vmalloc_to_page (stub GVA->GPA) */
/* module_alloc / set_memory_ro / set_memory_x are NOT exported to modules, so
 * the self-copy path resolves them via kallsyms (vfd_kln_fn), same as the hooks. */
#include <linux/mm.h>           /* page_to_pfn */
#include <linux/smp.h>          /* on_each_cpu */
#include <asm/io.h>             /* virt_to_phys */
#include <linux/types.h>
#include <linux/sched.h>
#include <linux/timekeeping.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/bpf.h>
#include <linux/compiler.h>
#include <linux/objtool.h>
#include <linux/stringify.h>    /* __stringify() in the naked crossing stub */
#include <linux/uaccess.h>
#include <linux/cred.h>
#include <linux/cgroup.h>
#include <linux/mman.h>
#include <linux/uio.h>   /* iov_iter_count for the kernel-write hook */
#include <asm/ptrace.h>
#include <asm/processor.h>   /* task_pt_regs() */
#include <linux/sched/task_stack.h> /* task_stack_page() used by task_pt_regs() —
				    * not pulled in transitively on every
				    * supported kernel, so include it
				    * explicitly. */
#include <linux/pgtable.h>      /* gva_to_gpa page walk (self_protect) */
#include <asm/mem_encrypt.h>    /* __sme_clr (self_protect) */
#include <linux/kprobes.h>      /* kallsyms_lookup_name resolve (direct_hook) */
#include <asm/ibt.h>            /* ASM_ENDBR */
#include <asm/nospec-branch.h>  /* CALL_DEPTH_ACCOUNT (retbleed) */
#include <asm/linkage.h>        /* ASM_RET (return thunk) */
#include <linux/irqflags.h>      /* arch_local_save_flags (XOM_DISPATCH conditional cli) */
#include <asm/processor-flags.h> /* X86_EFLAGS_IF */

#include "vmlog_abi.h"

#ifndef __bpf_kfunc
#define __bpf_kfunc
#endif

/* Place all log-gen code in the crossing-stub section so the whole region is
 * one contiguous XOM blob (adjacency finalized by Makefile object order). */
#define __xom __attribute__((section(".vmfunc_critical"), no_instrument_function))
/* Machinery (de-inlined) functions use the kernel-standard "noinline __xom"
 * spelling directly — one shared in-region copy keeps xom_dispatcher small and
 * the XOM within its execute-only page budget.  No custom noinline __xom macro: inline
 * policy is expressed with the standard noinline / __always_inline keywords so
 * the region layout is source-determined (no plain-__xom compiler discretion). */

/* vfd_xom_start — region-START marker.  Forward-declared AHEAD of every other
 * .vmfunc_critical symbol so GCC emits it FIRST = section offset 0 (same ordering
 * trick that used to pin the stub).  It carries the section's aligned(4096) so the
 * region still begins on a page boundary; being an empty naked fn it wastes no
 * page (the next symbol follows immediately).  It replaces &xom_vmfunc as the
 * base anchor for [region start, vfd_xom_end): the stub is now free to sit at a
 * randomized offset (see vmlog_self_copy), so its address can no longer double as
 * the region base.  Definition (naked asm) is below, mirroring vfd_xom_end. */
static __attribute__((naked, no_instrument_function,
		      section(".vmfunc_critical"), aligned(4096)))
void vfd_xom_start(void);

/* Crossing stub — condensed pocket (Phase 2), NOT page-aligned.  Its internal
 * offsets are pocket-relative (CR3 imm @+0x09, vmfunc(0) @+VMFUNC_EXIT_SITE_OFF,
 * return anchor @+VMFUNC_RETURN_ANCHOR_OFF), and the host applies them at
 * stub_gpa + off + ... where off = stub_gva & 0xFFF.  So the stub no longer
 * needs page alignment; ~269 B, free to sit anywhere in the region (a random
 * offset in Phase 3).  The host locates it via &xom_vmfunc (VMCALL 101).
 * Definition (naked asm) below. */
static __attribute__((naked, no_instrument_function,
		      section(".vmfunc_critical")))
void xom_vmfunc(__u64, __u64, __u64, __u64, __u64);

/* rel32 placeholder for xom_emitter's `call xom_vmfunc` (Phase 3).  Same literal
 * as XOM_FBODY_SENTINEL_HEX (defined again near the fbody binder, a benign
 * identical redefinition) — declared here because xom_emitter is emitted far
 * ahead of that binder.  self_copy's xom_patch_sentinel() rebinds it. */
#ifndef XOM_FBODY_SENTINEL_HEX
#define XOM_FBODY_SENTINEL_HEX 0xB0D1B0D1
#endif

/* ── XOM self-contained, fault-free reads ─────────────────────────────────
 * Replaces copy_{from_kernel,from_user}_nofault. Those need an __ex_table entry
 * whose insn address points INTO the XOM region (a layout oracle) AND drag the
 * whole #PF/#DB fixup path into protection's wp+mtf set. Instead we verify the
 * target is mapped by WALKING the active page tables — the walk only reads
 * page-table pages (always present in the direct map), so the walk itself can
 * never fault — then read directly. Semantics match nofault: a not-present
 * target is skipped (nofault would return -EFAULT the same way; and at fexit
 * time the syscall has already faulted its arg pages in, so live pointers are
 * present). A concurrent unmap after the check can only fault THIS guest kernel
 * (a self-DoS the attacker can already do), so no race control is needed.
 *
 * De-inlined to noinline __xom so the page-table walk is ONE shared in-region body
 * instead of ~50 inlined copies (recovers XOM pages). Still call-free: these are
 * internal XOM->XOM calls, not external kernel symbols.
 *
 * DEFINED below, after xom_vmfunc/xom_emitter, so the forward-declared stub
 * stays the FIRST emitted function = section offset 0 and no alignment-padding
 * page forms ahead of it (region is 8 pages, not 9). This offset is a SPACE
 * choice, not a correctness one: the host locates the stub by symbol
 * (&xom_vmfunc -> VMCALL 101), so any page-aligned offset works — a toolchain
 * ordering it differently just costs 1 page. Only the forward declarations sit
 * here, ahead of the copy_from_*_nofault macros. */
static noinline __xom bool xom_va_readable(unsigned long va);
static noinline __xom long xom_probe_read(void *dst, unsigned long va,
				   __kernel_size_t n, bool user);

/* Route the former external nofault copies through the in-XOM probe-read so the
 * region makes ZERO external kernel calls (no __ex_table, no #PF-path guard). */
#define copy_from_kernel_nofault(d, s, n) xom_probe_read((d), (unsigned long)(s), (n), false)
#define copy_from_user_nofault(d, s, n)   xom_probe_read((d), (unsigned long)(s), (n), true)

/* The naked crossing stub xom_vmfunc is defined below. Its position within
 * .vmfunc_critical is irrelevant: bring-up locates it via &xom_vmfunc and
 * hands the GVA/GPA to the host (VMCALL 101), so no fixed section offset is
 * assumed. STATIC, not a kfunc — only xom_emitter's asm calls it (internal), so it
 * needs no BTF/kfunc annotation and no by-name relocation. */


/* current thread identity, matching bpf_get_current_pid_tgid(): (tgid<<32)|pid */
static noinline __xom __u64 xom_pidtid(void)
{
	struct task_struct *t = current;   /* %gs:current_task, always valid here */

	return ((__u64)t->tgid << 32) | (__u32)t->pid;
}

/*
 * Read one syscall argument from pt_regs. `r` is NOT supplied by the hook: the
 * dispatcher derives it from `current` via task_pt_regs() (see xom_dispatcher),
 * so no forgeable regs pointer ever crosses the hook ABI (a caller cannot hand
 * the recorder arguments of its own choosing). A syscall-wrapper hook passes only record_id + the fexit return
 * value; the XOM reads the actual syscall arguments here, so BPF does zero
 * per-hook extraction. x86-64 syscall arg order: di,si,dx,r10,r8,r9.
 * Read via copy_from_kernel_nofault so a bad regs (e.g. a corrupted
 * current-derived pointer) fails closed to 0 instead of oopsing under cli.
 */
static __always_inline __xom __u64 xom_sys_arg(struct pt_regs *r, int idx)
{
	const unsigned long *slot;
	unsigned long v = 0;

	switch (idx) {              /* -fno-jump-tables => if/else, no rodata table */
	case 0:  slot = &r->di;  break;
	case 1:  slot = &r->si;  break;
	case 2:  slot = &r->dx;  break;
	case 3:  slot = &r->r10; break;
	case 4:  slot = &r->r8;  break;
	default: slot = &r->r9;  break;
	}
	if (copy_from_kernel_nofault(&v, slot, sizeof(v)))
		return 0;
	return v;
}

/* -------------------------------------------------------------------------- */
/* Value-transform helpers: pure scalar + task                               */
/* walks). Task fields (current->cred, ->real_parent, cgroup) are always valid */
/* kernel memory for `current`; read directly (no user deref).                 */
/* -------------------------------------------------------------------------- */
static __always_inline __xom __u64 xom_ret32_prot_bits(long ret, long prot)
{
	__u64 pb = 0;

	if (prot & PROT_READ)  pb |= 4;
	if (prot & PROT_WRITE) pb |= 2;
	if (prot & PROT_EXEC)  pb |= 1;
	return ((__u64)(__u32)ret << 32) | pb;
}

static __always_inline __xom __u64 xom_fd_ret8(long fd, long ret) /* get_fd_ret8 */
{
	return ((__u64)fd << 8) | (__u8)ret;
}

static __always_inline __xom __u64 xom_flags32_prot_bits(long flags, long prot)
{
	__u64 pb = 0;

	if (prot & PROT_READ)  pb |= 4;
	if (prot & PROT_WRITE) pb |= 2;
	if (prot & PROT_EXEC)  pb |= 1;
	return ((__u64)((__u32)flags) << 32) | pb;
}

/* pure scalar pack helpers (get_mode_ret32/ret8/flags32, get_flags_ret8/ret32) */
static __always_inline __xom __u64 xom_mode_ret32(long mode, long ret)
{
	return ((__u64)((__u32)mode) << 32) | (__u32)ret;
}
static __always_inline __xom __u64 xom_mode_ret8(long mode, long ret)
{
	return ((__u64)mode << 8) | (__u8)ret;
}
static __always_inline __xom __u64 xom_mode_flags32(long mode, long flags)
{
	return ((__u64)((__u32)mode) << 32) | (__u32)flags;
}
static __always_inline __xom __u64 xom_flags_ret8(long flags, long ret)
{
	return ((__u64)flags << 8) | (__u8)ret;
}
static __always_inline __xom __u64 xom_flags_ret32(long flags, long ret)
{
	return ((__u64)((__u32)flags) << 32) | (__u32)ret;
}
static __always_inline __xom long xom_pack_fd_pair(int fd0, int fd1) /* pack_fd_pair */
{
	return (long)(((__u64)(__u32)fd1 << 32) | (__u32)fd0);
}

/* (egid << 32) | euid -- VMLog-E's ve_uidgid() packs it the same way. */
static __always_inline __xom __u64 xom_uidgid(void)
{
	/* current->cred is a valid current-field read, but the cred pointer value can
	 * be corrupted by a kernel attacker; dereference it through the probe reader
	 * (copy_from_kernel_nofault -> xom_probe_read) so a bad pointer fails closed
	 * to 0 instead of oopsing under cli. */
	const struct cred *c = current->cred;
	__u32 euid = 0, egid = 0;

	(void)copy_from_kernel_nofault(&euid, &c->euid.val, sizeof(euid));
	(void)copy_from_kernel_nofault(&egid, &c->egid.val, sizeof(egid));
	return ((__u64)egid << 32) | euid;
}

static __always_inline __xom __u64 xom_parent_tid_ret32(long ret)
{
	/* real_parent is read from the (valid) current task_struct, but the pointer
	 * value can be corrupted by a kernel attacker; dereference it through the probe
	 * reader so a bad pointer fails closed to 0 instead of oopsing under cli. */
	struct task_struct *p = current->real_parent;
	__u32 ptid = 0;

	if (p)
		(void)copy_from_kernel_nofault(&ptid, &p->pid, sizeof(ptid));
	return ((__u64)ptid << 32) | (__u32)ret;
}

static __always_inline __xom __u64 xom_cgroup_id(void) /* = bpf_get_current_cgroup_id() */
{
	/* Expand cgroup_id(task_dfl_cgroup(current)) == current->cgroups->dfl_cgrp->kn->id
	 * through the probe reader: task_css_set(current) is a valid current-field read,
	 * but each subsequent hop (css_set->dfl_cgrp->kn->id) dereferences a pointer a
	 * kernel attacker could corrupt, so route them through copy_from_kernel_nofault
	 * (fails closed -> 0 instead of oopsing under cli). */
	struct css_set *cset = task_css_set(current);
	struct cgroup *cgrp = NULL;
	struct kernfs_node *kn = NULL;
	__u64 id = 0;

	if (cset)
		(void)copy_from_kernel_nofault(&cgrp, &cset->dfl_cgrp, sizeof(cgrp));
	if (cgrp)
		(void)copy_from_kernel_nofault(&kn, &cgrp->kn, sizeof(kn));
	if (kn)
		(void)copy_from_kernel_nofault(&id, &kn->id, sizeof(id));
	return id;
}

/* -------------------------------------------------------------------------- */
/* xom_vmfunc — naked VMFUNC EPT[0]->EPT[1] crossing stub. Page-aligned      */
/* (aligned(4096)): the host patches the bounce-CR3 immediate at page offset 0x09 */
/* and resumes at the return anchor at page offset 0x103, so the stub must start  */
/* on a page boundary — but WHICH page of the region is irrelevant for           */
/* correctness. Bring-up hands the host &xom_vmfunc (GVA) + its GPA via      */
/* VMCALL 101, so the stub is located by symbol, never by a fixed section offset. */
/* It is pinned to offset 0 (forward-declared ahead of the other section          */
/* functions, so GCC emits it first) only so this aligned(4096) function needs    */
/* no leading padding page: at offset 0 the region is 8 pages; elsewhere 9 (still */
/* correct — offset 0 is a space optimization, never a correctness requirement).  */
/*                                                                            */
/* Naked body uses GCC *basic* asm only (no extended asm) to avoid the trailing  */
/* ud2 that extended asm triggers on some GCC versions (see PR target/85927).    */
/* KNOWN BUILD ARTIFACT: objtool prints one "unreachable instruction" for the    */
/* GAS `.align`/`.balign 4096` fill around this page-aligned stub; it never      */
/* executes and the stub is objtool-exempt via STACK_FRAME_NON_STANDARD below.   */
/* -------------------------------------------------------------------------- */
#define VMLOG_AFTER_VMFUNC1_OFF 0x1e

/*
 * The byte layout of the crossing stub is an ABI: the host patches the
 * bounce-CR3 imm at page offset 0x09 and returns through the anchor at 0x103.
 * A CET-enabled build prepends a 4-byte endbr64 and shifts every one of those
 * offsets, which surfaces much later as VMCALL 101 "stub imm sentinel
 * mismatch".  The Makefile appends -fcf-protection=none after KBUILD's own
 * flags so this cannot happen; the check is here because a silent shift is a
 * far worse failure than a refused build.
 *
 * (A per-function nocf_check attribute used to stand in for this.  It was
 * inert -- GCC ignores it unless -fcf-protection is on, which is exactly the
 * case this file rules out -- and it only ever covered endbr64 on the one
 * function it was attached to.)
 */
#ifdef __CET__
#error "build the crossing with -fcf-protection=none (see this module's Makefile)"
#endif

/*
 * The stub's byte layout must be exactly as written below: the host patches the
 * bounce-CR3 imm at page offset 0x09 and returns through the anchor at 0x103.
 * See the CET check near the top of this file for what would shift them.
 */
static __attribute__((naked, no_instrument_function, section(".vmfunc_critical")))
void xom_vmfunc(__u64, __u64, __u64, __u64, __u64)
{
#ifdef VMEXIT_CONTROL
	/*
	 * VMexit control baseline: the ONLY change from VMLog. Everything upstream
	 * (hook -> record build -> xom_emitter) is byte-identical; here the VMFUNC
	 * EPT[0]->EPT[1] round trip is replaced by a bare no-op VMCALL 200, so the
	 * guest still pays a VM exit of comparable cost but the 40B record is simply
	 * discarded host-side. No CR3 bounce, no vmfunc, no logger_trampoline, no
	 * return anchor — so this build needs no EPT[1] bring-up (see vmlog_init).
	 */
	asm(
		"movl $200, %eax\n\t"
		".byte 0x0f, 0x01, 0xc1\n\t"   /* vmcall (VMCALL 200: host no-op) */
		"ret\n\t"
		".balign 4096, 0xcc\n\t"
	);
#else
	asm(
		/*
		 * Entry prologue (exactly 0x1E = 30 bytes so the vmfunc(1) RIP lands at
		 * VMLOG_AFTER_VMFUNC1_OFF). cli/sti live at the XOM entry/exit (one
		 * interrupt-free region per record); this stub does pure domain crossing.
		 */
		"movq %cr3, %r10\n\t"
		"movq %rcx, %r9\n\t"
		/*
		 * The bounce CR3 GPA is randomized per-VM by the host. This immediate
		 * (at page offset 0x09) is a SENTINEL placeholder; the host verifies it
		 * and overwrites it with the real base at VMCALL_SET_EPT, before this
		 * stub ever runs. The guest never learns the real base.
		 */
		"movabs $" __stringify(BPT_CR3_PLACEHOLDER) ", %rax\n\t"
		"movq %rax, %cr3\n\t"
		"xorl %eax, %eax\n\t"
		"movl $1, %ecx\n\t"
		".byte 0x0f, 0x01, 0xd4\n\t"
		/*
		 * logger_trampoline image runs here (under EPT[1]); it ends with
		 * vmfunc(0) at VMFUNC_EXIT_SITE_OFF → next RIP = VMFUNC_RETURN_ANCHOR_OFF.
		 */
		".fill (" __stringify(VMFUNC_RETURN_ANCHOR_OFF - VMLOG_AFTER_VMFUNC1_OFF) "), 1, 0xcc\n\t"
		/*
		 * Return anchor at VMFUNC_RETURN_ANCHOR_OFF.  Restore the saved kernel CR3 (r10) with bit63
		 * (NOFLUSH) SET via btsq $63 — the EP4TA_1 excursion never invalidated the
		 * kernel PCID's EPT[0] mappings, so re-flushing them here is redundant, and
		 * this per-record flush was the dominant crossing cost.  Requires guest
		 * CR4.PCIDE=1 (host verifies at VMCALL_SET_EPT; bit63 is reserved-#GP
		 * otherwise).  btsq(5) + movq r10->cr3(4) + ret(1) = 10B <= 11B window.
		 */
		"btsq $63, %r10\n\t"
		".byte 0x41, 0x0f, 0x22, 0xda\n\t"
		"ret\n\t"
		/* Phase 2: no `.balign 4096` — the stub is a ~269 B pocket, not a full
		 * page.  Its end (return anchor + ret) is followed immediately by the
		 * next .vmfunc_critical function; the host only maps [+0x1E, +0x103) into
		 * EPT[1], so nothing past the anchor is ever executed in the crossing. */
	);
#endif /* VMEXIT_CONTROL */
}
STACK_FRAME_NON_STANDARD(xom_vmfunc);

/* -------------------------------------------------------------------------- */
/* xom_emitter — THE single delivery call-site (the only xom_vmfunc callq in  */
/* the whole region). Every record builder funnels its 40B chunk (five LE u64  */
/* words) through here.                                                        */
/*                                                                            */
/* Naked + basic asm (mirrors the crossing stub): the `call xom_vmfunc` is     */
/* the FIRST instruction, so the sink sits at offset 0 of the symbol. The five */
/* args (c0..c4 in rdi,rsi,rdx,rcx,r8) pass straight through, same ABI as      */
/* xom_vmfunc. STATIC + its module kallsyms entry is scrubbed at build, so an  */
/* attacker cannot kallsyms-resolve this sink.                                 */
/* -------------------------------------------------------------------------- */
/* Reached only by direct calls, and `call xom_vmfunc` must stay at offset 0. */
static __attribute__((naked, no_instrument_function, section(".vmfunc_critical")))
void xom_emitter(__u64 c0, __u64 c1, __u64 c2, __u64 c3, __u64 c4)
{
	asm(
#ifdef VMEXIT_CONTROL
		/* VMexit build: the stub is a no-op VMCALL 200, the region is never copied
		 * or relocated, so the compiler's intra-region rel32 stays valid — keep the
		 * plain direct call and no rebind is needed. */
		"call xom_vmfunc\n\t"
		"ret\n\t"
#else
		/* Phase 3: `call xom_vmfunc` shipped as a bare 0xE8 + rel32 PLACEHOLDER,
		 * the same shape xom_bind_fbody() rebinds for trampoline bodies.  Reason:
		 * self_copy relocates the crossing-stub pocket to a random offset, so the
		 * emitter and its target no longer move together — the intra-region rel32
		 * is no longer copy-safe and must be re-derived against the moved stub.
		 * The rebind (xom_patch_sentinel) runs inside xom_bind_fbody, so it covers
		 * BOTH the self-copy and the in-place seal paths.  (Distinct sentinel not
		 * needed: the emitter holds exactly this one placeholder, first-match is it.) */
		".byte 0xE8\n\t"
		".long " __stringify(XOM_FBODY_SENTINEL_HEX) "\n\t"
		"ret\n\t"
#endif
	);
}
STACK_FRAME_NON_STANDARD(xom_emitter);

/* xom_va_readable / xom_probe_read — self-contained fault-free readers (forward
 * declared above, near the copy_from_*_nofault macros). Defined HERE, after the
 * crossing stub, so the forward-declared stub stays the first emitted function
 * (section offset 0, no alignment-padding page). noinline __xom keeps each as a single
 * shared in-region body. */
static noinline __xom bool xom_va_readable(unsigned long va)
{
	unsigned long cr3, cr4;
	u64 *t, e;
	int lvl, shift;
	/* Load page_offset_base and physical_mask by ABSOLUTE address (movabs ->
	 * R_X86_64_64) rather than the rip-relative (R_X86_64_PC32) access that
	 * __va()/PTE_PFN_MASK emit by default.  This is what keeps the ENTIRE
	 * .vmfunc_critical region self-copy-safe: a naive block memcpy to a
	 * persistent module_alloc block (moduleless survival) preserves absolute
	 * references verbatim but would corrupt any PC32 displacement (its target is
	 * relative to the instruction's ORIGINAL address).  These two were the only
	 * PC32 relocations in the region (pcpu_hot is already R_X86_64_32S absolute);
	 * routing them through a movabs'd pointer + register-indirect load emits no
	 * rip-relative reloc, so the copied region needs zero relocation fixup. */
	unsigned long *pob_p, *pm_p, pob, pfn_mask;

	asm("movabs $page_offset_base, %0" : "=r"(pob_p));
	asm("movabs $physical_mask, %0"    : "=r"(pm_p));
	pob      = *pob_p;                 /* __va(x) == x + page_offset_base */
	pfn_mask = *pm_p & PAGE_MASK;      /* PTE_PFN_MASK == physical_mask & PAGE_MASK */

	asm volatile("mov %%cr3,%0" : "=r"(cr3));
	asm volatile("mov %%cr4,%0" : "=r"(cr4));
	t = (u64 *)(pob + (cr3 & pfn_mask));           /* __va(cr3 & PTE_PFN_MASK) */
	if (cr4 & (1UL << 12)) { lvl = 5; shift = 48; }   /* CR4.LA57 -> 5-level */
	else                   { lvl = 4; shift = 39; }
	for (; lvl >= 1; lvl--, shift -= 9) {
		e = t[(va >> shift) & 511];
		if (!(e & _PAGE_PRESENT))
			return false;                 /* not-present -> skip (== nofault fail) */
		if (lvl > 1 && (e & _PAGE_PSE))
			return true;                  /* huge page terminates the walk */
		t = (u64 *)(pob + (e & pfn_mask));    /* __va(e & PTE_PFN_MASK) */
	}
	return true;
}

static noinline __xom long xom_probe_read(void *dst, unsigned long va,
				   __kernel_size_t n, bool user)
{
	unsigned long cr4;
	bool smap;

	if (!xom_va_readable(va))
		return -1;
	if (((va + n - 1) >> PAGE_SHIFT) != (va >> PAGE_SHIFT) &&
	    !xom_va_readable(va + n - 1))              /* page-crossing: check the tail */
		return -1;

	asm volatile("mov %%cr4,%0" : "=r"(cr4));
	smap = user && (cr4 & (1UL << 21));           /* stac/clac only if SMAP active */
	if (smap) asm volatile("stac" ::: "cc", "memory");
	{
		/* explicit volatile byte loop: a variable-length __builtin_memcpy can
		 * lower to `call memcpy` — an external call that would reintroduce a
		 * protected kernel range. This keeps the region call-free. */
		volatile char *d = dst;
		const volatile char *s = (const volatile char *)va;
		__kernel_size_t i;
		for (i = 0; i < n; i++)
			d[i] = s[i];
	}
	if (smap) asm volatile("clac" ::: "cc", "memory");
	return 0;
}

/* Split a 40B chunk into five LE u64 words and emit.  De-inlined (noinline): one
 * shared in-region body instead of ~39 inlined copies (XOM shrink).  Still funnels
 * through the naked xom_emitter, whose `call xom_vmfunc` at offset 0 stays THE
 * single crossing call-site. */
static noinline __xom void xom_slicer(const __u8 *chunk)
{
	__u64 c0, c1, c2, c3, c4;

	__builtin_memcpy(&c0, chunk + 0,  8);
	__builtin_memcpy(&c1, chunk + 8,  8);
	__builtin_memcpy(&c2, chunk + 16, 8);
	__builtin_memcpy(&c3, chunk + 24, 8);
	__builtin_memcpy(&c4, chunk + 32, 8);
	xom_emitter(c0, c1, c2, c3, c4);
}

/* -------------------------------------------------------------------------- */
/* Chunk-assembly machinery. The 3 context helpers below supply the clock and   */
/* the delivery sink; the machinery proper (raw_record_*, submit_layout,         */
/* variable-width + body-chunk split) builds the 40B record chunks.             */
/* -------------------------------------------------------------------------- */
/* Raw TSC timestamp, read inline via rdtsc — no external call and no fault, so
 * the XOM region stays self-contained for timestamps. The wire ts field carries
 * raw TSC ticks; the host parser converts to ns using the known TSC frequency. */
static __always_inline __xom __u64 xom_rdtsc(void)
{
	__u32 lo, hi;
	asm volatile("rdtsc" : "=a"(lo), "=d"(hi));
	return ((__u64)hi << 32) | lo;
}
#define VMLOG_TSC()           xom_rdtsc()
#define VMLOG_EMIT_CHUNK(c)   xom_slicer(c)
#define VMLOG_TID32()         ((__u32)current->pid)

/* User-memory reads for the S/D/SA (string/data/argv) machinery.
 *
 * Fixed-length user reads call copy_from_user_nofault(dst, src, size) directly
 * (exported). NUL-terminated string reads have no usable kernel primitive:
 * strncpy_from_user_nofault (the one helper that stops at NUL and returns the
 * length) is NOT exported, so a module cannot link it. vmlog_read_ustr_ builds
 * that string behaviour on top of the byte-level copy_from_user_nofault: it
 * fetches one byte at a time (so it stops safely at the first unmapped byte
 * instead of faulting past the mapping) until NUL or the size cap, returning
 * strlen+1 / size-on-truncation / negative-on-fault. */
static noinline __xom int vmlog_read_ustr_(void *d, int sz, const void *s)
{
	char *dst = d;
	unsigned long src = (unsigned long)s;
	unsigned long cur_pg = ~0UL, cr4;
	bool smap, ac = false;    /* ac = SMAP override (STAC) currently open */
	int i;

	if (sz <= 0)
		return 0;
	asm volatile("mov %%cr4,%0" : "=r"(cr4));
	smap = cr4 & (1UL << 21);

	/* Walk the page tables at most ONCE per page (not per byte): within a
	 * verified-present page, reads cannot fault, so open SMAP (STAC) ONCE on
	 * entering the page and read bytes directly until NUL, the size cap, or a
	 * page boundary — toggling STAC/CLAC per page-run, NOT per byte (the crossing
	 * runs with interrupts masked, so the AC window is unobservable and a present
	 * page cannot fault mid-run). Every exit path below balances the AC toggle. */
	for (i = 0; i < sz; i++, src++) {
		char c;

		if ((src >> PAGE_SHIFT) != cur_pg) {
			if (ac) { asm volatile("clac" ::: "cc", "memory"); ac = false; }
			if (!xom_va_readable(src)) {
				dst[i] = '\0';
				return i ? i + 1 : -14;   /* -EFAULT if nothing read */
			}
			cur_pg = src >> PAGE_SHIFT;
			if (smap) { asm volatile("stac" ::: "cc", "memory"); ac = true; }
		}
		c = *(const volatile char *)src;
		dst[i] = c;
		if (!c) {
			if (ac) asm volatile("clac" ::: "cc", "memory");
			return i + 1;                     /* strlen+1 (incl NUL) */
		}
	}
	if (ac) asm volatile("clac" ::: "cc", "memory");
	dst[sz - 1] = '\0';                               /* truncated at cap */
	return sz;
}

/* ===== VMLog chunk-assembly machinery ===== */
// SPDX-License-Identifier: GPL-2.0
/*
 * Builds the 40B VMLog record chunks. Three context helpers are defined above
 * before this point:
 *
 *   VMLOG_TSC()           -> raw TSC timestamp
 *   VMLOG_EMIT_CHUNK(c)   -> deliver one 40B chunk to the delivery sink
 *   VMLOG_TID32()         -> low 32 bits of current pid/tgid (body owner tid)
 *
 * Layouts: numeric (L_A0..L_A5), string (S), binary (D) and exec (C1/SA16).
 */
#include "vmlog_abi.h"

#if !defined(VMLOG_TSC) || !defined(VMLOG_EMIT_CHUNK) || !defined(VMLOG_TID32)
#error "define VMLOG_TSC / VMLOG_EMIT_CHUNK / VMLOG_TID32 before this section"
#endif

#define RAW_RECORD_MAX_LONGS 5
#define RAW_RECORD_MAX_STRS  3
#define RAW_RECORD_MAX_DATA  1

struct raw_record {
    __u8  record_id;
    __u64 ts;
    __u64 pidtid;

    __u8 long_ctr;
    long longs[RAW_RECORD_MAX_LONGS];

    __u8 str_ctr;
    const char __user *str_ptrs[RAW_RECORD_MAX_STRS];

    __u8 data_ctr;
    const void __user *data_ptrs[RAW_RECORD_MAX_DATA];
    long data_lens[RAW_RECORD_MAX_DATA];

    __u8 exec_argc;
    __u8 exec_envc;
    const char __user *exec_path_ptr;
    const char __user *const __user *exec_uargv_ptr;
    const char __user *const __user *exec_uenvp_ptr;
    __u8 is_exec;
};

struct body_type_a_plan {
    /* body_needed and val_ctr are kept NON-adjacent (a `long` between the two
     * __u8s) so gcc-12 (Debian 6.1) cannot coalesce their two constant field
     * inits into a single 16-bit store that it then pools into .rodata and loads
     * pc-relative (movzwl .LCxx(%rip)).  Such a rodata load breaks the XOM copy:
     * vmlog_self_copy is a fixup-free block memcpy (pc-rel misaims after the copy)
     * AND the module .rodata is freed on the moduleless rmmod, so the copy must be
     * self-contained.  STACK-LOCAL plan accessed only by field name +
     * memset-by-sizeof, so reordering is layout-safe; gcc-13 (6.6/6.8) emits
     * immediates regardless (no change there). */
    __u8 body_needed;
    long v1;
    __u8 val_ctr;
    long v2;
};

static noinline __xom void
raw_record_init(struct raw_record *b, __u8 record_id, __u64 pidtid)
{
    /*
     * Caller should declare:
     *   struct raw_record b = {};
     *
     * Do not memset the full struct here. Keeping init narrow avoids touching
     * unnecessary stack bytes and keeps the generated code smaller.
     */
    b->record_id = record_id;
    b->ts = VMLOG_TSC();
    b->pidtid = pidtid;

    b->long_ctr = 0;
    b->str_ctr = 0;
    b->data_ctr = 0;

    /* exec_argc/exec_envc are the struct's only ADJACENT __u8 pair; writing both
     * to 0 here lets gcc-12 (Debian 6.1) coalesce them into one 16-bit zero store
     * that it then pools into .rodata and loads pc-relative (movzwl .LC0(%rip)) —
     * a rodata ref the self-contained XOM copy must not have (breaks vmlog_self_copy
     * + freed on moduleless rmmod).  Every caller already declares `struct
     * raw_record b = {}` (zero-inits the whole struct), so these two are redundant;
     * dropping them removes the merge with no behavior change (gcc-13 was immediate
     * regardless). */
    b->exec_path_ptr = 0;
    b->exec_uargv_ptr = 0;
    b->exec_uenvp_ptr = 0;
    b->is_exec = 0;
}

static noinline __xom int
raw_record_add_long(struct raw_record *b, long v)
{
    if (b->long_ctr >= RAW_RECORD_MAX_LONGS)
        return -1;

    b->longs[b->long_ctr++] = v;
    return 0;
}

static noinline __xom void
build_base_hdr(const struct raw_record *r,
               __u8 *base,
               __u8 body_flag,
               __u32 *idx)
{
    __builtin_memset(base, 0, BPF_CHUNK_SIZE);

    base[BASE_OFF_META] =
        (r->record_id & RECORD_ID_MASK) |
        (body_flag ? BODY_FLAG : 0);

    __builtin_memcpy(base + BASE_OFF_TS,
                     &r->ts,
                     sizeof(r->ts));

    base[BASE_OFF_WIDTH_DESC] = 0;

    *idx = BASE_HDR_SIZE;
}

/* width_desc slot shifts (vmlog_abi.h: pidtid=7..6, A1=5..4, A2=3..2, A3=1..0).
 * add_base_slot below writes the width_desc bits for each slot. */
#define BASE_WIDTH_SHIFT_PIDTID  6
#define BASE_WIDTH_SHIFT_A1      4
#define BASE_WIDTH_SHIFT_A2      2
#define BASE_WIDTH_SHIFT_A3      0

static noinline __xom __u8
add_base_long_raw(__u8 *base, __u32 *idx, long val)
{
    if (*idx >= BPF_CHUNK_SIZE)
        return 0;

    if ((long)(__s8)val == val) {
        if (*idx + 1 > BPF_CHUNK_SIZE)
            return 0;

        base[*idx] = (__u8)val;
        *idx += 1;
        return 0;
    }

    if ((long)(__s16)val == val) {
        if (*idx + 2 > BPF_CHUNK_SIZE)
            return 0;

        base[*idx]     = (__u8)val;
        base[*idx + 1] = (__u8)(val >> 8);
        *idx += 2;
        return 1;
    }

    if ((long)(__s32)val == val) {
        if (*idx + 4 > BPF_CHUNK_SIZE)
            return 0;

        base[*idx]     = (__u8)val;
        base[*idx + 1] = (__u8)(val >> 8);
        base[*idx + 2] = (__u8)(val >> 16);
        base[*idx + 3] = (__u8)(val >> 24);
        *idx += 4;
        return 2;
    }

    if (*idx + 8 > BPF_CHUNK_SIZE)
        return 0;

    __builtin_memcpy(base + *idx, &val, 8);
    *idx += 8;
    return 3;
}

/* Encode one width-described base slot (pidtid or A1..A3): pick the minimal
 * signed width via add_base_long_raw, then OR its 2-bit width code into
 * width_desc at the slot's shift. One slot-parameterized fn handles all four
 * slots (pidtid + A1..A3). */
static noinline __xom int
add_base_slot(__u8 *base, __u32 *idx, long val, __u8 width_shift)
{
    __u32 before = *idx;
    __u8 w;

    w = add_base_long_raw(base, idx, val);

    if (*idx == before)
        return 0;

    base[BASE_OFF_WIDTH_DESC] |= (w << width_shift);
    return 1;
}

static noinline __xom int
add_base_fixed8(__u8 *base, __u32 *idx, long val)
{
    if (*idx + 8 > BPF_CHUNK_SIZE)
        return 0;

    __builtin_memcpy(base + *idx, &val, 8);
    *idx += 8;

    return 1;
}

static noinline __xom __u32
base_remain(__u32 idx)
{
    if (idx >= BPF_CHUNK_SIZE)
        return 0;

    return BPF_CHUNK_SIZE - idx;
}

static noinline __xom void
plan_base_a4_a5(__u8 *base, __u32 *idx,
                 const struct raw_record *r,
                 struct body_type_a_plan *p)
{
    __u32 rbytes = base_remain(*idx);

    p->body_needed = 0;
    p->val_ctr = 0;
    p->v1 = 0;
    p->v2 = 0;

    if (r->long_ctr <= 3)
        return;

    if (r->long_ctr == 4) {
        if (rbytes >= 8) {
            add_base_fixed8(base, idx, r->longs[3]);
            return;
        }

        p->body_needed = 1;
        p->val_ctr = 1;
        p->v1 = r->longs[3];
        return;
    }

    if (r->long_ctr >= 5) {
        if (rbytes >= 16) {
            add_base_fixed8(base, idx, r->longs[3]);
            add_base_fixed8(base, idx, r->longs[4]);
            return;
        }

        if (rbytes >= 8) {
            /*
             * A4 remains in base, A5 spills.
             */
            add_base_fixed8(base, idx, r->longs[3]);

            p->body_needed = 1;
            p->val_ctr = 1;
            p->v1 = r->longs[4];
            return;
        }

        /*
         * A4 and A5 both spill.
         */
        p->body_needed = 1;
        p->val_ctr = 2;
        p->v1 = r->longs[3];
        p->v2 = r->longs[4];
        return;
    }

    return;
}

static noinline __xom void
build_body(__u8 *body,
           __u8 body_type,
           __u16 body_idx,
           __u8 end_flag,
           __u8 trunc_flag,
           const __u8 *payload)
{
    __u8 meta;
    __u32 tid = VMLOG_TID32();

    __builtin_memset(body, 0, BPF_CHUNK_SIZE);

    __builtin_memcpy(body + BODY_OFF_OWNER_TID, &tid, sizeof(tid));

    /* v2 meta: MAGIC | type | trunc | end | body_idx[10:8]  (body_id removed) */
    meta = BODY_MAGIC |
           ((body_type << BODY_TYPE_SHIFT) & BODY_TYPE_MASK) |
           ((__u8)((body_idx >> 8) & BODY_IDX_HI_MASK));

    if (trunc_flag)
        meta |= BODY_TRUNC;
    if (end_flag)
        meta |= BODY_END;

    body[BODY_OFF_META]  = meta;
    body[BODY_OFF_IDXLO] = (__u8)(body_idx & 0xFFU);

    if (payload) {
        __builtin_memcpy(body + BODY_OFF_PAYLOAD,
                         payload,
                         BODY_PAYLOAD_SIZE);
    }
}

/* ------------------------------------------------------------------------- */
/* v2 stream writers: S/SA fields are NUL-terminated and concatenated into ONE */
/* body_type stream ([f0\0][f1\0]...), chunks sequenced by body_idx, END on the */
/* last. Field COUNT comes from the record layout (S) or C1/argc (SA). No       */
/* per-field length prefix, no per-field body_id. Safety cap BODY_STREAM_MAX_   */
/* CHUNKS (~68KB/stream) — real records are never length-truncated.             */
/* ------------------------------------------------------------------------- */
static noinline __xom int
stream_append(__u8 body_type, const char __user *s,
              __u8 *body, __u8 *payload, __u32 *pfill, __u16 *idx)
{
    __u8 win[BODY_PAYLOAD_SIZE + 2] __attribute__((aligned(8)));
    __u32 foff = 0;
    int fdone = 0;

    while (!fdone) {
        int n = s ? vmlog_read_ustr_(win, sizeof(win), s + foff) : 0;
        __u32 nb, i;

        if (n <= 0) {
            win[0] = 0;                 /* empty/fault -> just the NUL sep */
            nb = 1;
            fdone = 1;
        } else if ((__u32)n <= BODY_PAYLOAD_SIZE + 1U) {
            nb = (__u32)n;              /* NUL found in window; append incl NUL */
            fdone = 1;
        } else {
            nb = BODY_PAYLOAD_SIZE;     /* window full, no NUL yet; continue */
            foff += BODY_PAYLOAD_SIZE;
        }

        for (i = 0; i < nb; i++) {
            payload[(*pfill)++] = win[i];
            if (*pfill == BODY_PAYLOAD_SIZE) {
                __u8 last = (*idx >= BODY_IDX_MAX);

                build_body(body, body_type, *idx, last, last, payload);
                VMLOG_EMIT_CHUNK(body);
                if (last)
                    return 1;          /* stream safety cap hit -> truncated */
                (*idx)++;
                __builtin_memset(payload, 0, BODY_PAYLOAD_SIZE);
                *pfill = 0;
            }
        }
    }
    return 0;
}

static noinline __xom void
emit_body_type_s_stream(const char __user *const *fields, __u8 nfields)
{
    __u8 body[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u8 payload[BODY_PAYLOAD_SIZE] __attribute__((aligned(8)));
    __u32 pfill = 0;
    __u16 idx = 0;
    __u8 fi;

    __builtin_memset(payload, 0, sizeof(payload));

    for (fi = 0; fi < nfields; fi++)
        if (stream_append(BODY_TYPE_S, fields[fi], body, payload, &pfill, &idx))
            return;

    build_body(body, BODY_TYPE_S, idx, 1, 0, payload);
    VMLOG_EMIT_CHUNK(body);
}

static noinline __xom void
emit_body_type_sa_stream(const char __user *const __user *uargv, __u8 argc,
                         const char __user *const __user *uenvp, __u8 envc)
{
    __u8 body[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u8 payload[BODY_PAYLOAD_SIZE] __attribute__((aligned(8)));
    __u32 pfill = 0;
    __u16 idx = 0;
    __u8 i;

    unsigned long cur_pg = ~0UL, cr4;
    bool smap, page_ok = false;

    __builtin_memset(payload, 0, sizeof(payload));
    asm volatile("mov %%cr4,%0" : "=r"(cr4));
    smap = cr4 & (1UL << 21);

    /* uargv is an 8-aligned array of user pointers (512 fit one 4K page), so
     * each entry lies wholly within one page: walk the page tables at most ONCE
     * per page instead of once per pointer (the former per-entry nofault cost). */
    for (i = 0; i < argc; i++) {
        const char __user *p = 0;
        unsigned long pa = (unsigned long)(uargv + i);

        if (uargv) {
            if ((pa >> PAGE_SHIFT) != cur_pg) {
                page_ok = xom_va_readable(pa);
                cur_pg = pa >> PAGE_SHIFT;
            }
            if (page_ok) {
                if (smap) asm volatile("stac" ::: "cc", "memory");
                p = *(const char __user *const volatile *)pa;
                if (smap) asm volatile("clac" ::: "cc", "memory");
            }
        }
        if (stream_append(BODY_TYPE_SA, p, body, payload, &pfill, &idx))
            return;
    }

    /* env fields continue the SAME BODY_TYPE_SA stream (shared body_idx); the
     * parser splits argv/env by the base (argc, envc) counts. */
    cur_pg = ~0UL;
    page_ok = false;
    for (i = 0; i < envc; i++) {
        const char __user *p = 0;
        unsigned long pa = (unsigned long)(uenvp + i);

        if (uenvp) {
            if ((pa >> PAGE_SHIFT) != cur_pg) {
                page_ok = xom_va_readable(pa);
                cur_pg = pa >> PAGE_SHIFT;
            }
            if (page_ok) {
                if (smap) asm volatile("stac" ::: "cc", "memory");
                p = *(const char __user *const volatile *)pa;
                if (smap) asm volatile("clac" ::: "cc", "memory");
            }
        }
        if (stream_append(BODY_TYPE_SA, p, body, payload, &pfill, &idx))
            return;
    }

    build_body(body, BODY_TYPE_SA, idx, 1, 0, payload);
    VMLOG_EMIT_CHUNK(body);
}

static noinline __xom void
emit_body_type_a(const struct body_type_a_plan *p)
{
    __u8 body[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u8 payload[BODY_PAYLOAD_SIZE] __attribute__((aligned(8)));

    if (!p->body_needed)
        return;

    __builtin_memset(payload, 0, sizeof(payload));

    if (p->val_ctr >= 1)
        __builtin_memcpy(payload + 0, &p->v1, 8);

    if (p->val_ctr >= 2)
        __builtin_memcpy(payload + 8, &p->v2, 8);

    build_body(body, BODY_TYPE_A, 0 /*idx*/, 1 /*end*/, 0 /*trunc*/, payload);

    VMLOG_EMIT_CHUNK(body);
}

static noinline __xom int
build_base_payload_A1(__u8 *base, __u32 *idx,
                      const struct raw_record *r)
{
    if (r->long_ctr < 1)
        return 0;

    if (!add_base_slot(base, idx, (long)r->pidtid, BASE_WIDTH_SHIFT_PIDTID))
        return 0;

    if (!add_base_slot(base, idx, r->longs[0], BASE_WIDTH_SHIFT_A1))
        return 0;

    return 1;
}

static noinline __xom int
build_base_payload_A2(__u8 *base, __u32 *idx,
                      const struct raw_record *r)
{
    if (r->long_ctr < 2)
        return 0;

    if (!add_base_slot(base, idx, (long)r->pidtid, BASE_WIDTH_SHIFT_PIDTID))
        return 0;

    if (!add_base_slot(base, idx, r->longs[0], BASE_WIDTH_SHIFT_A1))
        return 0;

    if (!add_base_slot(base, idx, r->longs[1], BASE_WIDTH_SHIFT_A2))
        return 0;

    return 1;
}

static noinline __xom int
build_base_payload_A3(__u8 *base, __u32 *idx,
                      const struct raw_record *r)
{
    if (r->long_ctr < 3)
        return 0;

    if (!add_base_slot(base, idx, (long)r->pidtid, BASE_WIDTH_SHIFT_PIDTID))
        return 0;

    if (!add_base_slot(base, idx, r->longs[0], BASE_WIDTH_SHIFT_A1))
        return 0;

    if (!add_base_slot(base, idx, r->longs[1], BASE_WIDTH_SHIFT_A2))
        return 0;

    if (!add_base_slot(base, idx, r->longs[2], BASE_WIDTH_SHIFT_A3))
        return 0;

    return 1;
}


/* -------------------------------------------------------------------------- */
/* Numeric base assembly (direct, no raw_record).                               */
/*                                                                            */
/* The hot path (close/read/write/...) builds its 40B base chunk STRAIGHT from   */
/* scalar args: no 160B raw_record is zeroed, and the A-values are not           */
/* round-tripped through longs[]. pidtid + A1..A3 are width-encoded straight     */
/* into base; A4/A5 spill to one A-body chunk.                                    */
/* String/data/exec layouts use raw_record (they carry str/data/exec fields).    */
/* -------------------------------------------------------------------------- */

/* A4/A5 spill planner — scalar-arg twin of plan_base_a4_a5 (which reads a
 * raw_record). n == number of A-values; a4/a5 = 4th/5th values. Same spill
 * decisions and same emitted bytes. */
static noinline __xom void
plan_a4_a5_direct(__u8 *base, __u32 *idx, __u8 n, long a4, long a5,
                  struct body_type_a_plan *p)
{
    __u32 rbytes = base_remain(*idx);

    p->body_needed = 0;
    p->val_ctr = 0;
    p->v1 = 0;
    p->v2 = 0;

    if (n <= 3)
        return;

    if (n == 4) {
        if (rbytes >= 8) {
            add_base_fixed8(base, idx, a4);
            return;
        }
        p->body_needed = 1;
        p->val_ctr = 1;
        p->v1 = a4;
        return;
    }

    /* n >= 5 */
    if (rbytes >= 16) {
        add_base_fixed8(base, idx, a4);
        add_base_fixed8(base, idx, a5);
        return;
    }
    if (rbytes >= 8) {
        add_base_fixed8(base, idx, a4);
        p->body_needed = 1;
        p->val_ctr = 1;
        p->v1 = a5;
        return;
    }
    p->body_needed = 1;
    p->val_ctr = 2;
    p->v1 = a4;
    p->v2 = a5;
}

/* Direct numeric emitter shared by xom_builder_A0..A5. n = arg count (0..5); the
 * unused trailing args are 0. Header is inlined build_base_hdr (body_flag starts
 * 0, set only after an A4/A5 spill). */
static noinline __xom void
emit_base_numeric(__u8 rid, long a1, long a2, long a3, long a4, long a5, __u8 n)
{
    __u8 base[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 idx;
    __u64 pidtid = xom_pidtid();
    __u64 ts = VMLOG_TSC();
    struct body_type_a_plan aplan = {};

    __builtin_memset(base, 0, BPF_CHUNK_SIZE);
    base[BASE_OFF_META] = (rid & RECORD_ID_MASK);
    __builtin_memcpy(base + BASE_OFF_TS, &ts, sizeof(ts));
    base[BASE_OFF_WIDTH_DESC] = 0;
    idx = BASE_HDR_SIZE;

    if (!add_base_slot(base, &idx, (long)pidtid, BASE_WIDTH_SHIFT_PIDTID))
        return;
    if (n >= 1 && !add_base_slot(base, &idx, a1, BASE_WIDTH_SHIFT_A1))
        return;
    if (n >= 2 && !add_base_slot(base, &idx, a2, BASE_WIDTH_SHIFT_A2))
        return;
    if (n >= 3 && !add_base_slot(base, &idx, a3, BASE_WIDTH_SHIFT_A3))
        return;

    if (n >= 4)
        plan_a4_a5_direct(base, &idx, n, a4, a5, &aplan);

    if (aplan.body_needed)
        base[BASE_OFF_META] |= BODY_FLAG;

    VMLOG_EMIT_CHUNK(base);
    emit_body_type_a(&aplan);
}


/* ========================================================================== */
/* S / D / SA (string / data / exec-argv) body machinery                       */
/* Emits chunks via VMLOG_EMIT_CHUNK(); user reads call copy_from_user_nofault  */
/* (fixed length) or vmlog_read_ustr_ (strings) directly.                       */
/* ========================================================================== */

/* ---- adders ---- */
static noinline __xom int
raw_record_add_user_str(struct raw_record *b,
                           const char __user *str_ptr)
{
    if (b->str_ctr == 0) {
        b->str_ptrs[0] = str_ptr;
        b->str_ctr = 1;
        return 0;
    }

    if (b->str_ctr == 1) {
        b->str_ptrs[1] = str_ptr;
        b->str_ctr = 2;
        return 0;
    }

    if (b->str_ctr == 2) {
        b->str_ptrs[2] = str_ptr;
        b->str_ctr = 3;
        return 0;
    }

    return -1;
}

/* -------------------------------------------------------------------------- */
/* Add user binary D-field                                                     */
/* -------------------------------------------------------------------------- */

static noinline __xom int
raw_record_add_user_data(struct raw_record *b,
                            const void __user *data_ptr,
                            long data_len)
{
    if (data_len < 0)
        data_len = 0;

    if (b->data_ctr == 0) {
        b->data_ptrs[0] = data_ptr;
        b->data_lens[0] = data_len;
        b->data_ctr = 1;
        return 0;
    }

    return -1;
}

static noinline __xom int
raw_record_add_exec_argc_u8(struct raw_record *r, __u8 argc)
{
    r->exec_argc = argc;
    r->is_exec = 1;
    return 0;
}

static noinline __xom int
raw_record_add_exec_path(struct raw_record *r,
                         const char __user *path_ptr)
{
    r->exec_path_ptr = path_ptr;
    r->is_exec = 1;
    return 0;
}

static noinline __xom int
raw_record_add_exec_uargv(struct raw_record *r,
                            const char __user *const __user *uargv_ptr)
{
    r->exec_uargv_ptr = uargv_ptr;
    r->is_exec = 1;
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Emit BODY_TYPE_D                                                            */
/*                                                                            */
/* BODY_TYPE_D is binary data. It is emitted as a D stream:                    */
/*   first chunk payload: [len:1B][data bytes up to 33B]                       */
/*   next chunks payload:  [data bytes up to 34B]                              */
/*                                                                            */
/* The len byte appears only once, at the beginning of the D stream.           */
/*                                                                            */
/* Read user memory directly into the body payload area (rather than into a      */
/* large scratch buffer first), which keeps the code small.                      */
/*                                                                            */
/* Semantics:                                                                   */
/*   - no pointer / non-positive length / first read failure emits len=0 body  */
/*   - trunc flag is attached only to the end chunk                             */
/* -------------------------------------------------------------------------- */
static noinline __xom void
emit_body_type_d(const void __user *data_ptr, long data_len)
{
    __u8 body[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u8 payload[BODY_PAYLOAD_SIZE] __attribute__((aligned(8)));
    __u8 tmp[MAX_DATA_LEN + 1U] __attribute__((aligned(8)));   /* [len][bytes] */
    __u32 copy_len, total, off;
    __u16 idx = 0;
    __u8 trunc = 0;

    if (!data_ptr || data_len <= 0)
        copy_len = 0;
    else if (data_len > MAX_DATA_LEN) {
        copy_len = MAX_DATA_LEN;
        trunc = 1;
    } else {
        copy_len = (__u32)data_len;
    }

    __builtin_memset(tmp, 0, sizeof(tmp));
    if (copy_len && copy_from_user_nofault(tmp + 1, data_ptr, copy_len))
        copy_len = 0;               /* fault -> empty sockaddr */
    tmp[0] = (__u8)copy_len;        /* 1-byte length prefix (MAX_DATA_LEN<=255) */
    total = 1U + copy_len;

    off = 0;
    while (off < total) {
        __u32 n = total - off;
        __u8 end;

        if (n > BODY_PAYLOAD_SIZE)
            n = BODY_PAYLOAD_SIZE;
        __builtin_memset(payload, 0, sizeof(payload));
        __builtin_memcpy(payload, tmp + off, n);
        off += n;
        end = (off >= total);
        build_body(body, BODY_TYPE_D, idx, end, end ? trunc : 0, payload);
        VMLOG_EMIT_CHUNK(body);
        idx++;
    }
}


/* -------------------------------------------------------------------------- */
/* Copy one BODY_TYPE_SA argv field                                            */
/*                                                                            */
/* SA_MAX_LEN is the maximum byte length of one argv field.                    */
/* It includes the trailing NUL when the argv string terminates within cap.    */
/*                                                                            */
/* Wire field format:                                                          */
/*   [field_len:1B][SA_bytes...]                                               */
/*                                                                            */
/* field_len=0 is reserved as packed-list sentinel.                            */
/* Empty argv string is encoded as:                                            */
/*   [1][0x00]                                                                 */
/* -------------------------------------------------------------------------- */



/* -------------------------------------------------------------------------- */
/* Base inline field bytes                                                     */
/*                                                                            */
/* Used only for full-inline S/D attempt.                                      */
/*                                                                            */
/* Inline field format:                                                        */
/*   [field_len:1B][field_bytes...]                                            */
/*                                                                            */
/* Writes the length byte at base[off], then copies the whole remaining base   */
/* width (BPF_CHUNK_SIZE-1-off bytes) from src. src is a zero-padded 40B        */
/* scratch buffer, so copying the full width writes exactly n field bytes       */
/* followed by zeros — identical to encoding just the n bytes.                 */
/* -------------------------------------------------------------------------- */
static noinline __xom int
add_base_field_bytes(__u8 *base, __u32 *idx,
                     const __u8 *src, __u32 len)
{
    __u32 off = *idx;
    __u32 n = len;

    if (off >= BPF_CHUNK_SIZE)
        return 0;

    if (n > BPF_CHUNK_SIZE - 1U - off)
        return 0;

    base[off] = (__u8)n;
    if (off < BPF_CHUNK_SIZE - 1U)
        __builtin_memcpy(base + off + 1, src, BPF_CHUNK_SIZE - 1U - off);
    *idx = off + 1U + n;
    return 1;
}

/* -------------------------------------------------------------------------- */
/* Base inline primitive helpers                                               */
/*                                                                            */
/* These helpers try to encode exactly one S/D field into the base chunk.      */
/* They may write partial bytes into the temporary base during trial only.     */
/* On failure, layout submitters discard the temporary base and rebuild with   */
/* BODY_FLAG=1, so no partial S/D reaches the wire.                            */
/* -------------------------------------------------------------------------- */
static noinline __xom int
 try_base_inline_s(__u8 *base, __u32 *idx, const char __user *s)
 {
     __u8 tmp[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
     __u32 off;
     __u32 rem;
     __u32 len;
     int n;
 
     off = *idx;
 
     if (off >= BPF_CHUNK_SIZE)
         return 0;

     rem = BPF_CHUNK_SIZE - off;
     if (rem < 1)
         return 0;
 
     __builtin_memset(tmp, 0, sizeof(tmp));
 
     if (!s)
         return add_base_field_bytes(base, idx, tmp, 0);
 
     /* Lever 2: cap the trial read at the inline budget (rem), not the full 40B —
      * the inline decision only needs whether NUL lands within rem-1; a fitting
      * string is still fully captured, a spilling one is not read to full length. */
     n = vmlog_read_ustr_(tmp, rem, s);
 
     if (n <= 0)
         return add_base_field_bytes(base, idx, tmp, 0);
 
     /* vmlog_read_ustr_(tmp, 40, s) can only return 1..40 here. */
     len = (__u32)n;

     if (len > BPF_CHUNK_SIZE)
         return 0;

     if (len > rem - 1)
         return 0;

     return add_base_field_bytes(base, idx, tmp, len);
 }
static noinline __xom int
build_base_payload_exec_C1(__u8 *base, __u32 *idx,
                           const struct raw_record *r)
{
    if (!add_base_slot(base, idx, (long)r->pidtid, BASE_WIDTH_SHIFT_PIDTID))
        return 0;

    if (*idx >= BPF_CHUNK_SIZE)
        return 0;

    base[*idx] = r->exec_argc;
    *idx += 1;

    if (*idx >= BPF_CHUNK_SIZE)
        return 0;

    base[*idx] = r->exec_envc;
    *idx += 1;

    return 1;
}

static noinline __xom int
build_base_payload_exec_A3C1(__u8 *base, __u32 *idx,
                             const struct raw_record *r)
{
    if (r->long_ctr < 3)
        return 0;

    if (!add_base_slot(base, idx, (long)r->pidtid, BASE_WIDTH_SHIFT_PIDTID))
        return 0;

    if (!add_base_slot(base, idx, r->longs[0], BASE_WIDTH_SHIFT_A1))
        return 0;

    if (!add_base_slot(base, idx, r->longs[1], BASE_WIDTH_SHIFT_A2))
        return 0;

    if (!add_base_slot(base, idx, r->longs[2], BASE_WIDTH_SHIFT_A3))
        return 0;

    if (*idx >= BPF_CHUNK_SIZE)
        return 0;

    base[*idx] = r->exec_argc;
    *idx += 1;

    if (*idx >= BPF_CHUNK_SIZE)
        return 0;

    base[*idx] = r->exec_envc;
    *idx += 1;

    return 1;
}

/* -------------------------------------------------------------------------- */
/* BODY_TYPE_S / BODY_TYPE_D policy helpers                                    */
/*                                                                            */
/* S fields go out as a v2 NUL-terminated stream (body_idx-sequenced); D as a  */
/* [len:1B][bytes] stream. No per-field body_id.                               */
/* -------------------------------------------------------------------------- */

static noinline __xom void
emit_s1_body_policy(const struct raw_record *r)
{
    emit_body_type_s_stream(r->str_ptrs, 1);
}


static noinline __xom void
emit_s2_body_policy(const struct raw_record *r)
{
    emit_body_type_s_stream(r->str_ptrs, 2);
}


static noinline __xom void
emit_s3_body_policy(const struct raw_record *r)
{
    emit_body_type_s_stream(r->str_ptrs, 3);
}


static noinline __xom void
emit_d1_body_policy(const struct raw_record *r)
{
    emit_body_type_d(r->data_ptrs[0], r->data_lens[0]);
}


/* -------------------------------------------------------------------------- */
/* Exec base emitters                                                          */
/*                                                                            */
/* These are noinline on purpose. They isolate base construction from the       */
/* heavier S/SA body emission paths.                                            */
/* -------------------------------------------------------------------------- */
static noinline __xom int
emit_exec_base_C1(const struct raw_record *r)
{
    __u8 base[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 idx;

    build_base_hdr(r, base, 1, &idx);

    if (!build_base_payload_exec_C1(base, &idx, r))
        return 0;

    VMLOG_EMIT_CHUNK(base);
    return 1;
}

static noinline __xom int
emit_exec_base_A3C1(const struct raw_record *r)
{
    __u8 base[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 idx;

    build_base_hdr(r, base, 1, &idx);

    if (!build_base_payload_exec_A3C1(base, &idx, r))
        return 0;

    VMLOG_EMIT_CHUNK(base);
    return 1;
}

/* -------------------------------------------------------------------------- */
/* Exec body emitters                                                          */
/*                                                                            */
/* Exec path is a single BODY_TYPE_S stream (one field); argv is a             */
/* BODY_TYPE_SA NUL-terminated stream. Emitted directly (no generic            */
/* field_mask dispatcher) to keep the exec paths flat.                         */
/* -------------------------------------------------------------------------- */
static noinline __xom void
emit_exec_path_body(const struct raw_record *r)
{
    emit_body_type_s_stream(&r->exec_path_ptr, 1);
}


static noinline __xom void
emit_exec_argv_body(const struct raw_record *r)
{
    emit_body_type_sa_stream(r->exec_uargv_ptr, r->exec_argc,
                             r->exec_uenvp_ptr, r->exec_envc);
}


/* -------------------------------------------------------------------------- */
/* Multi-S base-inline policy helpers                                          */
/*                                                                            */
/* S2/S3 full-inline succeeds only when every S field fits in the same base.   */
/* Atomic: on any field's spill they restore base exactly, so the caller flips  */
/* BODY_FLAG in place (no rebuild) and emits the S body.                        */
/* -------------------------------------------------------------------------- */
static noinline __xom int
try_base_inline_s2(__u8 *base, __u32 *idx,
                     const struct raw_record *r)
{
    __u8 save[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 saved = *idx;

    /* Atomic all-or-nothing: on a partial fit (str[0] inlines, str[1] spills)
     * str[0]'s bytes would linger in the base tail. Callers now flip BODY_FLAG in
     * place instead of rebuilding, so restore base exactly on failure. The 40B
     * snapshot is a constant-size __builtin_memcpy (inlined, no external call). */
    __builtin_memcpy(save, base, BPF_CHUNK_SIZE);

    if (try_base_inline_s(base, idx, r->str_ptrs[0]) &&
        try_base_inline_s(base, idx, r->str_ptrs[1]))
        return 1;

    __builtin_memcpy(base, save, BPF_CHUNK_SIZE);
    *idx = saved;
    return 0;
}

static noinline __xom int
try_base_inline_s3(__u8 *base, __u32 *idx,
                     const struct raw_record *r)
{
    __u8 save[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 saved = *idx;

    /* Atomic all-or-nothing (see try_base_inline_s2): restore base exactly if any
     * of the three fields spills, so callers can flip BODY_FLAG in place. */
    __builtin_memcpy(save, base, BPF_CHUNK_SIZE);

    if (try_base_inline_s(base, idx, r->str_ptrs[0]) &&
        try_base_inline_s(base, idx, r->str_ptrs[1]) &&
        try_base_inline_s(base, idx, r->str_ptrs[2]))
        return 1;

    __builtin_memcpy(base, save, BPF_CHUNK_SIZE);
    *idx = saved;
    return 0;
}
/* ---- inline-D base helper ---- */
 static noinline __xom int
 try_base_inline_d(__u8 *base, __u32 *idx,
                   const void __user *data_ptr, long data_len)
 {
     __u8 tmp[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
     __u32 copy_len;
     __u32 rem;
 
     if (*idx >= BPF_CHUNK_SIZE)
         return 0;
 
     rem = BPF_CHUNK_SIZE - *idx;
     if (rem < 1)
         return 0;
 
     __builtin_memset(tmp, 0, sizeof(tmp));
 
     if (!data_ptr || data_len <= 0)
         return add_base_field_bytes(base, idx, tmp, 0);
 
     if (data_len > MAX_DATA_LEN)
         copy_len = MAX_DATA_LEN;
     else
         copy_len = (__u32)data_len;
 
     if (copy_len > rem - 1)
         return 0;
 
     if (copy_from_user_nofault(tmp, data_ptr, copy_len))
         return add_base_field_bytes(base, idx, tmp, 0);
 
     return add_base_field_bytes(base, idx, tmp, copy_len);
 }

static noinline __xom int
submit_A1S1_layout(const struct raw_record *r)
{
    __u8 base[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 idx;
    __u32 try_idx;

    if (r->long_ctr < 1 || r->str_ctr < 1)
        return 0;

    build_base_hdr(r, base, 0, &idx);

    if (!build_base_payload_A1(base, &idx, r))
        return 0;

    try_idx = idx;

    if (try_base_inline_s(base, &try_idx, r->str_ptrs[0])) {
        VMLOG_EMIT_CHUNK(base);
        return 0;
    }

    /* Lever 2: spill path — base already holds header+scalars and the failed
     * inline trial left it clean (add_base_field_bytes checks fit before any
     * write), so flip BODY_FLAG in place instead of rebuilding (byte-identical). */
    base[BASE_OFF_META] |= BODY_FLAG;

    VMLOG_EMIT_CHUNK(base);
    emit_s1_body_policy(r);

    return 0;
}

/* -------------------------------------------------------------------------- */
/* L_A2S1                                                                      */
/* -------------------------------------------------------------------------- */

static noinline __xom int
submit_A2S1_layout(const struct raw_record *r)
{
    __u8 base[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 idx;
    __u32 try_idx;

    if (r->long_ctr < 2 || r->str_ctr < 1)
        return 0;

    build_base_hdr(r, base, 0, &idx);

    if (!build_base_payload_A2(base, &idx, r))
        return 0;

    try_idx = idx;

    if (try_base_inline_s(base, &try_idx, r->str_ptrs[0])) {
        VMLOG_EMIT_CHUNK(base);
        return 0;
    }

    base[BASE_OFF_META] |= BODY_FLAG;   /* Lever 2: flip in place (see A1S1) */

    VMLOG_EMIT_CHUNK(base);
    emit_s1_body_policy(r);

    return 0;
}

/* -------------------------------------------------------------------------- */
/* L_A3S1                                                                      */
/* -------------------------------------------------------------------------- */

static noinline __xom int
submit_A3S1_layout(const struct raw_record *r)
{
    __u8 base[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 idx;
    __u32 try_idx;

    if (r->long_ctr < 3 || r->str_ctr < 1)
        return 0;

    build_base_hdr(r, base, 0, &idx);

    if (!build_base_payload_A3(base, &idx, r))
        return 0;

    try_idx = idx;

    if (try_base_inline_s(base, &try_idx, r->str_ptrs[0])) {
        VMLOG_EMIT_CHUNK(base);
        return 0;
    }

    base[BASE_OFF_META] |= BODY_FLAG;   /* Lever 2: flip in place (see A1S1) */

    VMLOG_EMIT_CHUNK(base);
    emit_s1_body_policy(r);

    return 0;
}

/* -------------------------------------------------------------------------- */
/* L_A4S1 / L_A5S1                                                             */
/*                                                                            */
/* A4/A5 placement is tried before S1.                                         */
/* If A4/A5 spills, S1 is not inline-tried under BODY_FLAG=1.                  */
/* -------------------------------------------------------------------------- */

static noinline __xom int
submit_AxS1_a4a5_layout(const struct raw_record *r)
{
    __u8 base[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 idx;
    __u32 try_idx;
    struct body_type_a_plan aplan = {};

    if (r->long_ctr < 4 || r->str_ctr < 1)
        return 0;

    build_base_hdr(r, base, 0, &idx);

    if (!build_base_payload_A3(base, &idx, r))
        return 0;

    plan_base_a4_a5(base, &idx, r, &aplan);

    if (!aplan.body_needed) {
        try_idx = idx;

        if (try_base_inline_s(base, &try_idx, r->str_ptrs[0])) {
            VMLOG_EMIT_CHUNK(base);
            return 0;
        }
    }

    /* Lever 2: spill path — reuse the aplan/base from the first plan_base_a4_a5
     * (deterministic → byte-identical to a rebuild) and just flip BODY_FLAG in
     * place. The single-field S trial is clean-on-failure, so base is intact. */
    base[BASE_OFF_META] |= BODY_FLAG;

    VMLOG_EMIT_CHUNK(base);
    emit_body_type_a(&aplan);
    emit_s1_body_policy(r);

    return 0;
}

/* -------------------------------------------------------------------------- */
/* L_A1S2                                                                      */
/* -------------------------------------------------------------------------- */

static noinline __xom int
submit_A1S2_layout(const struct raw_record *r)
{
    __u8 base[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 idx;
    __u32 try_idx;

    if (r->long_ctr < 1 || r->str_ctr < 2)
        return 0;

    build_base_hdr(r, base, 0, &idx);

    if (!build_base_payload_A1(base, &idx, r))
        return 0;

    try_idx = idx;

    if (try_base_inline_s2(base, &try_idx, r)) {
        VMLOG_EMIT_CHUNK(base);
        return 0;
    }

    base[BASE_OFF_META] |= BODY_FLAG;   /* Lever 2: flip in place (see A1S1) */

    VMLOG_EMIT_CHUNK(base);
    emit_s2_body_policy(r);

    return 0;
}

/* -------------------------------------------------------------------------- */
/* L_A3S2                                                                      */
/* -------------------------------------------------------------------------- */

static noinline __xom int
submit_A3S2_layout(const struct raw_record *r)
{
    __u8 base[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 idx;
    __u32 try_idx;

    if (r->long_ctr < 3 || r->str_ctr < 2)
        return 0;

    build_base_hdr(r, base, 0, &idx);

    if (!build_base_payload_A3(base, &idx, r))
        return 0;

    try_idx = idx;

    if (try_base_inline_s2(base, &try_idx, r)) {
        VMLOG_EMIT_CHUNK(base);
        return 0;
    }

    base[BASE_OFF_META] |= BODY_FLAG;   /* Lever 2: flip in place (see A1S1) */

    VMLOG_EMIT_CHUNK(base);
    emit_s2_body_policy(r);

    return 0;
}

/* -------------------------------------------------------------------------- */
/* L_A5S2                                                                      */
/*                                                                            */
/* A4/A5 placement is tried before S1/S2.                                      */
/* If A4/A5 spills, S1/S2 are not inline-tried under BODY_FLAG=1.              */
/* -------------------------------------------------------------------------- */

static noinline __xom int
submit_A5S2_layout(const struct raw_record *r)
{
    __u8 base[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 idx;
    __u32 try_idx;
    struct body_type_a_plan aplan = {};

    if (r->long_ctr < 5 || r->str_ctr < 2)
        return 0;

    build_base_hdr(r, base, 0, &idx);

    if (!build_base_payload_A3(base, &idx, r))
        return 0;

    plan_base_a4_a5(base, &idx, r, &aplan);

    if (!aplan.body_needed) {
        try_idx = idx;

        if (try_base_inline_s2(base, &try_idx, r)) {
            VMLOG_EMIT_CHUNK(base);
            return 0;
        }
    }

    /* Lever 2: spill path — reuse the aplan/base from the first plan_base_a4_a5
     * (byte-identical to a rebuild) and flip BODY_FLAG in place. try_base_inline_s2
     * is atomic (whole-base snapshot/restore), so a partial fit leaves base intact. */
    base[BASE_OFF_META] |= BODY_FLAG;

    VMLOG_EMIT_CHUNK(base);
    emit_body_type_a(&aplan);
    emit_s2_body_policy(r);

    return 0;
}

/* -------------------------------------------------------------------------- */
/* L_A2S3                                                                      */
/* -------------------------------------------------------------------------- */

static noinline __xom int
submit_A2S3_layout(const struct raw_record *r)
{
    __u8 base[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 idx;
    __u32 try_idx;

    if (r->long_ctr < 2 || r->str_ctr < 3)
        return 0;

    build_base_hdr(r, base, 0, &idx);

    if (!build_base_payload_A2(base, &idx, r))
        return 0;

    try_idx = idx;

    if (try_base_inline_s3(base, &try_idx, r)) {
        VMLOG_EMIT_CHUNK(base);
        return 0;
    }

    base[BASE_OFF_META] |= BODY_FLAG;   /* Lever 2: flip in place (see A1S1) */

    VMLOG_EMIT_CHUNK(base);
    emit_s3_body_policy(r);

    return 0;
}

/* -------------------------------------------------------------------------- */
/* L_A2D1                                                                      */
/* -------------------------------------------------------------------------- */

static noinline __xom int
submit_A2D1_layout(const struct raw_record *r)
{
    __u8 base[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 idx;
    __u32 try_idx;

    if (r->long_ctr < 2 || r->data_ctr < 1)
        return 0;

    build_base_hdr(r, base, 0, &idx);

    if (!build_base_payload_A2(base, &idx, r))
        return 0;

    try_idx = idx;

    if (try_base_inline_d(base, &try_idx, r->data_ptrs[0], r->data_lens[0])) {
        VMLOG_EMIT_CHUNK(base);
        return 0;
    }

    base[BASE_OFF_META] |= BODY_FLAG;   /* Lever 2: flip in place (see A1S1) */

    VMLOG_EMIT_CHUNK(base);
    emit_d1_body_policy(r);

    return 0;
}

/* -------------------------------------------------------------------------- */
/* L_A3D1                                                                      */
/* -------------------------------------------------------------------------- */

static noinline __xom int
submit_A3D1_layout(const struct raw_record *r)
{
    __u8 base[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 idx;
    __u32 try_idx;

    if (r->long_ctr < 3 || r->data_ctr < 1)
        return 0;

    build_base_hdr(r, base, 0, &idx);

    if (!build_base_payload_A3(base, &idx, r))
        return 0;

    try_idx = idx;

    if (try_base_inline_d(base, &try_idx, r->data_ptrs[0], r->data_lens[0])) {
        VMLOG_EMIT_CHUNK(base);
        return 0;
    }

    base[BASE_OFF_META] |= BODY_FLAG;   /* Lever 2: flip in place (see A1S1) */

    VMLOG_EMIT_CHUNK(base);
    emit_d1_body_policy(r);

    return 0;
}

/* -------------------------------------------------------------------------- */
/* L_C1S1SA16                                                                  */
/*                                                                            */
/* execve enter layout:                                                        */
/*   base: pidtid + C1(argc)                                                   */
/*   body: S1(filename), SA(argv)                                               */
/* -------------------------------------------------------------------------- */

static noinline __xom int
submit_C1S1SA16_layout(const struct raw_record *r)
{
    if (!r->is_exec)
        return 0;

    if (!emit_exec_base_C1(r))
        return 0;

    emit_exec_path_body(r);
    emit_exec_argv_body(r);

    return 0;
}

/* -------------------------------------------------------------------------- */
/* L_A3C1S1SA16                                                                */
/*                                                                            */
/* execveat enter layout:                                                      */
/*   base: pidtid + A1 + A2 + A3 + C1(argc)                                    */
/*   body: S1(filename), SA(argv)                                               */
/*                                                                            */
/* A1/A2/A3 are whatever the hook already placed in raw_record.longs[].         */
/* This submitter does not reinterpret them. It only emits the fixed A3+C1      */
/* exec base path.                                                             */
/* -------------------------------------------------------------------------- */

static noinline __xom int
submit_A3C1S1SA16_layout(const struct raw_record *r)
{
    if (!r->is_exec)
        return 0;

    if (r->long_ctr < 3)
        return 0;

    if (!emit_exec_base_A3C1(r))
        return 0;

    emit_exec_path_body(r);
    emit_exec_argv_body(r);

    return 0;
}

/* Full layout dispatch (A/S/D/exec). */
#define raw_record_submit_layout(_r, _layout)                                  \
({                                                                             \
    int __ret = 0;                                                             \
                                                                               \
    /* L_A0..L_A5 (numeric) go direct via emit_base_numeric, not this macro. */ \
    switch (_layout) {                                                         \
    case L_A1S1:                                                               \
        __ret = submit_A1S1_layout((_r));                                      \
        break;                                                                 \
    case L_A2S1:                                                               \
        __ret = submit_A2S1_layout((_r));                                      \
        break;                                                                 \
    case L_A3S1:                                                               \
        __ret = submit_A3S1_layout((_r));                                      \
        break;                                                                 \
    case L_A4S1:                                                               \
    case L_A5S1:                                                               \
        __ret = submit_AxS1_a4a5_layout((_r));                                 \
        break;                                                                 \
    case L_A1S2:                                                               \
        __ret = submit_A1S2_layout((_r));                                      \
        break;                                                                 \
    case L_A3S2:                                                               \
        __ret = submit_A3S2_layout((_r));                                      \
        break;                                                                 \
    case L_A5S2:                                                               \
        __ret = submit_A5S2_layout((_r));                                      \
        break;                                                                 \
    case L_A2S3:                                                               \
        __ret = submit_A2S3_layout((_r));                                      \
        break;                                                                 \
    case L_A2D1:                                                               \
        __ret = submit_A2D1_layout((_r));                                      \
        break;                                                                 \
    case L_A3D1:                                                               \
        __ret = submit_A3D1_layout((_r));                                      \
        break;                                                                 \
    case L_C1S1SA16:                                                           \
        __ret = submit_C1S1SA16_layout((_r));                                  \
        break;                                                                 \
    case L_A3C1S1SA16:                                                         \
        __ret = submit_A3C1S1SA16_layout((_r));                                \
        break;                                                                 \
    default:                                                                   \
        __ret = 0;                                                             \
        break;                                                                 \
    }                                                                          \
                                                                               \
    __ret;                                                                     \
})


/* ===== end chunk-assembly machinery ===== */
/* ===== fd -> object-id walk ===== */
// SPDX-License-Identifier: GPL-2.0
/*
 * fd -> object-id machinery. The kernel-read/clock/byte-order primitives below
 * are supplied as thin wrapper macros over nofault kernel reads.
 */
#include "vmlog_abi.h"

#ifndef VMLOG_OBJID_BPF   /* ---- XOM (kernel-module) context ---- */
#include <linux/types.h>
#include <linux/fs.h>
#include <linux/fdtable.h>
#include <linux/stat.h>
#include <linux/socket.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ipv6.h>
#include <linux/un.h>
#include <linux/uaccess.h>
#include <net/sock.h>
#include <net/inet_sock.h>
#include <net/af_unix.h>
#include <linux/pipe_fs_i.h>

#if !defined(VMLOG_TSC)
#error "define VMLOG_TSC before this section"
#endif

/* single-level nofault field read; NULL/bad ptr -> 0 (fails closed under cli) */
#define xom_read_field(p, f) ({                                              \
    __typeof__((p)->f) __v_ = (__typeof__((p)->f))0;                        \
    (void)copy_from_kernel_nofault(&__v_, &((p)->f), sizeof(__v_));         \
    __v_;                                                                   \
})
#define xom_read_field_into(dst, p, f)                                       \
    ((void)copy_from_kernel_nofault((dst), &((p)->f), sizeof(*(dst))))
/* strncpy_from_kernel_nofault() is NOT exported to modules, so the same string
 * behaviour is built byte-wise on copy_from_kernel_nofault() (which IS exported):
 * returns strlen+1 (length INCLUDING the trailing NUL) on success, `sz` on
 * truncation, negative on fault. */
static noinline __xom int vmlog_read_str_(void *d, int sz, const void *s)
{
    char *dst = d;
    const char *src = s;

    if (sz <= 0)
        return 0;
    do {
        char c;

        if (copy_from_kernel_nofault(&c, src, 1)) {
            dst[0] = '\0';
            return -14;                 /* -EFAULT */
        }
        *dst = c;
        dst++;
        src++;
    } while (dst[-1] && (src - (const char *)s) < sz);
    dst[-1] = '\0';
    return (int)(src - (const char *)s);
}
#endif /* !VMLOG_OBJID_BPF */

/* ObjId type + tag constants + mkid */
typedef __u64 ObjId;
#define FILE_ID         1
#define PIPE_ID         0
#define SELF_NET_ID     2
#define LOCAL_NET_ID    4
#define FOREIGN_NET_ID  6
#define mkid(type, id)  (((type)==FILE_ID) ? (((id)<<1)|1) : (((id)<<3)|(type)))
#define IPV4LOCALHOST ((127 << 24) + 1)
/* Local-subnet classes are a build-time config knob. mask=0 with addr=1 is
 * the "disabled" sentinel: (ip & 0) == 1 can never match, so no address is
 * ever classified LOCAL_NET_ID. While every mask is 0 the whole test is
 * compiled out in ip4addrtype (see the #if there); define real mask/addr
 * pairs to re-enable local-subnet classification. */
#define NETMASK1 0u
#define NETMASK2 0u
#define NETMASK3 0u
#define NETADDR1 1u
#define NETADDR2 1u
#define NETADDR3 1u
#define NS_TO_LOCAL_EP_EPOCH 30

static noinline __xom ObjId file2fid(struct file *file)
{
    struct inode *in;
    struct super_block *sb;
    u64 ino;
    u64 sdev;
    u64 gen;

    in = xom_read_field(file, f_inode);
    if (!in)
        return mkid(SELF_NET_ID, 0);

    sb = xom_read_field(in, i_sb);
    if (!sb)
        return mkid(SELF_NET_ID, 0);

    ino = xom_read_field(in, i_ino);
    sdev = xom_read_field(sb, s_dev);
    gen = xom_read_field(in, i_generation);

    u64 a1 = 2237624219ul;
    u64 a2 = 1336889963ul;
    u64 p1 = (1ul << 32) - 5;
    u64 h1 = (a1 * ino + a2 * gen) % p1;

    u64 b1 = 3024840434ul;
    u64 b2 = 2790851613ul;
    u64 p2 = (1ul << 31) - 1;
    u64 h2 = (b1 * ino + b2 * sdev) % p2;

    return mkid(FILE_ID, (h2 << 32) | h1);
}

static noinline __xom ObjId inetid2objid(u64 remid, u64 selfid,
    int kind, int family)
{
u64 a = 2897563066638482501ul;
u64 b = 2348948160164421580ul;
u64 rv;

#ifdef IGNORE_IPADDR_TYPE
kind = SELF_NET_ID;
#endif

if (kind == SELF_NET_ID) {
/*
* For self/local loopback-style endpoints, make the id symmetric:
* swapping remid/selfid should still produce the same socket object id.
*/
rv = (remid + a) * (selfid + a);
} else if (kind == LOCAL_NET_ID) {
/*
* Local-network remote endpoints include a coarse time epoch so that
* reused local endpoints do not collapse forever into one id.
*/
rv = a * (VMLOG_TSC() >> NS_TO_LOCAL_EP_EPOCH) +
b * (remid + a);
} else {
/*
* Foreign endpoints are identified by the remote endpoint id.
* The old foreign epoch logic is intentionally not used here.
*/
rv = b * (remid + a);
}

/*
* Before mkid() adds the object-type tag, reserve low bits for address
* family. Current encoding:
*   AF_INET  -> 0
*   AF_INET6 -> 1
*/
return mkid(kind, (rv << 2) | (family != AF_INET));
}

static noinline __xom int ip4addrtype(u32 ip)
{
    if (ip == INADDR_ANY || ((ip >> 24) == 0x7f))
        return SELF_NET_ID;

#if NETMASK1 | NETMASK2 | NETMASK3
    if ((ip & NETMASK1) == NETADDR1 ||
        (ip & NETMASK2) == NETADDR2 ||
        (ip & NETMASK3) == NETADDR3)
        return LOCAL_NET_ID;
#endif

    return FOREIGN_NET_ID;
}

static noinline __xom int ip6addrtype(struct in6_addr *addr)
{
    return FOREIGN_NET_ID;
}

static noinline __xom ObjId v6ep2id(struct in6_addr *addr, u32 port)
{
    u64 d1 = *(u64 *)addr;
    u64 d2 = *((u64 *)addr + 1);

    u64 a = 7277111512771247327ul;
    u64 b = 2846993281888046111ul;

    u64 p1 = (1ul << 22) - 3;
    u64 p2 = (1ul << 21) - 9;

    d1 = a * d1 % p1;
    d2 = b * d2 % p2;

    return (d1 << 37) | (((u64)port) << 21) | d2;
}

static noinline __xom ObjId usock_abs2id(char *n, int len)
{
    u64 *p = (u64 *)n;
    u64 x = 7892540079625801679ul;
    u64 rv = 1;
    u64 t;
    int i;

    /* consume up to 15 full 8-byte words */
    for (i = 0; i < 15; i++) {
        if (len < 8)
            break;
        rv = rv * x + *p;
        p++;
        len -= 8;
    }
    if (i == 15 && len > 8)
        len = 8;

    /* fold the trailing partial word (len in 0..8) */
    t = *p;
    t = t << (8 * (8 - len));
    rv = rv * x + t;

    return rv;
}

static noinline __xom ObjId usock_fn2id(char *n)
{
    u64 rv = 1;
    char s[104];
    u64 x = 7892540079625801679ul;
    u64 *t;
    u64 tt;

    int len = vmlog_read_str_(s, sizeof(s), n);
    int i;

    t = (u64 *)s;

    /* consume up to 12 full 8-byte words (s is 104 bytes = 13 words) */
    for (i = 0; i < 12; i++) {
        if (len < 8)
            break;
        rv = rv * x + *t;
        t++;
        len -= 8;
    }
    if (i == 12 && len > 8)
        len = 8;

    /* fold the trailing partial word, if any (len in 0..8) */
    if (len > 0) {
        tt = *t;
        tt = tt << (8 * (8 - len));
        rv = rv * x + tt;
    }

    return rv;
}

 static noinline __xom ObjId usock2id(struct unix_sock *usk, int peer)
 {
     struct unix_address *ua;
     __u16 sun_family = 0;
     int len = 0;
     char nbuf[128];
 
     ua = xom_read_field(usk, addr);
     if (!ua)
         return (u64)usk;
 
     len = xom_read_field(ua, len);
 
     if (len <= 2)
         return (u64)usk;
 
     sun_family = xom_read_field(ua, name[0].sun_family);
 
     if (sun_family != AF_UNIX)
         return 0;
 
     __builtin_memset(nbuf, 0, sizeof(nbuf));
 
     /*
      * sockaddr_un length includes sun_family.
      * Keep old semantics: abstract path uses len as before, but the buffer
      * is now copied to stack before hashing.
      */
     copy_from_kernel_nofault(nbuf, &ua->name[0].sun_path, sizeof(nbuf));
 
     if (nbuf[0])
         return usock_fn2id(nbuf);
 
     return usock_abs2id(nbuf, len);
 }

 static noinline __xom ObjId file2sockid(struct file *file)
 {
     u64 rv = 0;
     struct socket *sock;
     struct sock *sk;
     u16 family;
 
     sock = (struct socket *)xom_read_field(file, private_data);
     if (!sock)
         return mkid(SELF_NET_ID, 0);
 
     sk = xom_read_field(sock, sk);
     if (!sk)
         return mkid(SELF_NET_ID, 0);
 
     family = xom_read_field(sk, __sk_common.skc_family);
 
     if (family == AF_INET || family == AF_INET6) {
         struct inet_sock *inetsk = (struct inet_sock *)sk;
 
         u32 selfport;
         u32 remport;
         ObjId remid;
         ObjId selfid;
         int kind;
 
         selfport = xom_read_field(inetsk, inet_sport);
         selfport = __builtin_bswap16(selfport);
 
         remport = xom_read_field(sk, __sk_common.skc_dport);
         remport = __builtin_bswap16(remport);
 
         if (family == AF_INET) {
             u32 remip;
             u32 selfip;
 
             remip = xom_read_field(sk, __sk_common.skc_daddr);
             remip = __builtin_bswap32(remip);
 
             /*
              * Normalize both local address sources to host byte order before
              * computing the socket object id. The fallback source address uses
              * the same byte-order rule as skc_rcv_saddr so that the generated
              * object id is semantically stable.
              */
             selfip = xom_read_field(sk, __sk_common.skc_rcv_saddr);
             selfip = __builtin_bswap32(selfip);
 
             if (selfip == INADDR_ANY) {
                 selfip = xom_read_field(inetsk, inet_saddr);
                 selfip = __builtin_bswap32(selfip);
             }
 
             kind = ip4addrtype(remip);
 
             remid  = (((u64)remip)  << 16) | remport;
             selfid = (((u64)selfip) << 16) | selfport;
         } else {
             struct in6_addr remip = {};
             struct in6_addr selfip = {};
             struct ipv6_pinfo *p6;
 
             xom_read_field_into(&remip, sk, __sk_common.skc_v6_daddr);
             xom_read_field_into(&selfip, sk, __sk_common.skc_v6_rcv_saddr);
 
             if (*(u64 *)&selfip == 0 && *((u64 *)&selfip + 1) == 0) {
                 p6 = xom_read_field(inetsk, pinet6);
 
                 if (p6)
                     xom_read_field_into(&selfip, p6, saddr);
             }
 
             kind = ip6addrtype(&remip);
 
             remid  = v6ep2id(&remip, remport);
             selfid = v6ep2id(&selfip, selfport);
         }
 
         return inetid2objid(remid, selfid, kind, family);
     }
 
     if (family == AF_UNIX) {
         struct unix_sock *usk = (struct unix_sock *)sk;
         struct unix_sock *peer;
 
         peer = (struct unix_sock *)xom_read_field(usk, peer);
 
         rv = usock2id(usk, 0);
 
         if (peer)
             rv *= usock2id(peer, 1);
 
         return mkid(SELF_NET_ID, ((rv >> 2) << 2) | 2);
     }
 
     return mkid(SELF_NET_ID, 0);
 }

static noinline __xom ObjId file2pipeid(struct file *file)
{
    struct inode *in;
    u64 ino;
    u64 pipe_ptr;

    in = xom_read_field(file, f_inode);
    if (!in)
        return mkid(SELF_NET_ID, 0);

    ino = xom_read_field(in, i_ino);
    pipe_ptr = (u64)xom_read_field(in, i_pipe);

    u64 a = 8975298380752413961ul;
    u64 b = (u64)-6719241545104527607l;

    return mkid(PIPE_ID, a * ino + b * (pipe_ptr >> 3));
}

static noinline __xom ObjId
get_fdtoid(int fd)
{
    struct task_struct *t;
    struct files_struct *fst;
    struct fdtable *fdt;
    struct file **fds;
    struct file *file = 0;
    struct inode *in;
    unsigned int max_fds;
    u32 mode;

    if (fd < 0)
        return mkid(SELF_NET_ID, 0);

    t = current;
    if (!t)
        return mkid(SELF_NET_ID, 0);

    fst = xom_read_field(t, files);
    if (!fst)
        return mkid(SELF_NET_ID, 0);

    fdt = xom_read_field(fst, fdt);
    if (!fdt)
        return mkid(SELF_NET_ID, 0);

    max_fds = xom_read_field(fdt, max_fds);
    if ((unsigned int)fd >= max_fds)
        return mkid(SELF_NET_ID, 0);

    fds = xom_read_field(fdt, fd);
    if (!fds)
        return mkid(SELF_NET_ID, 0);

    copy_from_kernel_nofault(&file, fds + fd, sizeof(file));
    if (!file)
        return mkid(SELF_NET_ID, 0);

    in = xom_read_field(file, f_inode);
    if (!in)
        return mkid(SELF_NET_ID, 0);

    mode = xom_read_field(in, i_mode);

    if (S_ISREG(mode))
        return file2fid(file);
    else if (S_ISSOCK(mode))
        return file2sockid(file);

    if (S_ISFIFO(mode))
        return file2pipeid(file);
    else if (S_ISDIR(mode) || S_ISLNK(mode))
        return file2fid(file);
    else
        return file2fid(file);
}

static noinline __xom ObjId
get_fdtoid_path_like(int fd)
{
    struct task_struct *t;
    struct files_struct *fst;
    struct fdtable *fdt;
    struct file **fds;
    struct file *file = 0;
    struct inode *in;
    unsigned int max_fds;
    u32 mode;

    if (fd < 0)
        return mkid(SELF_NET_ID, 0);

    t = current;
    if (!t)
        return mkid(SELF_NET_ID, 0);

    fst = xom_read_field(t, files);
    if (!fst)
        return mkid(SELF_NET_ID, 0);

    fdt = xom_read_field(fst, fdt);
    if (!fdt)
        return mkid(SELF_NET_ID, 0);

    max_fds = xom_read_field(fdt, max_fds);
    if ((__u32)fd >= max_fds)
        return mkid(SELF_NET_ID, 0);

    fds = xom_read_field(fdt, fd);
    if (!fds)
        return mkid(SELF_NET_ID, 0);

    copy_from_kernel_nofault(&file, fds + fd, sizeof(file));
    if (!file)
        return mkid(SELF_NET_ID, 0);

    in = xom_read_field(file, f_inode);
    if (!in)
        return mkid(SELF_NET_ID, 0);

    mode = xom_read_field(in, i_mode);

    if (S_ISFIFO(mode))
        return file2pipeid(file);

    return file2fid(file);
}

static noinline __xom __u64
get_proc(long fd)
{
    /*
     * Non-negative values are real file descriptors and are converted to object IDs.
     * Negative fd-like syscall arguments are not real file descriptors,
     * so preserve them as-is. Callers must pass hook-level (__s32)-normalized fds.
     */
    if (fd < 0)
        return (__u64)fd;

    return get_fdtoid((int)fd);
}

static noinline __xom __u64
get_proc_path_like(long fd)
{
    if (fd < 0)
        return (__u64)fd;

    return get_fdtoid_path_like((int)fd);
}

static noinline __xom __u64 get_opened_object_identity(long ret_fd)
{
    if (ret_fd >= 0)
    return get_fdtoid((int)ret_fd);

    return 0;
}

static noinline __xom __u64
get_opened_object_identity_path_like(long ret_fd)
{
    if (ret_fd >= 0)
        return get_fdtoid_path_like((int)ret_fd);

    return 0;
}


/* ===== end ObjId section ===== */

/* Numeric record emitters — thin shims over emit_base_numeric, which assembles
 * the base chunk DIRECTLY (no raw_record IR). n = arg count; the machinery still
 * picks minimal widths and spills A4/A5 to a body chunk exactly as before.
 * A0–A5 are __always_inline: they are tiny, so inlining them costs no XOM space.
 * The string/data builders that follow are noinline instead — they are large, so
 * one shared in-region body beats N inlined copies (XOM shrink, the same rationale
 * as xom_slicer). */
static __always_inline __xom void xom_builder_A0(__u8 rid)
{
	emit_base_numeric(rid, 0, 0, 0, 0, 0, 0);
}
static __always_inline __xom void xom_builder_A1(__u8 rid, long a1)
{
	emit_base_numeric(rid, a1, 0, 0, 0, 0, 1);
}
static __always_inline __xom void xom_builder_A2(__u8 rid, long a1, long a2)
{
	emit_base_numeric(rid, a1, a2, 0, 0, 0, 2);
}
static __always_inline __xom void xom_builder_A3(__u8 rid, long a1, long a2, long a3)
{
	emit_base_numeric(rid, a1, a2, a3, 0, 0, 3);
}
static __always_inline __xom void xom_builder_A4(__u8 rid, long a1, long a2, long a3, long a4)
{
	emit_base_numeric(rid, a1, a2, a3, a4, 0, 4);
}
static __always_inline __xom void xom_builder_A5(__u8 rid, long a1, long a2, long a3, long a4, long a5)
{
	emit_base_numeric(rid, a1, a2, a3, a4, a5, 5);
}

/* -------------------------------------------------------------------------- */
/* String/data/exec emit wrappers — mirror BPF emit A-S, A-D1, exec wrappers verbatim      */
/* -------------------------------------------------------------------------- */
static noinline __xom int xom_builder_A1S1(__u8 record_id,
    long a1,
    const char __user *s1)
{
    struct raw_record b = {};

    raw_record_init(&b, record_id, xom_pidtid());
    raw_record_add_long(&b, a1);
    raw_record_add_user_str(&b, s1);

    return raw_record_submit_layout(&b, L_A1S1);
}

/* -------------------------------------------------------------------------- */
/* A2S1                                                                        */
/*                                                                            */
/* Payload semantics:                                                          */
/*   pid/tid + A1 + A2 + S1                                                    */
/* -------------------------------------------------------------------------- */
static noinline __xom int xom_builder_A2S1(__u8 record_id,
    long a1,
    long a2,
    const char __user *s1)
{
    struct raw_record b = {};

    raw_record_init(&b, record_id, xom_pidtid());
    raw_record_add_long(&b, a1);
    raw_record_add_long(&b, a2);
    raw_record_add_user_str(&b, s1);

    return raw_record_submit_layout(&b, L_A2S1);
}

/* -------------------------------------------------------------------------- */
/* A3S1                                                                        */
/*                                                                            */
/* Payload semantics:                                                          */
/*   pid/tid + A1 + A2 + A3 + S1                                               */
/* -------------------------------------------------------------------------- */
static noinline __xom int xom_builder_A3S1(__u8 record_id,
    long a1,
    long a2,
    long a3,
    const char __user *s1)
{
    struct raw_record b = {};

    raw_record_init(&b, record_id, xom_pidtid());
    raw_record_add_long(&b, a1);
    raw_record_add_long(&b, a2);
    raw_record_add_long(&b, a3);
    raw_record_add_user_str(&b, s1);

    return raw_record_submit_layout(&b, L_A3S1);
}

/* -------------------------------------------------------------------------- */
/* A4S1                                                                        */
/*                                                                            */
/* Payload semantics:                                                          */
/*   pid/tid + A1 + A2 + A3 + A4 + S1                                          */
/* -------------------------------------------------------------------------- */
static noinline __xom int xom_builder_A4S1(__u8 record_id,
    long a1,
    long a2,
    long a3,
    long a4,
    const char __user *s1)
{
    struct raw_record b = {};

    raw_record_init(&b, record_id, xom_pidtid());
    raw_record_add_long(&b, a1);
    raw_record_add_long(&b, a2);
    raw_record_add_long(&b, a3);
    raw_record_add_long(&b, a4);
    raw_record_add_user_str(&b, s1);

    return raw_record_submit_layout(&b, L_A4S1);
}

/* -------------------------------------------------------------------------- */
/* A5S1                                                                        */
/*                                                                            */
/* Payload semantics:                                                          */
/*   pid/tid + A1 + A2 + A3 + A4 + A5 + S1                                     */
/* -------------------------------------------------------------------------- */
static noinline __xom int xom_builder_A5S1(__u8 record_id,
    long a1,
    long a2,
    long a3,
    long a4,
    long a5,
    const char __user *s1)
{
    struct raw_record b = {};

    raw_record_init(&b, record_id, xom_pidtid());
    raw_record_add_long(&b, a1);
    raw_record_add_long(&b, a2);
    raw_record_add_long(&b, a3);
    raw_record_add_long(&b, a4);
    raw_record_add_long(&b, a5);
    raw_record_add_user_str(&b, s1);

    return raw_record_submit_layout(&b, L_A5S1);
}

/* -------------------------------------------------------------------------- */
/* A1S2                                                                        */
/*                                                                            */
/* Payload semantics:                                                          */
/*   pid/tid + A1 + S1 + S2                                                    */
/* -------------------------------------------------------------------------- */
static noinline __xom int xom_builder_A1S2(__u8 record_id,
    long a1,
    const char __user *s1,
    const char __user *s2)
{
struct raw_record b = {};

raw_record_init(&b, record_id, xom_pidtid());
raw_record_add_long(&b, a1);
raw_record_add_user_str(&b, s1);
raw_record_add_user_str(&b, s2);

return raw_record_submit_layout(&b, L_A1S2);
}

/* -------------------------------------------------------------------------- */
/* A3S2                                                                        */
/*                                                                            */
/* Payload semantics:                                                          */
/*   pid/tid + A1 + A2 + A3 + S1 + S2                                          */
/* -------------------------------------------------------------------------- */
static noinline __xom int xom_builder_A3S2(__u8 record_id,
    long a1,
    long a2,
    long a3,
    const char __user *s1,
    const char __user *s2)
{
    struct raw_record b = {};

    raw_record_init(&b, record_id, xom_pidtid());
    raw_record_add_long(&b, a1);
    raw_record_add_long(&b, a2);
    raw_record_add_long(&b, a3);
    raw_record_add_user_str(&b, s1);
    raw_record_add_user_str(&b, s2);

    return raw_record_submit_layout(&b, L_A3S2);
}

/* -------------------------------------------------------------------------- */
/* A5S2                                                                        */
/*                                                                            */
/* Payload semantics:                                                          */
/*   pid/tid + A1 + A2 + A3 + A4 + A5 + S1 + S2                                */
/*                                                                            */
/* Stack-slim direct emitter:                                                  */
/*   - Does not allocate struct raw_record.                                    */
/*   - Does not call raw_record_submit_layout(L_A5S2).                         */
/*   - Always emits body_flag=1 because S1/S2 are emitted as S bodies.         */
/*   - A4/A5 placement preserves the existing R rule.                          */
/*   - S1/S2 are emitted as one BODY_TYPE_S NUL-stream (2 fields).             */
/*                                                                            */
/* ABI compatibility:                                                          */
/*   - record_id unchanged.                                                    */
/*   - A1/A2/A3 width_desc encoding unchanged.                                 */
/*   - A4/A5 fixed8 base/A-body rule unchanged.                                */
/*   - S1/S2 S-body ABI unchanged.                                             */
/* -------------------------------------------------------------------------- */
static noinline __xom int xom_builder_A5S2(__u8 record_id,
    long a1,
    long a2,
    long a3,
    long a4,
    long a5,
    const char __user *s1,
    const char __user *s2)
{
    __u8 base[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u64 ts;
    __u32 idx;
    __u32 rbytes;

    /*
     * Build base header directly.
     *
     * A5S2 always emits S1/S2 as body chunks in this slim path, so BODY_FLAG
     * is always set. This is ABI-compatible with the existing body_flag rule.
     */
    __builtin_memset(base, 0, BPF_CHUNK_SIZE);

    base[BASE_OFF_META] =
        (record_id & RECORD_ID_MASK) | BODY_FLAG;

    ts = VMLOG_TSC();
    __builtin_memcpy(base + BASE_OFF_TS, &ts, sizeof(ts));

    base[BASE_OFF_WIDTH_DESC] = 0;
    idx = BASE_HDR_SIZE;

    /*
     * Mandatory A5S2 base prefix:
     *   pidtid + A1 + A2 + A3
     */
    if (!add_base_slot(base, &idx, (long)xom_pidtid(), BASE_WIDTH_SHIFT_PIDTID))
        return 0;

    if (!add_base_slot(base, &idx, a1, BASE_WIDTH_SHIFT_A1))
        return 0;

    if (!add_base_slot(base, &idx, a2, BASE_WIDTH_SHIFT_A2))
        return 0;

    if (!add_base_slot(base, &idx, a3, BASE_WIDTH_SHIFT_A3))
        return 0;

    /*
     * Existing A4/A5 R rule:
     *
     * if R >= 16:
     *   A4 and A5 remain in base
     * else if R >= 8:
     *   A4 remains in base, A5 spills to A-body id=0
     * else:
     *   A4 and A5 spill to A-body id=1
     */
    rbytes = base_remain(idx);

    if (rbytes >= 16) {
        add_base_fixed8(base, &idx, a4);
        add_base_fixed8(base, &idx, a5);

        xom_slicer(base);
    } else {
        __u8 payload[BODY_PAYLOAD_SIZE] __attribute__((aligned(8)));

        if (rbytes >= 8) {
            add_base_fixed8(base, &idx, a4);

            xom_slicer(base);

            __builtin_memset(payload, 0, sizeof(payload));
            __builtin_memcpy(payload + 0, &a5, 8);

            /*
             * A5 spill: one BODY_TYPE_A chunk (body_idx 0). Reuse base[] as
             * the body chunk buffer after the base chunk has been emitted.
             */
            build_body(base, BODY_TYPE_A, 0 /*idx*/, 1 /*end*/, 0 /*trunc*/,
                       payload);

            xom_slicer(base);
        } else {
            xom_slicer(base);

            __builtin_memset(payload, 0, sizeof(payload));
            __builtin_memcpy(payload + 0, &a4, 8);
            __builtin_memcpy(payload + 8, &a5, 8);

            /*
             * A4+A5 spill: one BODY_TYPE_A chunk (body_idx 0). Reuse base[] as
             * the body chunk buffer after the base chunk has been emitted.
             */
            build_body(base, BODY_TYPE_A, 0 /*idx*/, 1 /*end*/, 0 /*trunc*/,
                       payload);

            xom_slicer(base);
        }
    }

    /*
     * S1/S2 body emission: one BODY_TYPE_S NUL-stream carrying both fields
     * (body_idx-sequenced). Emitted directly rather than via the generic S
     * dispatcher to keep the A5S2 special path predictable.
     */
    {
        const char __user *fields2[2] = { s1, s2 };

        emit_body_type_s_stream(fields2, 2);
    }

    return 0;
}

/* -------------------------------------------------------------------------- */
/* A2S3                                                                        */
/*                                                                            */
/* Payload semantics:                                                          */
/*   pid/tid + A1 + A2 + S1 + S2 + S3                                          */
/* -------------------------------------------------------------------------- */
static noinline __xom int xom_builder_A2S3(__u8 record_id,
    long a1,
    long a2,
    const char __user *s1,
    const char __user *s2,
    const char __user *s3)
{
    struct raw_record b = {};

    raw_record_init(&b, record_id, xom_pidtid());
    raw_record_add_long(&b, a1);
    raw_record_add_long(&b, a2);
    raw_record_add_user_str(&b, s1);
    raw_record_add_user_str(&b, s2);
    raw_record_add_user_str(&b, s3);

    return raw_record_submit_layout(&b, L_A2S3);
}

/* -------------------------------------------------------------------------- */
/* A2D1                                                                        */
/*                                                                            */
/* Payload semantics:                                                          */
/*   pid/tid + A1 + A2 + D1                                                    */
/* -------------------------------------------------------------------------- */
static noinline __xom int xom_builder_A2D1(__u8 record_id,
    long a1,
    long a2,
    const void __user *d1,
    long d1_len)
{
    struct raw_record b = {};

    raw_record_init(&b, record_id, xom_pidtid());
    raw_record_add_long(&b, a1);
    raw_record_add_long(&b, a2);
    raw_record_add_user_data(&b, d1, d1_len);

    return raw_record_submit_layout(&b, L_A2D1);
}

/* -------------------------------------------------------------------------- */
/* A3D1                                                                        */
/*                                                                            */
/* Payload semantics:                                                          */
/*   pid/tid + A1 + A2 + A3 + D1                                               */
/* -------------------------------------------------------------------------- */
static noinline __xom int xom_builder_A3D1(__u8 record_id,
    long a1,
    long a2,
    long a3,
    const void __user *d1,
    long d1_len)
{
    struct raw_record b = {};

    raw_record_init(&b, record_id, xom_pidtid());
    raw_record_add_long(&b, a1);
    raw_record_add_long(&b, a2);
    raw_record_add_long(&b, a3);
    raw_record_add_user_data(&b, d1, d1_len);

    return raw_record_submit_layout(&b, L_A3D1);
}

static noinline __xom __u8
xom_count_exec_argv_user(__u64 uargv_addr)
{
    const char __user *const __user *uargv =
        (const char __user *const __user *)(unsigned long)uargv_addr;
    unsigned int argc = 0;

    if (!uargv)
        return 0;

    /* Count all argv; C1 argc is 1 byte so cap at 255. */
    while (argc < 255U) {
        const char __user *p = 0;

        if (copy_from_user_nofault(&p, uargv + argc, sizeof(p)) || !p)
            break;
        argc++;
    }
    return (__u8)argc;
}

/* -------------------------------------------------------------------------- */
/* C1S1SA16                                                                    */
/*                                                                            */
/* Payload semantics:                                                          */
/*   pid/tid + C1 + S1 + SA                                             */
/*                                                                            */
/* C1 semantics:                                                               */
/*   C1 = argv_count, 1B, always base-resident                                  */
/*                                                                            */
/* S/SA semantics:                                                             */
/*   S1 = filename                                                             */
/*                                                                            */
/* Note:                                                                       */
/*   Does not store argv in a stack struct. Counts argc only, keeps            */
/*   the original user argv pointer, and re-reads argv[i] on demand at SA        */
/*   emission.                                                                  */
/* -------------------------------------------------------------------------- */
static noinline __xom int xom_emit_C1S1SA16(
    __u8 record_id,
    const char __user *s1,
    const char __user *const __user *uargv,
    const char __user *const __user *uenvp)
{
    struct raw_record b = {};
    __u8 argc;

    argc = xom_count_exec_argv_user((__u64)(unsigned long)uargv);

    raw_record_init(&b, record_id, xom_pidtid());
    raw_record_add_exec_argc_u8(&b, argc);
    b.exec_envc = xom_count_exec_argv_user((__u64)(unsigned long)uenvp);
    raw_record_add_exec_path(&b, s1);
    raw_record_add_exec_uargv(&b, uargv);
    b.exec_uenvp_ptr = uenvp;

    return raw_record_submit_layout(&b, L_C1S1SA16);
}

/* -------------------------------------------------------------------------- */
/* A3C1S1SA16                                                                  */
/*                                                                            */
/* Payload semantics:                                                          */
/*   pid/tid + A1 + A2 + A3 + C1 + S1 + SA                              */
/*                                                                            */
/* C1 semantics:                                                               */
/*   C1 = argv_count, 1B, always base-resident                                  */
/*                                                                            */
/* S/SA semantics:                                                             */
/*   S1 = filename                                                             */
/*                                                                            */
/* Note:                                                                       */
/*   Does not store argv in a stack struct. Counts argc only, keeps            */
/*   the original user argv pointer, and re-reads argv[i] on demand at SA        */
/*   emission.                                                                  */
/* -------------------------------------------------------------------------- */
static noinline __xom int xom_builder_A3C1S1SA16(
    __u8 record_id,
    long a1,
    long a2,
    long a3,
    const char __user *s1,
    const char __user *const __user *uargv,
    const char __user *const __user *uenvp)
{
    struct raw_record b = {};
    __u8 argc;

    argc = xom_count_exec_argv_user((__u64)(unsigned long)uargv);

    raw_record_init(&b, record_id, xom_pidtid());
    raw_record_add_long(&b, a1);
    raw_record_add_long(&b, a2);
    raw_record_add_long(&b, a3);
    raw_record_add_exec_argc_u8(&b, argc);
    b.exec_envc = xom_count_exec_argv_user((__u64)(unsigned long)uenvp);
    raw_record_add_exec_path(&b, s1);
    raw_record_add_exec_uargv(&b, uargv);
    b.exec_uenvp_ptr = uenvp;

    return raw_record_submit_layout(&b, L_A3C1S1SA16);
}

/* read the kernel-written output sockaddr length (accept/getpeername/recvfrom);
 * mirrors read_output_sockaddr_len (copy_from_user_nofault). */
static __always_inline __xom long
xom_read_output_sockaddr_len(const void __user *addr,
			     const __u32 __user *addrlenp, long ret)
{
	__u32 len = 0;

	if (ret < 0)
		return 0;
	if (!addr || !addrlenp)
		return 0;
	if (copy_from_user_nofault(&len, addrlenp, sizeof(len)))
		return 0;
	return len;
}

/* -------------------------------------------------------------------------- */
/* Dispatch. switch is safe under -fno-jump-tables (sparse record_ids compile   */
/* to a compare chain, no rodata jump table on the X-only page). Un-ported ids  */
/* fall through to drop (no emit) so a partial build is inert, not corrupt.     */
/* record_id is trusted (thin BPF under wp+mtf). Groups ported incrementally.   */
/*                                                                            */
/* G1 — scalar L_A1 (arg from regs, or fexit ret):                             */
/*   close/exit/exit_group/clone : A1 = regs arg0                              */
/*   ptrace                       : A1 = ret                                    */
/*   kill/tkill/tgkill            : if signal(arg) > 0 then A1 = ret            */
/* -------------------------------------------------------------------------- */
/* __used: the callers (the per-hook naked trampolines / vfp shims) reach it via a
 * bare `call xom_dispatcher` in basic asm, which the compiler does not see as a C
 * reference — __used keeps it from being dead-code eliminated.
 *
 * Why this stays a shared function and is NOT folded into the trampolines the way
 * the cli/call/sti worker was (see "No separate worker layer" below): (1) the
 * per-record-id arg extraction here (task_pt_regs, sign-extend, xom_sys_arg) is C
 * that a naked-asm trampoline cannot contain — the same reason the KF hooks keep a
 * C helper; (2) duplicating this ~99-way switch into all 99 trampolines would blow
 * the XOM execute-only page budget. Only the trivial cli/call/sti wrapper folds. */
static noinline __used __xom void
xom_dispatcher(__u64 record_id, __u64 a1, __u64 a2, __u64 a3, __u64 regs_ptr)
{
	/* Unified scalar ABI (XOM convention):
	 *  - syscall-wrapper records: `regs_ptr` is the SAME pt_regs the body reads —
	 *    the trampoline passes rdi (entry) or the rdi it saved at entry (exit
	 *    hooks).  Reading args from the pt_regs the body actually consumes, rather
	 *    than re-deriving task_pt_regs(current), COUPLES the record's args to the
	 *    executed args: a direct-caller cannot point the body at one pt_regs while
	 *    the record captures another (decouple / args-level phantom).  In normal
	 *    operation rdi == task_pt_regs(current), so legit records are unchanged.
	 *    a1 = fexit ret (0 for fentry); a2/a3 unused (0 by convention).
	 *  - kernel-function records (KFILE/KNET): no syscall regs; a1/a2/a3 carry the
	 *    record's scalar args (ino/mode/count/ret/family/port/...); regs_ptr is
	 *    task_pt_regs(current), passed only to satisfy the ABI (never dereferenced
	 *    for these record ids). */
	struct pt_regs *regs = (struct pt_regs *)regs_ptr;
	__u64 ret = a1;

	switch (record_id) {
	case CLOSE_EN_close:        /* fd (sign-extended int) */
		xom_builder_A1(record_id, (__u64)(long)(__s32)xom_sys_arg(regs, 0));
		return;
	case EXIT_EN_exit:          /* error_code */
	case EXITGRP_EN_exit_group:
	case CLONE_EN_clone:        /* clone_flags */
		xom_builder_A1(record_id, xom_sys_arg(regs, 0));
		return;
	case PTRACE_EX_ptrace:      /* fexit return value */
		xom_builder_A1(record_id, ret);
		return;
	case KILL_EX_kill:          /* only when signal (arg1) > 0 */
	case KILL_EX_tkill:
		if ((long)xom_sys_arg(regs, 1) > 0)
			xom_builder_A1(record_id, ret);
		return;
	case KILL_EX_tgkill:        /* signal is arg2 for tgkill */
		if ((long)xom_sys_arg(regs, 2) > 0)
			xom_builder_A1(record_id, ret);
		return;

	/* G2 — scalar L_A2 (base chunk, fixed 8B widths) */
	case SETUID_EX_setuid:      /* uid, ret */
	case SETGID_EX_setgid:      /* gid, ret */
		xom_builder_A2(record_id, xom_sys_arg(regs, 0), ret);
		return;
	case PTRACE_EN_ptrace:      /* request, pid */
		xom_builder_A2(record_id, xom_sys_arg(regs, 0), xom_sys_arg(regs, 1));
		return;
	case KILL_EN_kill:          /* target=pid(arg0), sig=arg1; only sig>0 */
		if ((long)xom_sys_arg(regs, 1) > 0)
			xom_builder_A2(record_id, xom_sys_arg(regs, 0),
				     xom_sys_arg(regs, 1));
		return;
	case KILL_EN_tkill:         /* target = (u32)pid(arg0) << 32 */
		if ((long)xom_sys_arg(regs, 1) > 0)
			xom_builder_A2(record_id,
				     (__u64)(__u32)xom_sys_arg(regs, 0) << 32,
				     xom_sys_arg(regs, 1));
		return;
	case KILL_EN_tgkill:        /* target = (pid(arg1)<<32)|tgid(arg0), sig=arg2 */
		if ((long)xom_sys_arg(regs, 2) > 0)
			xom_builder_A2(record_id,
				     ((__u64)(__u32)xom_sys_arg(regs, 1) << 32) |
				     (__u32)xom_sys_arg(regs, 0),
				     xom_sys_arg(regs, 2));
		return;

	/* G2b — scalar L_A3/L_A4 (variable-width; A4 spills to body chunk).
	 * Records whose args need a pack helper (get_ret32_prot_bits etc., e.g.
	 * mprotect) wait until those helpers are ported. */
	case SETUID_EX_setreuid:    /* ruid, euid, ret */
	case SETGID_EX_setregid:    /* rgid, egid, ret */
		xom_builder_A3(record_id, (long)(__s32)xom_sys_arg(regs, 0),
			    (long)(__s32)xom_sys_arg(regs, 1), ret);
		return;
	case SETUID_EX_setresuid:   /* ruid, euid, suid, ret */
	case SETGID_EX_setresgid:   /* rgid, egid, sgid, ret */
		xom_builder_A4(record_id, (long)(__s32)xom_sys_arg(regs, 0),
			    (long)(__s32)xom_sys_arg(regs, 1),
			    (long)(__s32)xom_sys_arg(regs, 2), ret);
		return;

	/* G2c — mprotect (pack helper) + process-exit A3 (task-struct walks) */
	case MPROTECT_EX_mprotect: {  /* start, len, ret<<32|prot_bits; PROT_EXEC only */
		long prot = xom_sys_arg(regs, 2);

#ifndef LOG_MMAPALL
		if (!(prot & PROT_EXEC))   /* trigger filter moved here from BPF */
			return;
#endif
		xom_builder_A3(record_id, xom_sys_arg(regs, 0), xom_sys_arg(regs, 1),
			    xom_ret32_prot_bits(ret, prot));
		return;
	}
	case FORK_EX_fork:
	case FORK_EX_vfork:
	case CLONE_EX_clone:
	case CLONE_EX_clone3:
	case EXECVE_EX_execve:
	case EXECVE_EX_execveat:    /* uidgid, cgroup_id, parent_tid<<32|ret */
		xom_builder_A3(record_id, xom_uidgid(), xom_cgroup_id(),
			    xom_parent_tid_ret32(ret));
		return;

	/* G3 — fd->object-id (get_proc) records. A3 = (fd, proc(fd), ret),
	 * fd = syscall arg0 (sign-extended). */
	case READ_EX_read:
	case READ_EX_readv:
	case READ_EX_recvmsg:
	case READ_EX_recvmmsg:
	case READ_EX_pread64:
	case READ_EX_preadv:
	case READ_EX_preadv2:
	case WRITE_EX_write:
	case WRITE_EX_writev:
	case WRITE_EX_sendmsg:
	case WRITE_EX_sendmmsg:
	case WRITE_EX_pwrite64:
	case WRITE_EX_pwritev:
	case WRITE_EX_pwritev2:
	case VMSPLICE_EX_vmsplice:
	case FCHDIR_EX_fchdir: {
		long fd = (long)(__s32)xom_sys_arg(regs, 0);

		xom_builder_A3(record_id, fd, get_proc(fd), ret);
		return;
	}

	/* G3x — transfer syscalls. One record captures BOTH endpoints:
	 * A5 = (in_fd, in_obj, out_fd, out_obj, ret). The in/out fd argument
	 * positions differ per syscall. (Formerly two dual-emit records.) */
	case XFER_EX_sendfile64: {           /* sendfile64(out=arg0, in=arg1) */
		long in_fd  = (long)(__s32)xom_sys_arg(regs, 1);
		long out_fd = (long)(__s32)xom_sys_arg(regs, 0);

		xom_builder_A5(record_id, in_fd, get_proc(in_fd),
			    out_fd, get_proc(out_fd), ret);
		return;
	}
	case XFER_EX_copy_file_range:        /* copy_file_range(in=arg0, out=arg2) */
	case XFER_EX_splice: {               /* splice(in=arg0, out=arg2) */
		long in_fd  = (long)(__s32)xom_sys_arg(regs, 0);
		long out_fd = (long)(__s32)xom_sys_arg(regs, 2);

		xom_builder_A5(record_id, in_fd, get_proc(in_fd),
			    out_fd, get_proc(out_fd), ret);
		return;
	}
	case XFER_EX_tee: {                  /* tee(in=arg0, out=arg1) */
		long in_fd  = (long)(__s32)xom_sys_arg(regs, 0);
		long out_fd = (long)(__s32)xom_sys_arg(regs, 1);

		xom_builder_A5(record_id, in_fd, get_proc(in_fd),
			    out_fd, get_proc(out_fd), ret);
		return;
	}
	case FTRUNC_EX_ftruncate: {  /* A3 = (proc(fd), length, (fd<<1)|(ret&1)) */
		long fd = (long)(__s32)xom_sys_arg(regs, 0);
		long length = xom_sys_arg(regs, 1);

		xom_builder_A3(record_id, get_proc(fd), length,
			    (long)(((__u64)(__u32)fd << 1) | ((__u64)ret & 1)));
		return;
	}
	case FCHMOD_EX_fchmod: {     /* A3 = (mode, proc(fd), fd_ret8) */
		long fd = (long)(__s32)xom_sys_arg(regs, 0);
		long mode = xom_sys_arg(regs, 1);

		xom_builder_A3(record_id, mode, get_proc(fd),
			    xom_fd_ret8(fd, ret));
		return;
	}
	case FCHOWN_EX_fchown: {     /* A4 = (user, group, fd_ret8, proc(fd)) */
		long fd = (long)(__s32)xom_sys_arg(regs, 0);
		long user = xom_sys_arg(regs, 1);
		long group = xom_sys_arg(regs, 2);

		xom_builder_A4(record_id, user, group,
			    xom_fd_ret8(fd, ret), get_proc(fd));
		return;
	}
	case MMAP_EX_mmap: {         /* A5 = (proc(fd), addr, flags32|prot, len, ret) */
		long addr  = xom_sys_arg(regs, 0);
		long len   = xom_sys_arg(regs, 1);
		long prot  = xom_sys_arg(regs, 2);
		long flags = xom_sys_arg(regs, 3);
		long fd    = (long)(__s32)xom_sys_arg(regs, 4);
		int file_backed = (fd >= 0) && !(flags & MAP_ANONYMOUS);
		int executable  = !!(prot & PROT_EXEC);

		if (!file_backed && !executable)
			return;              /* matches BPF !LOG_MMAPALL filter */
		/*
		 * Arg order is (obj, addr, flags|prot, len, ret) so the three
		 * base slots (A1..A3) hold obj/addr/flags — flags|prot is <=4B
		 * and always fits — while the two wide values (len, ret) become
		 * A4/A5 and spill to one A-body chunk. No mmap_special fallback.
		 */
		xom_builder_A5(record_id, get_proc(fd), addr,
			    xom_flags32_prot_bits(flags, prot), len, ret);
		return;
	}

	/* G4a — path/string records (S body chunks). s = user path pointer. */
	case RMDIR_EX_rmdir:
	case CHDIR_EX_chdir:
	case UNLINK_EX_unlink:       /* A1S1 = (ret, path=arg0) */
		xom_builder_A1S1(record_id, ret,
			      (const char __user *)xom_sys_arg(regs, 0));
		return;
	case INITMOD_EX_init_module: /* A1S1 = (ret, uargs=arg2) */
		xom_builder_A1S1(record_id, ret,
			      (const char __user *)xom_sys_arg(regs, 2));
		return;
	case TRUNC_EX_truncate:      /* A2S1 = (length=arg1, ret, path=arg0) */
		xom_builder_A2S1(record_id, xom_sys_arg(regs, 1), ret,
			      (const char __user *)xom_sys_arg(regs, 0));
		return;
	case UMOUNT_EX_umount:       /* A2S1 = (flags=arg1, ret, name=arg0) */
		xom_builder_A2S1(record_id, xom_sys_arg(regs, 1), ret,
			      (const char __user *)xom_sys_arg(regs, 0));
		return;
	case MKDIR_EX_mkdir:         /* A2S1 = (mode=arg1, ret, path=arg0) */
	case CHMOD_EX_chmod:         /* A2S1 = (mode=arg1, ret, filename=arg0) */
		xom_builder_A2S1(record_id, xom_sys_arg(regs, 1), ret,
			      (const char __user *)xom_sys_arg(regs, 0));
		return;
	case MKNOD_EX_mknod:         /* A2S1 = (dev=arg2, mode_ret8(mode=arg1,ret), fn=arg0) */
		xom_builder_A2S1(record_id, xom_sys_arg(regs, 2),
			      xom_mode_ret8(xom_sys_arg(regs, 1), ret),
			      (const char __user *)xom_sys_arg(regs, 0));
		return;
	case UNLINK_EX_unlinkat: {   /* A3S1 = (dirfd, proc_pl(dirfd), ret, path=arg1) */
		long dirfd = (long)(__s32)xom_sys_arg(regs, 0);

		xom_builder_A3S1(record_id, dirfd, get_proc_path_like(dirfd), ret,
			      (const char __user *)xom_sys_arg(regs, 1));
		return;
	}
	case MKDIR_EX_mkdirat: {     /* A3S1 = (dirfd, proc_pl, mode_ret32(mode=arg2,ret), path=arg1) */
		long dirfd = (long)(__s32)xom_sys_arg(regs, 0);

		xom_builder_A3S1(record_id, dirfd, get_proc_path_like(dirfd),
			      xom_mode_ret32(xom_sys_arg(regs, 2), ret),
			      (const char __user *)xom_sys_arg(regs, 1));
		return;
	}
	case CHMOD_EX_fchmodat: {    /* A4S1 = (dirfd, mode=arg2, ret, proc_pl, fn=arg1) */
		long dirfd = (long)(__s32)xom_sys_arg(regs, 0);

		xom_builder_A4S1(record_id, dirfd, xom_sys_arg(regs, 2), ret,
			      get_proc_path_like(dirfd),
			      (const char __user *)xom_sys_arg(regs, 1));
		return;
	}
	case MKNOD_EX_mknodat: {     /* A4S1 = (dirfd, dev=arg3, mode_ret8(mode=arg2,ret), proc_pl, fn=arg1) */
		long dirfd = (long)(__s32)xom_sys_arg(regs, 0);

		xom_builder_A4S1(record_id, dirfd, xom_sys_arg(regs, 3),
			      xom_mode_ret8(xom_sys_arg(regs, 2), ret),
			      get_proc_path_like(dirfd),
			      (const char __user *)xom_sys_arg(regs, 1));
		return;
	}
	case FINITMOD_EX_finit_module: { /* A4S1 = (fd, flags=arg2, ret, proc(fd), uargs=arg1) */
		long fd = (long)(__s32)xom_sys_arg(regs, 0);

		xom_builder_A4S1(record_id, fd, xom_sys_arg(regs, 2), ret,
			      get_proc(fd),
			      (const char __user *)xom_sys_arg(regs, 1));
		return;
	}
	case OPEN_EX_open:           /* A3S1 = (mode_flags32(mode=arg2,flags=arg1), ret, opened_pl(ret), fn=arg0) */
		xom_builder_A3S1(record_id,
			      xom_mode_flags32(xom_sys_arg(regs, 2), xom_sys_arg(regs, 1)),
			      ret, get_opened_object_identity_path_like(ret),
			      (const char __user *)xom_sys_arg(regs, 0));
		return;
	case OPEN_EX_creat:          /* A3S1 = (mode=arg1, ret, opened_pl(ret), path=arg0) */
		xom_builder_A3S1(record_id, xom_sys_arg(regs, 1), ret,
			      get_opened_object_identity_path_like(ret),
			      (const char __user *)xom_sys_arg(regs, 0));
		return;
	case OPEN_EX_openat: {       /* A5S1 = (mode_flags32(mode=arg3,flags=arg2), at_fd, ret, proc_pl(at_fd), opened_pl(ret), fn=arg1) */
		long at_fd = (long)(__s32)xom_sys_arg(regs, 0);

		xom_builder_A5S1(record_id,
			      xom_mode_flags32(xom_sys_arg(regs, 3), xom_sys_arg(regs, 2)),
			      at_fd, ret, get_proc_path_like(at_fd),
			      get_opened_object_identity_path_like(ret),
			      (const char __user *)xom_sys_arg(regs, 1));
		return;
	}
	case CHOWN_EX_chown:         /* A3S1 = (user=arg1, group=arg2, ret, fn=arg0) */
	case CHOWN_EX_lchown:
		xom_builder_A3S1(record_id, xom_sys_arg(regs, 1), xom_sys_arg(regs, 2),
			      ret, (const char __user *)xom_sys_arg(regs, 0));
		return;
	case CHOWN_EX_fchownat: {    /* A5S1 = (dirfd, user=arg2, group=arg3, proc_pl, flags_ret8(flags=arg4,ret), fn=arg1) */
		long dirfd = (long)(__s32)xom_sys_arg(regs, 0);

		xom_builder_A5S1(record_id, dirfd, xom_sys_arg(regs, 2),
			      xom_sys_arg(regs, 3), get_proc_path_like(dirfd),
			      xom_flags_ret8(xom_sys_arg(regs, 4), ret),
			      (const char __user *)xom_sys_arg(regs, 1));
		return;
	}
	case SYMLINK_EX_symlink:     /* A1S2 = (ret, oldname=arg0, newname=arg1) */
	case LINK_EX_link:
	case RENAME_EX_rename:
		xom_builder_A1S2(record_id, ret,
			      (const char __user *)xom_sys_arg(regs, 0),
			      (const char __user *)xom_sys_arg(regs, 1));
		return;
	case SYMLINK_EX_symlinkat: { /* A3S2 = (new_dirfd=arg1, proc_pl, ret, oldname=arg0, newname=arg2) */
		long new_dirfd = (long)(__s32)xom_sys_arg(regs, 1);

		xom_builder_A3S2(record_id, new_dirfd, get_proc_path_like(new_dirfd), ret,
			      (const char __user *)xom_sys_arg(regs, 0),
			      (const char __user *)xom_sys_arg(regs, 2));
		return;
	}
	case LINK_EX_linkat: {       /* A5S2 = (old_dirfd=arg0, new_dirfd=arg2, flags_ret32(flags=arg4,ret), proc_pl(old), proc_pl(new), oldname=arg1, newname=arg3) */
		long old_dirfd = (long)(__s32)xom_sys_arg(regs, 0);
		long new_dirfd = (long)(__s32)xom_sys_arg(regs, 2);

		xom_builder_A5S2(record_id, old_dirfd, new_dirfd,
			      xom_flags_ret32(xom_sys_arg(regs, 4), ret),
			      get_proc_path_like(old_dirfd), get_proc_path_like(new_dirfd),
			      (const char __user *)xom_sys_arg(regs, 1),
			      (const char __user *)xom_sys_arg(regs, 3));
		return;
	}
	case RENAME_EX_renameat: {   /* A5S2 = (old_dirfd=arg0, new_dirfd=arg2, ret, proc_pl(old), proc_pl(new), oldname=arg1, newname=arg3) */
		long old_dirfd = (long)(__s32)xom_sys_arg(regs, 0);
		long new_dirfd = (long)(__s32)xom_sys_arg(regs, 2);

		xom_builder_A5S2(record_id, old_dirfd, new_dirfd, ret,
			      get_proc_path_like(old_dirfd), get_proc_path_like(new_dirfd),
			      (const char __user *)xom_sys_arg(regs, 1),
			      (const char __user *)xom_sys_arg(regs, 3));
		return;
	}
	case RENAME_EX_renameat2: {  /* A5S2 = (old_dirfd, new_dirfd, flags_ret32(flags=arg4,ret), proc_pl(old), proc_pl(new), oldname=arg1, newname=arg3) */
		long old_dirfd = (long)(__s32)xom_sys_arg(regs, 0);
		long new_dirfd = (long)(__s32)xom_sys_arg(regs, 2);

		xom_builder_A5S2(record_id, old_dirfd, new_dirfd,
			      xom_flags_ret32(xom_sys_arg(regs, 4), ret),
			      get_proc_path_like(old_dirfd), get_proc_path_like(new_dirfd),
			      (const char __user *)xom_sys_arg(regs, 1),
			      (const char __user *)xom_sys_arg(regs, 3));
		return;
	}
	case MOUNT_EX_mount:         /* A2S3 = (flags=arg3, ret, dev=arg0, dir=arg1, type=arg2) */
		xom_builder_A2S3(record_id, xom_sys_arg(regs, 3), ret,
			      (const char __user *)xom_sys_arg(regs, 0),
			      (const char __user *)xom_sys_arg(regs, 1),
			      (const char __user *)xom_sys_arg(regs, 2));
		return;

	/* G4b — sockaddr (D body) records. fd = arg0. */
	case BIND_EX_bind: {         /* A2D1 = (fd, ret, addr=arg1, addrlen=arg2) */
		long fd = (long)(__s32)xom_sys_arg(regs, 0);

		xom_builder_A2D1(record_id, fd, ret,
			      (const void __user *)xom_sys_arg(regs, 1),
			      xom_sys_arg(regs, 2));
		return;
	}
	case CONNECT_EX_connect: {   /* A3D1 = (fd, ret>=0?proc(fd):fd, ret, addr=arg1, addrlen=arg2) */
		long fd = (long)(__s32)xom_sys_arg(regs, 0);
		long a2 = (ret >= 0) ? (long)get_proc(fd) : fd;

		xom_builder_A3D1(record_id, fd, a2, ret,
			      (const void __user *)xom_sys_arg(regs, 1),
			      xom_sys_arg(regs, 2));
		return;
	}
	case ACCEPT_EX_accept:
	case ACCEPT_EX_accept4: {    /* A3D1 = (fd, ret, opened(ret), addr=arg1, addrlen=rosl(addr,arg2,ret)) */
		long fd = (long)(__s32)xom_sys_arg(regs, 0);
		const void __user *addr = (const void __user *)xom_sys_arg(regs, 1);
		long addrlen = xom_read_output_sockaddr_len(addr,
			(const __u32 __user *)xom_sys_arg(regs, 2), ret);

		xom_builder_A3D1(record_id, fd, ret,
			      get_opened_object_identity(ret), addr, addrlen);
		return;
	}
	case GETPEER_EX_getpeername: { /* A2D1 = (fd, ret, addr=arg1, addrlen=rosl(addr,arg2,ret)) */
		long fd = (long)(__s32)xom_sys_arg(regs, 0);
		const void __user *addr = (const void __user *)xom_sys_arg(regs, 1);
		long addrlen = xom_read_output_sockaddr_len(addr,
			(const __u32 __user *)xom_sys_arg(regs, 2), ret);

		xom_builder_A2D1(record_id, fd, ret, addr, addrlen);
		return;
	}
	case RECVFROM_EX_recvfrom: {
		/* Single A3D1 = (fd, proc(fd), ret) + optional sockaddr D-field
		 * (empty when the caller passed a NULL src_addr). fd=arg0,
		 * addr=arg4, addrlenp=arg5. */
		long fd = (long)(__s32)xom_sys_arg(regs, 0);
		const void __user *addr = (const void __user *)xom_sys_arg(regs, 4);
		long addrlen = 0;

		if (addr)
			addrlen = xom_read_output_sockaddr_len(addr,
				(const __u32 __user *)xom_sys_arg(regs, 5), ret);

		xom_builder_A3D1(record_id, fd, get_proc(fd), ret, addr, addrlen);
		return;
	}
	case SENDTO_EX_sendto: {
		/* Single A3D1 = (fd, proc(fd), ret) + optional sockaddr D-field
		 * (empty when dest_addr is NULL). addrlen=arg5 (direct). */
		long fd = (long)(__s32)xom_sys_arg(regs, 0);
		const void __user *addr = (const void __user *)xom_sys_arg(regs, 4);
		long addrlen = addr ? xom_sys_arg(regs, 5) : 0;

		xom_builder_A3D1(record_id, fd, get_proc(fd), ret, addr, addrlen);
		return;
	}

	/* G5 — exec argv+env (C2S1SA). fentry hooks: ret is unused (0). */
	case EXECVE_EN_execve:       /* C2S1SA = (filename=arg0, argv=arg1, envp=arg2) */
		xom_emit_C1S1SA16(record_id,
				  (const char __user *)xom_sys_arg(regs, 0),
				  (const char __user *const __user *)xom_sys_arg(regs, 1),
				  (const char __user *const __user *)xom_sys_arg(regs, 2));
		return;
	case EXECVE_EN_execveat: {   /* A3C2S1SA = (flags=arg4, fd=arg0, proc_pl(fd), filename=arg1, argv=arg2, envp=arg3) */
		long fd = (long)(__s32)xom_sys_arg(regs, 0);

		xom_builder_A3C1S1SA16(record_id, xom_sys_arg(regs, 4), fd,
				    get_proc_path_like(fd),
				    (const char __user *)xom_sys_arg(regs, 1),
				    (const char __user *const __user *)xom_sys_arg(regs, 2),
				    (const char __user *const __user *)xom_sys_arg(regs, 3));
		return;
	}

	/* fork/vfork enter (fentry): A0 = pidtid only. */
	case FORK_EN_fork:
	case FORK_EN_vfork:
		xom_builder_A0(record_id);
		return;
	case CLONE_EN_clone3: {      /* A1 = clone_args->flags (user deref, flags @ off 0) */
		const struct clone_args __user *uargs =
			(const struct clone_args __user *)xom_sys_arg(regs, 0);
		__u64 clone_flags = 0;

		(void)copy_from_user_nofault(&clone_flags, &uargs->flags,
					     sizeof(clone_flags));
		xom_builder_A1(record_id, (long)clone_flags);
		return;
	}

	/* ID_EXT (dup/pipe/socketpair). A2 dup family = (oldfd=arg0, ret). */
	case DUP_EX_ID_EXT_dup:
	case DUP2_EX_ID_EXT_dup2:
	case DUP2_EX_ID_EXT_dup3:
		xom_builder_A2(record_id, (long)(__s32)xom_sys_arg(regs, 0), ret);
		return;
	case DUP_EX_ID_EXT_fcntl: {  /* fcntl(fd,cmd,arg): emit only F_DUPFD(0)/F_DUPFD_CLOEXEC(1030).
				      * cmd from task_pt_regs (ex-KF worker; now a GX syscall hook). */
		long cmd = (long)xom_sys_arg(regs, 1);
		if (cmd == 0 || cmd == 1030)
			xom_builder_A2(record_id, (long)(__s32)xom_sys_arg(regs, 0), ret);
		return;
	}
	case PIPE_EX_ID_EXT_pipe:      /* A1 = ret<0?ret : pack(pipefd[0],pipefd[1]); pipefd=arg0 */
	case PIPE_EX_ID_EXT_pipe2:
	case SOCKPAIR_EX_ID_EXT_socketpair: {  /* usockvec=arg3 */
		int fdidx = (record_id == SOCKPAIR_EX_ID_EXT_socketpair) ? 3 : 0;
		long a1;

		if ((long)ret < 0) {
			a1 = (long)ret;
		} else {
			int fds[2] = {};
			const void __user *p =
				(const void __user *)xom_sys_arg(regs, fdidx);

			if (copy_from_user_nofault(fds, p, sizeof(fds)))
				a1 = (long)ret;
			else
				a1 = xom_pack_fd_pair(fds[0], fds[1]);
		}
		xom_builder_A1(record_id, a1);
		return;
	}

	/* Kernel-function hooks (KFILE/KNET): no syscall regs. BPF forwards the
	 * already-read scalars (ino/mode/count/ret/family/port/...) in a1/a2/a3
	 * — the verifier forbids leaking a PTR_TO_BTF_ID into a scalar kfunc arg,
	 * so those tiny per-hook field reads stay in BPF; XOM owns the assembly. */
	case KFILE_EX_filp_open:            /* (flags, mode) */
	case KFILE_EX_vfs_create:           /* (ino, mode) */
	case KFILE_EX_vfs_mkdir:            /* (ino, mode) */
	case KNET_EX_kernel_bind:           /* (family, port) */
	case KNET_EX_kernel_connect:        /* (family, port) */
	case KNET_EX_kernel_sendmsg:        /* (family, size) */
		xom_builder_A2(record_id, (long)a1, (long)a2);
		return;
	case KFILE_EX___kernel_read:        /* (ino, count, ret) */
	case KFILE_EX___kernel_write:       /* (ino, count, ret) */
	case KFILE_EX_pagecache_write:      /* (ino, count, ret) */
	case KFILE_EX_dio_write:            /* (ino, count, ret) */
	case KNET_EX_sock_create_kern:      /* (family, type, protocol) */
		xom_builder_A3(record_id, (long)a1, (long)a2, (long)a3);
		return;
	case KFILE_EX_vfs_rmdir:            /* (ino) */
	case KFILE_EX_vfs_unlink:           /* (ino) */
		xom_builder_A1(record_id, (long)a1);
		return;

	default:
		return;                 /* un-ported: drop silently */
	}
}

/* -------------------------------------------------------------------------- */
/* XOM entry discipline (shared by every per-hook trampoline / vfp shim).        */
/*                                                                            */
/* cli/sti bracket the whole record (raw cli/sti, not local_irq_disable, whose   */
/* tracing/lockdep code is unsafe to execute from an X-only page), so a record —  */
/* even a multi-chunk one — is a single interrupt-free region and the crossing    */
/* stub carries no interrupt discipline of its own.                              */
/* -------------------------------------------------------------------------- */
/* cli MUST be the FIRST instruction (offset 0x0).  Naked — like xom_emitter and
 * xom_vmfunc — so NO frame-pointer prologue sits ahead of cli: a
 * CONFIG_FRAME_POINTER build otherwise emits `push %rbp; mov %rsp,%rbp` first,
 * pushing cli to offset 0x4.  This is the logical optimization the in-module
 * merge enables: the trigger (a per-hook trampoline or vfp shim) enters the
 * interrupt-free log-gen critical region with cli at 0x0, and the
 * whole region — arg read (task_pt_regs), assembly, crossing — is one atomic,
 * prologue-free unit.  push/pop %rbp here ONLY preserves the SysV 16B stack
 * alignment across the xom_dispatcher call; args pass straight through in
 * rdi/rsi/rdx/rcx.  (Mirrors xom_emitter's naked `call ...; ret`.) */
/* There is no separate cli/dispatch/sti entry wrapper: each per-hook naked
 * trampoline does cli, calls xom_dispatcher and does sti itself.  The trampoline
 * is the XOM entry -- one unit, no wrapper, no exported or kfunc symbol. */

/* ==========================================================================
 * Module registration (the crossing stub xom_vmfunc is defined earlier,
 * first in the .vmfunc_critical section).
 * ========================================================================== */

/* ----------------------------------------------------------------------------
 * Self-contained bring-up: EPT setup (VMCALL 101) + protection (VMCALL 102)
 * + symbol hiding — all from the generator's OWN compile-time
 * references (&xom_vmfunc, &xom_emitter), so NO XOM symbol is ever resolved
 * by name by any party.
 * ------------------------------------------------------------------------- */
static bool teardown_on_exit;
module_param(teardown_on_exit, bool, 0644);
MODULE_PARM_DESC(teardown_on_exit,
		 "Development-only: issue VMCALL 104 teardown when the module is removed");

/* VMCALL 101 (VMCALL_SET_EPT): host builds EPT[0] mini-PT + per-vCPU EPT[1]
 * + the per-vCPU counter/ingress pages, given the crossing stub GVA + GPA. */
/* ── self-copy (moduleless survival groundwork) ─────────────────────────────
 * When self_copy=1, vmlog_self_copy() copies the whole .vmfunc_critical region to
 * a persistent module_alloc block and sets xom_copy_base; from then on every
 * .vmfunc_critical address (crossing stub, xom_emitter, per-fn trampolines, region
 * extent) is routed through xom_map() so the hooks, EPT[1] stub and
 * self-protection all point at the COPY, not the module's own text.  The
 * region is copy-safe because it has zero rip-relative (PC32) relocations — the
 * page-walk's physical_mask/page_offset_base loads were converted to movabs
 * (absolute), so a plain block memcpy needs no relocation fixup. */
/* PC-relative fixup table, filled AFTER the link by objcopy --update-section.
 *
 * vmlog_self_copy() is a block memcpy, so any rip-relative operand inside
 * .vmfunc_critical still carries the displacement it was linked with and, once
 * the region moves, aims that many bytes off target.  For a long time the region
 * happened to contain none (the page-walk's absolute loads were the only risk,
 * and they were converted to movabs) so the copy needed no fixup at all.  Linux
 * 6.9 ended that: CONFIG_USE_X86_SEG_SUPPORT makes `current` expand to a
 * __seg_gs access, which gcc emits as `mov %gs:disp(%rip)`, and 27 of those
 * appeared at once.  The first hooked syscall then read a per-CPU slot that was
 * `delta` bytes away from current_task and dereferenced the garbage.
 *
 * Rather than banning rip-relative operands -- a rule the kernel headers can
 * break again at any release -- record WHERE they are and fix them up after the
 * copy.  Build side extracts the R_X86_64_PC32 offsets from .rela.vmfunc_critical
 * (which the module loader consumes and does not keep, hence build time) and
 * objcopy writes them into this array in the already-linked .ko, so extraction
 * and use are the same binary and cannot drift.  0 terminates: a relocation
 * offset points at a displacement field, which always has at least an opcode
 * byte in front of it, so offset 0 never occurs.
 *
 * __initconst: needed only while copying, freed with the rest of .init.
 *
 * No range check accompanies this.  The displacement is s32 (+-2GB) and
 * module_alloc allocates strictly inside MODULES_VADDR..MODULES_END, 1.48GB on
 * x86-64, so source and destination are always closer than the field can hold.
 * That is the same mcmodel=kernel assumption the kernel makes for its own calls. */
#define XOM_PCREL_MAX 256
/* Own section so objcopy can address it; `used` keeps it despite being all
 * zeroes at link time.  Not __initconst -- that macro carries its own section
 * attribute and the two conflict.  The table is 1 KB and lives in the module for
 * its lifetime; it names offsets, not addresses, so it discloses nothing about
 * where the copy landed. */
static const u32 xom_pcrel[XOM_PCREL_MAX]
	__attribute__((section(".xom_pcrel"), used, aligned(4))) = { 0 };

static void *xom_copy_base;         /* persistent copy base (NULL = use in-module region) */
static unsigned long xom_orig_base; /* page-aligned region base (&vfd_xom_start, copy source base) */
static unsigned long xom_region_size;

/* The three messages that print the crossing stub's address are a verification
 * oracle: the test harness needs the address of the host-patched copy, which
 * the guest cannot read, to aim its probes at the real stub rather than at the
 * inert original.  They serve no other purpose and can be removed; a deployment
 * that relies on the stub's location being unknown must remove them. */
#define VMLOG_ORACLE " [verification oracle, removable]"
/* Phase 3: the crossing-stub pocket's final GVA in the copy.  self_copy sets it
 * (either the un-moved location when stub_rand=0, or a random tail offset when 1);
 * VMCALL 101 and the emitter rebind both target this, decoupling the stub's
 * address from the region base (&xom_vmfunc no longer doubles as it). */
static unsigned long xom_stub_copy;
/* Pocket byte length = next-symbol(0x120) − &xom_vmfunc(0x10) at the measured
 * build; the memset that 0xCCs the origin must not spill into the next function. */
#define XOM_POCKET_SIZE 0x110
/* Slack pages appended to the copy purely to widen the pocket's random-placement
 * range (the compiled region has no other pocket-sized hole — measured).  One
 * page takes 3-try detection from ~0.44% to ~0.06%. */
#define XOM_SLACK_PAGES 1
/* Draws allowed for a placement that does not straddle a page (see self_copy). */
#define XOM_POCKET_DRAWS 32
static bool stub_rand = true;
module_param(stub_rand, bool, 0444);
MODULE_PARM_DESC(stub_rand,
	"1 = place the crossing-stub pocket at a random offset in region tail slack "
	"(A/B kill switch: 0 keeps it at its compiled location)");

static inline unsigned long xom_map(void *orig)
{
	if (!xom_copy_base)
		return (unsigned long)orig;
	return (unsigned long)xom_copy_base + ((unsigned long)orig - xom_orig_base);
}

static long __init vmlog_vmcall_setup_ept(unsigned long stub_gva, unsigned long stub_gpa)
{
	long ret;

	asm volatile("mov $101, %%rax\n\t"
		     "mov %1, %%rbx\n\t"
		     "mov %2, %%rcx\n\t"
		     "vmcall\n\t"
		     "mov %%rax, %0\n\t"
		     : "=r"(ret)
		     : "r"(stub_gva), "r"(stub_gpa)
		     : "rax", "rbx", "rcx", "memory");
	return ret;
}

/* NOTE: the VMCALL 104 EPT teardown lives in the separate clean_vmlog module now
 * (decoupled late phase); vmlog.ko's __exit is a plain hooks-off/WP-off unload. */

/* Build EPT[1] for the crossing stub, using the generator's OWN &xom_vmfunc
 * (no kallsyms). */
static int __init vmlog_setup_ept(void)
{
	/* Phase 3: the pocket may have been relocated, so its GVA is xom_stub_copy
	 * (set by self_copy).  Fall back to the identity map for the in-place variant
	 * (self_copy=0), where the stub stays at its compiled location. */
	unsigned long stub_gva = xom_stub_copy ? xom_stub_copy
	                                       : xom_map((void *)&xom_vmfunc);
	struct page *stub_page;
	unsigned long stub_gpa;
	long ret;

	stub_page = vmalloc_to_page((void *)stub_gva);
	if (!stub_page) {
		pr_err("vmlog: vmalloc_to_page failed for stub GVA 0x%lx\n",
		       stub_gva);
		return -EFAULT;
	}
	stub_gpa = page_to_pfn(stub_page) << PAGE_SHIFT;

	ret = vmlog_vmcall_setup_ept(stub_gva, stub_gpa);
	if (ret) {
		pr_err("vmlog: VMCALL 101 (setup_ept) failed: %ld\n", ret);
		return (int)ret;
	}
	pr_info("vmlog: EPT[1] active (stub gva=0x%lx gpa=0x%lx)" VMLOG_ORACLE "\n",
		stub_gva, stub_gpa);

	return 0;
}

/* ==========================================================================
 * Hook coverage mode (hook_mode=).
 *
 * Two configurations only:
 *   all  (DEFAULT) every syscall (86) + every kernel-internal function
 *        (13: vfs_/filp/__kernel_/sock_ + the two write-convergence points)
 *        = 99 hooks.  The coverage measured here.
 *   sys  the 86 syscall hooks only, NO kernel-internal functions.  This is the
 *        set eAudit covers (eAudit hooks only syscall tracepoints), so it is the
 *        fair baseline for eAudit-vs-VMLog overhead comparison.  eAudit runs with
 *        ID_NOT_FD on, where its per-record object id (fdtoid) equals VMLog's
 *        get_proc(fd), so the two systems' syscall records match 1:1 and no
 *        record-count reduction is needed — sys(86) vs eAudit(86) is already
 *        like-for-like.
 *
 * There used to be a third class here, EXT, holding the seven fd-aliasing
 * syscalls (pipe, pipe2, socketpair, dup, dup2, dup3, fcntl) so that they could
 * be switched off for a "fair" comparison.  It is gone: eAudit hooks all seven
 * (enter+exit each, eauditk.c), so disabling them would not have equalised the
 * two systems — it would have removed work from VMLog that eAudit still does,
 * biasing the measurement in VMLog's favour.  Both modes had it enabled anyway,
 * so the class was inert; the seven are plain SYS hooks now.
 * Selection is at REGISTER time: an unselected hook is never
 * register_ftrace_direct'd, so it carries no trampoline and zero overhead.
 * ========================================================================== */
enum vmlog_mode { VMLOG_MODE_ALL = 0, VMLOG_MODE_SYS };
enum vmlog_cls  { VMLOG_CLS_SYS = 0, VMLOG_CLS_KERN };

static char *hook_mode = "all";
module_param(hook_mode, charp, 0444);
MODULE_PARM_DESC(hook_mode, "hook coverage: all (default, 86 sys + 13 kern) | sys (86 sys only, eAudit baseline)");

static enum vmlog_mode vmlog_mode = VMLOG_MODE_ALL;

static int vmlog_parse_mode(void)
{
	if (!strcmp(hook_mode, "all"))      vmlog_mode = VMLOG_MODE_ALL;
	else if (!strcmp(hook_mode, "sys")) vmlog_mode = VMLOG_MODE_SYS;
	else { pr_err("vmlog: bad hook_mode '%s' (want all|sys)\n", hook_mode); return -EINVAL; }
	return 0;
}

/* which coverage classes the selected mode arms.  sys = the 86 syscall hooks
 * (SYS + EXT), no kernel-internal functions; all = every class. */
static bool vmlog_cls_enabled(enum vmlog_cls c)
{
	if (vmlog_mode == VMLOG_MODE_SYS)
		return c != VMLOG_CLS_KERN;
	return true;   /* VMLOG_MODE_ALL */
}

/* ==========================================================================
 * Direct-call trampoline layer (direct_hook=1) — the fully-protected path.
 *
 * register_ftrace_direct binds each hooked fentry site DIRECTLY to our XOM
 * trampoline: no shared kernel fprobe_handler in the path, so the whole
 * hook->record chain (fentry 5B -> our trampoline -> xom_dispatcher -> crossing)
 * is our own code and can be entirely EPT-WP'd, closing the shared-dispatch gap
 * under the whole-kernel-untrusted threat model. Trampolines follow the
 * validated ftrace-direct ABI (samples/ftrace/ftrace-direct-multi.c): frame +
 * CALL_DEPTH_ACCOUNT (retbleed) + arg preservation + ASM_RET (return thunk).
 * Exit hooks WRAP the body (call it, capture rax) with a fixed 16B-aligned frame
 * so the record worker gets a correctly aligned rsp.  The workers do
 * cli + xom_dispatcher + sti in the XOM region; the record id is a compile-time
 * constant baked into each per-function worker (no ip->rid data table).
 * ALL 99 hooks are on this path: 86 syscall functions (ret only; the XOM reads
 * syscall args from task_pt_regs) + 13 KFILE/KNET kernel-internal (saved-arg
 * trampolines that carry the entry struct/scalar args to the exit worker).
 * ========================================================================== */
static bool direct_hook;
module_param(direct_hook, bool, 0444);
MODULE_PARM_DESC(direct_hook,
	"1 = register_ftrace_direct XOM trampolines (fully-protected chain); default 0");

/* Per-function XOM trampolines (direct_hook=1) — the fully-protected path.
 * Same shape as BPF (one trampoline per hook) but OUR trampoline + worker live
 * in OUR execute-only, symbol-less XOM region.  The record id is a COMPILE-TIME
 * CONSTANT inside each per-function worker (baked by GCC) — no ip->rid data
 * table to tamper with.  The naked trampoline is BASIC asm (so CALL_DEPTH_ACCOUNT
 * works) and just `call`s its worker by name.  Exit hooks WRAP the body (call it,
 * capture rax) with a fixed 16B-aligned frame.  86 syscall functions here; the
 * 13 KFILE/KNET kernel-internal saved-arg trampolines are defined further below. */

/* No separate worker layer: the per-hook work (cli; xom_dispatcher(rid); sti)
 * is folded directly into the naked trampolines below.  The rid enum value
 * reaches the naked asm as an ABSOLUTE immediate via a .set assembler symbol
 * (XR_<nm>_en / XR_<nm>_ex), emitted by the xom_rid_defs helper from the C enum —
 * no C worker, no relocation (self-copy safe).  (KF hooks keep a C helper below:
 * they do struct-field extraction that cannot be hand-asm.)  What is NOT folded:
 * the dispatcher itself stays one shared C function (see its definition above) —
 * folding its ~99-way switch into every trampoline would exceed the XOM page
 * budget; only the trivial cli/call/sti wrapper is small enough to fold in. */
#define XRID_EN(nm, sym, en)      asm volatile(".set XR_" #nm "_en, %c0" :: "i"((int)(en)));
#define XRID_EX(nm, sym, ex)      asm volatile(".set XR_" #nm "_ex, %c0" :: "i"((int)(ex)));
#define XRID_EE(nm, sym, en, ex)  XRID_EN(nm, sym, en) XRID_EX(nm, sym, ex)

/* CALL_DEPTH_ACCOUNT (retbleed call-depth tracking) exists only on >= 6.2; on 6.1
 * On 6.1 the macro is undefined.  With no call-depth tracking there the trampoline
 * needs no accounting prologue, so fall back to empty when the kernel headers did
 * not provide it (>= 6.6 keeps the kernel's own definition unchanged). */
#ifndef CALL_DEPTH_ACCOUNT
#define CALL_DEPTH_ACCOUNT ""
#endif

/* Bare `ret` for the XOM trampolines.  ASM_RET is `jmp __x86_return_thunk` on
 * RETHUNK kernels (Debian 6.1 / Ubuntu 6.8) — a pc-relative external branch that
 * vmlog_self_copy's fixup-free block memcpy CANNOT relocate: after the copy the
 * offset misaims into the call-thunk padding (0xcc) and the trampoline wild-jumps
 * -> int3 panic.  The XOM is execute-only + host-patched and already returns via a
 * naked `ret` elsewhere (crossing stub, xom_emitter), so use a bare ret here too and
 * keep the region's zero-pc-relative-reloc (copy-safe) invariant on every kernel.
 * On non-RETHUNK builds ASM_RET was already a bare ret, so behavior is unchanged. */
#define XOM_RET "ret\n\t"

/* Stack-forge defense: each trampoline reaches the hooked function's body via a
 * DIRECT branch (jmp/call rel32) whose displacement is baked by xom_bind_fbody()
 * — NOT the on-stack [rbp+8] the caller supplies.  The macros ship the branch as
 * an opcode (0xE9 jmp / 0xE8 call) followed by a 4-byte rel32 PLACEHOLDER
 * (XOM_FBODY_SENTINEL).  xom_bind_fbody() runs in the self-copy RW window (before
 * the region is sealed XOM), scans each trampoline for the placeholder (preceded
 * by its 0xE8/0xE9 opcode) and rewrites it to reach `ip + fentry_size` (the real
 * fentry continuation) RELATIVE TO THE COPY's instruction address.  Result: an
 * attacker who calls a trampoline directly can no longer substitute a fake body
 * (EX/EE/KF) or skip it (EN); a record is emitted only alongside a genuine run of
 * the hooked function.
 *
 * Why a direct branch (not the former movabs + `jmp/call *%r11`): a direct rel32
 * is NOT an indirect branch, so it is exempt from CET-IBT (no endbr64 landing pad
 * is needed at the mid-function continuation) and it is 8 bytes smaller.  Copy-
 * safety still holds: intra-region branches keep their rel32 verbatim under the
 * block memcpy (instruction and target move together); this body branch targets
 * OUTSIDE the region, so its displacement is location-dependent and MUST be
 * (re)derived for the copy — which is exactly xom_bind_fbody()'s job.  The region
 * still has ZERO compile-time (loader) pc-relative relocations; this one branch is
 * a bind-time computed displacement, resolved once against the final copy.
 *   _HEX is the bare 32-bit literal emitted as the rel32 placeholder; the C
 *   scanner matches the same little-endian 32-bit value.
 *   (HEX is also defined earlier, ahead of xom_emitter; identical value, guarded.) */
#ifndef XOM_FBODY_SENTINEL_HEX
#define XOM_FBODY_SENTINEL_HEX 0xB0D1B0D1
#endif
#define XOM_FBODY_SENTINEL     0xB0D1B0D1U
#define XOM_FENTRY_SIZE       5    /* x86 fentry call site (== MCOUNT_INSN_SIZE) */
#define XOM_TR_SCAN        256  /* per-trampoline sentinel-scan cap (> any trampoline) */

/* naked trampolines (basic asm) in .vmfunc_critical — worker folded in.
 *   entry: frame; cli; save args; rid=XR_<nm>_en, a1..a3=0; call xom_dispatcher;
 *          restore args; sti; then TAIL-JUMP (direct rel32) to the baked fentry
 *          continuation.
 *   The old `leave; ret` returned to the on-stack [rbp+8] (caller-supplied) — a
 *   direct-call attacker got a record with NO body run.  Now we discard that
 *   slot (addq $8) and jmp rel32 to the baked continuation, so the real body
 *   always runs (on the caller's frame, as fentry-continue did) and returns to
 *   the caller.  Legit path is identical: baked target == old [rbp+8] == ip+fentry. */
#define XOM_TR_EN(nm) \
	static __attribute__((naked, no_instrument_function, \
			      section(".vmfunc_critical"))) void xom_trampoline_##nm(void) { \
		asm(ASM_ENDBR "pushq %rbp\n\t movq %rsp,%rbp\n\t" CALL_DEPTH_ACCOUNT \
		"cli\n\t" \
		"pushq %rdi\n\t pushq %rsi\n\t pushq %rdx\n\t pushq %rcx\n\t pushq %r8\n\t pushq %r9\n\t" \
		"movq %rdi, %r8\n\t"    /* r8 = body's pt_regs ptr (5th arg); rdi still original */ \
		"movl $XR_" #nm "_en, %edi\n\t xorl %esi,%esi\n\t xorl %edx,%edx\n\t xorl %ecx,%ecx\n\t" \
		"call xom_dispatcher\n\t" \
		"popq %r9\n\t popq %r8\n\t popq %rcx\n\t popq %rdx\n\t popq %rsi\n\t popq %rdi\n\t" \
		"sti\n\t" \
		"leave\n\t" \
		"addq $8, %rsp\n\t"    /* discard caller-supplied [rbp+8] fbody continuation */ \
		/* direct jmp rel32 to the baked fentry continuation (xom_bind_fbody patches \
		 * the rel32 placeholder). 0xE9 = jmp rel32. */ \
		".byte 0xE9\n\t .long " __stringify(XOM_FBODY_SENTINEL_HEX) "\n\t"); } \
	STACK_FRAME_NON_STANDARD(xom_trampoline_##nm)
/*   exit: frame; call rel32 baked fbody (cli OFF — the fn body may sleep); save
 *         rax; cli; a1=ret, rid=XR_<nm>_ex, a2=a3=0; call xom_dispatcher; sti;
 *         restore rax; ret. */
#define XOM_TR_EX(nm) \
	static __attribute__((naked, no_instrument_function, \
			      section(".vmfunc_critical"))) void xom_trampoline_##nm(void) { \
		asm(ASM_ENDBR "pushq %rbp\n\t movq %rsp,%rbp\n\t" CALL_DEPTH_ACCOUNT \
		"subq $16, %rsp\n\t"                                        /* [8]=pt_regs ptr, [0]=ret */ \
		"movq %rdi, 8(%rsp)\n\t"                                    /* save body's pt_regs ptr (rdi) at entry */ \
		/* direct call rel32 to the baked fentry continuation (xom_bind_fbody patches). */ \
		".byte 0xE8\n\t .long " __stringify(XOM_FBODY_SENTINEL_HEX) "\n\t" \
		"movq %rax, 0(%rsp)\n\t" \
		"cli\n\t" \
		"movq %rax, %rsi\n\t movl $XR_" #nm "_ex, %edi\n\t xorl %edx,%edx\n\t xorl %ecx,%ecx\n\t" \
		"movq 8(%rsp), %r8\n\t"                                     /* r8 = saved pt_regs ptr (5th arg) */ \
		"call xom_dispatcher\n\t" \
		"sti\n\t" \
		"movq 0(%rsp), %rax\n\t addq $16, %rsp\n\t" \
		"movq %rbp,%rsp\n\t popq %rbp\n\t addq $8, %rsp\n\t" XOM_RET); } \
	STACK_FRAME_NON_STANDARD(xom_trampoline_##nm)
/*   entry+exit: entry dispatch (cli window, args preserved) → body (cli OFF) →
 *   exit dispatch (cli window). Two separate interrupt-free records, body between. */
#define XOM_TR_EE(nm) \
	static __attribute__((naked, no_instrument_function, \
			      section(".vmfunc_critical"))) void xom_trampoline_##nm(void) { \
		asm(ASM_ENDBR "pushq %rbp\n\t movq %rsp,%rbp\n\t" CALL_DEPTH_ACCOUNT \
		"subq $16, %rsp\n\t"                                        /* [8]=pt_regs ptr, [0]=ret */ \
		"movq %rdi, 8(%rsp)\n\t"                                    /* save body's pt_regs ptr (rdi) at entry */ \
		"cli\n\t" \
		"pushq %rdi\n\t pushq %rsi\n\t pushq %rdx\n\t pushq %rcx\n\t pushq %r8\n\t pushq %r9\n\t" \
		"movq %rdi, %r8\n\t"                                        /* r8 = pt_regs ptr (enter dispatch) */ \
		"movl $XR_" #nm "_en, %edi\n\t xorl %esi,%esi\n\t xorl %edx,%edx\n\t xorl %ecx,%ecx\n\t" \
		"call xom_dispatcher\n\t" \
		"popq %r9\n\t popq %r8\n\t popq %rcx\n\t popq %rdx\n\t popq %rsi\n\t popq %rdi\n\t" \
		"sti\n\t" \
		/* direct call rel32 to the baked fentry continuation (xom_bind_fbody patches). */ \
		".byte 0xE8\n\t .long " __stringify(XOM_FBODY_SENTINEL_HEX) "\n\t" \
		"movq %rax, 0(%rsp)\n\t" \
		"cli\n\t" \
		"movq %rax, %rsi\n\t movl $XR_" #nm "_ex, %edi\n\t xorl %edx,%edx\n\t xorl %ecx,%ecx\n\t" \
		"movq 8(%rsp), %r8\n\t"                                     /* r8 = saved pt_regs ptr (exit dispatch) */ \
		"call xom_dispatcher\n\t" \
		"sti\n\t" \
		"movq 0(%rsp), %rax\n\t addq $16, %rsp\n\t" \
		"movq %rbp,%rsp\n\t popq %rbp\n\t addq $8, %rsp\n\t" XOM_RET); } \
	STACK_FRAME_NON_STANDARD(xom_trampoline_##nm)

/* per-kind generators: trampoline only (worker folded in; rid via .set symbol). */
#define XOM_GEN_EN(nm, sym, en)      XOM_TR_EN(nm);
#define XOM_GEN_EX(nm, sym, ex)      XOM_TR_EX(nm);
#define XOM_GEN_EE(nm, sym, en, ex)  XOM_TR_EE(nm);

/* ── The 86 syscall hooks (name, symbol, rid[s]) — incl. fcntl (GX) ──────── */
#define VMLOG_SYS_HOOKS(EN, EX, EE) \
	EE(fork,        "__do_sys_fork",             FORK_EN_fork,   FORK_EX_fork) \
	EE(vfork,       "__do_sys_vfork",            FORK_EN_vfork,  FORK_EX_vfork) \
	EE(clone,       "__x64_sys_clone",           CLONE_EN_clone, CLONE_EX_clone) \
	EE(clone3,      "__x64_sys_clone3",          CLONE_EN_clone3,CLONE_EX_clone3) \
	EE(kill,        "__x64_sys_kill",            KILL_EN_kill,   KILL_EX_kill) \
	EE(tkill,       "__x64_sys_tkill",           KILL_EN_tkill,  KILL_EX_tkill) \
	EE(tgkill,      "__x64_sys_tgkill",          KILL_EN_tgkill, KILL_EX_tgkill) \
	EE(ptrace,      "__x64_sys_ptrace",          PTRACE_EN_ptrace, PTRACE_EX_ptrace) \
	EE(execve,      "__x64_sys_execve",          EXECVE_EN_execve, EXECVE_EX_execve) \
	EE(execveat,    "__x64_sys_execveat",        EXECVE_EN_execveat, EXECVE_EX_execveat) \
	EN(close,       "__x64_sys_close",           CLOSE_EN_close) \
	EN(exit,        "__x64_sys_exit",            EXIT_EN_exit) \
	EN(exit_group,  "__x64_sys_exit_group",      EXITGRP_EN_exit_group) \
	EX(ftruncate,   "__x64_sys_ftruncate",       FTRUNC_EX_ftruncate) \
	EX(read,        "__x64_sys_read",            READ_EX_read) \
	EX(readv,       "__x64_sys_readv",           READ_EX_readv) \
	EX(recvmsg,     "__x64_sys_recvmsg",         READ_EX_recvmsg) \
	EX(recvmmsg,    "__x64_sys_recvmmsg",        READ_EX_recvmmsg) \
	EX(pread64,     "__x64_sys_pread64",         READ_EX_pread64) \
	EX(preadv,      "__x64_sys_preadv",          READ_EX_preadv) \
	EX(preadv2,     "__x64_sys_preadv2",         READ_EX_preadv2) \
	EX(write,       "__x64_sys_write",           WRITE_EX_write) \
	EX(writev,      "__x64_sys_writev",          WRITE_EX_writev) \
	EX(pwrite64,    "__x64_sys_pwrite64",        WRITE_EX_pwrite64) \
	EX(pwritev,     "__x64_sys_pwritev",         WRITE_EX_pwritev) \
	EX(pwritev2,    "__x64_sys_pwritev2",        WRITE_EX_pwritev2) \
	EX(sendmsg,     "__x64_sys_sendmsg",         WRITE_EX_sendmsg) \
	EX(sendmmsg,    "__x64_sys_sendmmsg",        WRITE_EX_sendmmsg) \
	EX(vmsplice,    "__x64_sys_vmsplice",        VMSPLICE_EX_vmsplice) \
	EX(fchmod,      "__x64_sys_fchmod",          FCHMOD_EX_fchmod) \
	EX(fchdir,      "__x64_sys_fchdir",          FCHDIR_EX_fchdir) \
	EX(mprotect,    "__x64_sys_mprotect",        MPROTECT_EX_mprotect) \
	EX(sendfile64,  "__x64_sys_sendfile64",      XFER_EX_sendfile64) \
	EX(copy_file_range, "__x64_sys_copy_file_range", XFER_EX_copy_file_range) \
	EX(splice,      "__x64_sys_splice",          XFER_EX_splice) \
	EX(tee,         "__x64_sys_tee",             XFER_EX_tee) \
	EX(fchown,      "__x64_sys_fchown",          FCHOWN_EX_fchown) \
	EX(setuid,      "__x64_sys_setuid",          SETUID_EX_setuid) \
	EX(setreuid,    "__x64_sys_setreuid",        SETUID_EX_setreuid) \
	EX(setresuid,   "__x64_sys_setresuid",       SETUID_EX_setresuid) \
	EX(setgid,      "__x64_sys_setgid",          SETGID_EX_setgid) \
	EX(setregid,    "__x64_sys_setregid",        SETGID_EX_setregid) \
	EX(setresgid,   "__x64_sys_setresgid",       SETGID_EX_setresgid) \
	EX(mmap,        "__x64_sys_mmap",            MMAP_EX_mmap) \
	EX(init_module, "__x64_sys_init_module",     INITMOD_EX_init_module) \
	EX(rmdir,       "__x64_sys_rmdir",           RMDIR_EX_rmdir) \
	EX(chdir,       "__x64_sys_chdir",           CHDIR_EX_chdir) \
	EX(truncate,    "__x64_sys_truncate",        TRUNC_EX_truncate) \
	EX(umount,      "__x64_sys_umount",          UMOUNT_EX_umount) \
	EX(unlink,      "__x64_sys_unlink",          UNLINK_EX_unlink) \
	EX(unlinkat,    "__x64_sys_unlinkat",        UNLINK_EX_unlinkat) \
	EX(mkdir,       "__x64_sys_mkdir",           MKDIR_EX_mkdir) \
	EX(mkdirat,     "__x64_sys_mkdirat",         MKDIR_EX_mkdirat) \
	EX(finit_module,"__x64_sys_finit_module",    FINITMOD_EX_finit_module) \
	EX(chmod,       "__x64_sys_chmod",           CHMOD_EX_chmod) \
	EX(fchmodat,    "__x64_sys_fchmodat",        CHMOD_EX_fchmodat) \
	EX(mknod,       "__x64_sys_mknod",           MKNOD_EX_mknod) \
	EX(mknodat,     "__x64_sys_mknodat",         MKNOD_EX_mknodat) \
	EX(open,        "__x64_sys_open",            OPEN_EX_open) \
	EX(openat,      "__x64_sys_openat",          OPEN_EX_openat) \
	EX(creat,       "__x64_sys_creat",           OPEN_EX_creat) \
	EX(chown,       "__x64_sys_chown",           CHOWN_EX_chown) \
	EX(lchown,      "__x64_sys_lchown",          CHOWN_EX_lchown) \
	EX(fchownat,    "__x64_sys_fchownat",        CHOWN_EX_fchownat) \
	EX(symlink,     "__x64_sys_symlink",         SYMLINK_EX_symlink) \
	EX(symlinkat,   "__x64_sys_symlinkat",       SYMLINK_EX_symlinkat) \
	EX(link,        "__x64_sys_link",            LINK_EX_link) \
	EX(linkat,      "__x64_sys_linkat",          LINK_EX_linkat) \
	EX(rename,      "__x64_sys_rename",          RENAME_EX_rename) \
	EX(renameat,    "__x64_sys_renameat",        RENAME_EX_renameat) \
	EX(renameat2,   "__x64_sys_renameat2",       RENAME_EX_renameat2) \
	EX(mount,       "__x64_sys_mount",           MOUNT_EX_mount) \
	EX(bind,        "__x64_sys_bind",            BIND_EX_bind) \
	EX(sendto,      "__x64_sys_sendto",          SENDTO_EX_sendto) \
	EX(accept,      "__x64_sys_accept",          ACCEPT_EX_accept) \
	EX(accept4,     "__x64_sys_accept4",         ACCEPT_EX_accept4) \
	EX(connect,     "__x64_sys_connect",         CONNECT_EX_connect) \
	EX(getpeername, "__x64_sys_getpeername",     GETPEER_EX_getpeername) \
	EX(recvfrom,    "__x64_sys_recvfrom",        RECVFROM_EX_recvfrom) \
	EX(pipe,        "__x64_sys_pipe",            PIPE_EX_ID_EXT_pipe) \
	EX(pipe2,       "__x64_sys_pipe2",           PIPE_EX_ID_EXT_pipe2) \
	EX(socketpair,  "__x64_sys_socketpair",      SOCKPAIR_EX_ID_EXT_socketpair) \
	EX(dup,         "__x64_sys_dup",             DUP_EX_ID_EXT_dup) \
	EX(dup2,        "__x64_sys_dup2",            DUP2_EX_ID_EXT_dup2) \
	EX(dup3,        "__x64_sys_dup3",            DUP2_EX_ID_EXT_dup3) \
	EX(fcntl,       "__x64_sys_fcntl",           DUP_EX_ID_EXT_fcntl)

/* Emit .set XR_<nm>_en / XR_<nm>_ex assembler symbols (= the C enum rid values) so
 * the folded naked trampolines below load rid as an absolute immediate.  This
 * __used helper never runs; the .set directives take effect at assembly time and
 * MUST precede the trampoline instantiation (source order kept by -fno-toplevel-
 * reorder on >= 6.2; GAS also resolves absolute .set symbols across passes). */
static void __used xom_rid_defs(void)
{
	VMLOG_SYS_HOOKS(XRID_EN, XRID_EX, XRID_EE)
}

/* instantiate all 86 trampolines (worker folded in; fcntl = GX syscall hook, ex-KF) */
VMLOG_SYS_HOOKS(XOM_GEN_EN, XOM_GEN_EX, XOM_GEN_EE)

/* ── KFILE/KNET kernel-internal hooks (13) — saved-arg per-fn trampolines ── */
/* These exit hooks need the ENTRY-time args (struct fields / cmd), which the
 * body clobbers.  The trampoline saves di/si/dx/cx/r8 into a fixed 16B-aligned
 * frame, wraps the body, then hands &saved_args + ret to a per-function worker
 * that extracts what it needs (dir->i_ino, mode, family, port, cmd) and emits. */
struct xom_kf_args { u64 di, si, dx, cx, r8; };

#define XOM_TR_KF(nm) \
	static __attribute__((naked, no_instrument_function, \
			      section(".vmfunc_critical"))) void xom_trampoline_##nm(void) { \
		asm(ASM_ENDBR "pushq %rbp\n\t movq %rsp,%rbp\n\t" CALL_DEPTH_ACCOUNT \
		"subq $48, %rsp\n\t" \
		"movq %rdi,0(%rsp)\n\t movq %rsi,8(%rsp)\n\t movq %rdx,16(%rsp)\n\t movq %rcx,24(%rsp)\n\t movq %r8,32(%rsp)\n\t" \
		/* direct call rel32 to the baked fentry continuation (xom_bind_fbody patches). */ \
		".byte 0xE8\n\t .long " __stringify(XOM_FBODY_SENTINEL_HEX) "\n\t" \
		"movq %rax,40(%rsp)\n\t" \
		"leaq 0(%rsp),%rdi\n\t movq %rax,%rsi\n\t call xom_kf_" #nm "\n\t" \
		"movq 40(%rsp),%rax\n\t addq $48,%rsp\n\t" \
		"movq %rbp,%rsp\n\t popq %rbp\n\t addq $8, %rsp\n\t" XOM_RET); } \
	STACK_FRAME_NON_STANDARD(xom_trampoline_##nm)

/* One interrupt-free window per record — but only if interrupts were on.
 *
 * Why conditional here and unconditional in the syscall trampolines: those 86
 * hooks sit on syscall entry, which is always reached with interrupts enabled.
 * These 13 are kernel-internal functions (vfs_create, __kernel_write_iter,
 * kernel_sendmsg, ...) reachable from callers this module does not choose, so
 * an entry with IF already clear is possible.  An unconditional `sti` would
 * then ENABLE interrupts on return inside a caller that had deliberately
 * disabled them — silently, and only for that caller.
 *
 * The saved bit is a plain C local: this macro expands in C (the KF trampoline
 * hands off to a C worker precisely because kernel-function args need
 * per-function struct extraction), so the compiler allocates and preserves it
 * across the call.  No hand-written flag spill, and nothing is pushed that the
 * naked syscall trampolines would have had to manage themselves.
 *
 * This is local_irq_save/restore in effect but not in form: `popfq` would write
 * back every flag, whereas re-issuing `sti` touches only IF.
 */
#define XOM_DISPATCH(rid, a1, a2, a3) do { \
	const int __xd_irq_on = !!(arch_local_save_flags() & X86_EFLAGS_IF); \
	if (__xd_irq_on) asm volatile("cli" ::: "memory", "cc"); \
	xom_dispatcher((rid), (a1), (a2), (a3), (__u64)task_pt_regs(current)); \
	if (__xd_irq_on) asm volatile("sti" ::: "memory", "cc"); } while (0)

/* ---- Double-record filter (kev hardening) ---------------------------------
 *
 * Some kernel hooks are also reached from a system call VMLog already records:
 * write(2) ends in generic_perform_write, unlinkat(2) in vfs_unlink, mkdir(2)
 * in vfs_mkdir.  Recording both says the same thing twice.
 *
 * The system-call number alone is not a safe test.  Code that runs inside a
 * write(2) -- a character driver's write handler -- can write a different file,
 * and a number-only filter would drop that write with the user's.  So a record
 * is skipped only when its object IS the system call's own object: the file the
 * call's fd argument names, or the final component of its path argument.
 *
 * Whatever cannot be decided (path longer than the buffer, user memory
 * unreadable, no matching call) is recorded.  The filter fails toward one extra
 * record, never toward a missing one.
 *
 * Both checks run with interrupts off: that makes the fd-table walk an RCU
 * read-side section, and vmlog_read_ustr_ opens SMAP for whole page runs and
 * must not be interrupted with AC set -- the dispatcher, its usual caller,
 * holds cli for the same reason. */
#define XOM_NS_UNLINK 0
#define XOM_NS_RMDIR  1
#define XOM_NS_MKDIR  2
#define XOM_NS_CREATE 3

/* The fd argument of the write-carrying system calls VMLog hooks, or -1.
 * tee and vmsplice are absent: they only move data between pipes. */
static __always_inline long xom_kf_write_fd(const struct pt_regs *r)
{
	switch (r->orig_ax) {
	case 1: case 18: case 20: case 296: case 328:  /* write pwrite64 writev pwritev pwritev2 */
	case 40:                                       /* sendfile64(out_fd, in_fd, ..) */
		return (long)(int)r->di;
	case 326: case 275:                            /* copy_file_range / splice (.., fd_out, ..) */
		return (long)(int)r->dx;
	}
	return -1;
}

/* The path argument of the namespace system call this hook serves, or 0. */
static __always_inline unsigned long xom_kf_ns_path(const struct pt_regs *r, int kind)
{
	switch (r->orig_ax) {
	case 87:  return kind == XOM_NS_UNLINK ? r->di : 0;                            /* unlink   */
	case 84:  return kind == XOM_NS_RMDIR  ? r->di : 0;                            /* rmdir    */
	case 263: return (kind == XOM_NS_UNLINK || kind == XOM_NS_RMDIR) ? r->si : 0;  /* unlinkat */
	case 83:  return kind == XOM_NS_MKDIR  ? r->di : 0;                            /* mkdir    */
	case 258: return kind == XOM_NS_MKDIR  ? r->si : 0;                            /* mkdirat  */
	case 133: return kind == XOM_NS_CREATE ? r->di : 0;                            /* mknod    */
	case 259: return kind == XOM_NS_CREATE ? r->si : 0;                            /* mknodat  */
	}
	return 0;
}

/* Is f the file this task's current write system call is writing? */
static noinline __xom bool xom_kf_is_syscall_write(struct file *f)
{
	long fd = xom_kf_write_fd(task_pt_regs(current));
	struct files_struct *fs = current->files;
	struct fdtable *fdt;
	struct file *cur = NULL;
	unsigned long fl;

	if (fd < 0 || !f || !fs)
		return false;
	fl = arch_local_irq_save();
	fdt = READ_ONCE(fs->fdt);
	if (fdt && (unsigned long)fd < READ_ONCE(fdt->max_fds))
		cur = READ_ONCE(fdt->fd[fd]);
	arch_local_irq_restore(fl);
	return cur == f;        /* compared, never dereferenced */
}

/* Is de the entry this task's current namespace system call names? */
static noinline __xom bool xom_kf_is_syscall_ns(struct dentry *de, int kind)
{
	unsigned long up = xom_kf_ns_path(task_pt_regs(current), kind);
	char buf[256];
	unsigned long fl;
	const unsigned char *nm;
	int n, i, beg, end;

	if (!up || !de)
		return false;
	fl = arch_local_irq_save();
	n = vmlog_read_ustr_(buf, sizeof(buf), (const void *)up);  /* strlen+1 | size | <0 */
	arch_local_irq_restore(fl);
	if (n <= 1 || n >= (int)sizeof(buf))   /* fault, empty or truncated: undecidable */
		return false;
	end = n - 1;
	while (end > 0 && buf[end - 1] == '/')
		end--;                          /* "dir/" names dir */
	beg = end;
	while (beg > 0 && buf[beg - 1] != '/')
		beg--;
	if ((u32)(end - beg) != de->d_name.len)
		return false;
	nm = de->d_name.name;
	for (i = 0; i < end - beg; i++)
		if (buf[beg + i] != nm[i])
			return false;
	return true;
}

/* vfs_mkdir/vfs_create(idmap, dir, dentry, mode, ...): dentry is the third arg. */
static __used noinline __xom void xom_kf_vfs_mkdir(struct xom_kf_args *a, long ret)
{ struct inode *d = (struct inode *)a->si;
  if (xom_kf_is_syscall_ns((struct dentry *)a->dx, XOM_NS_MKDIR)) return;
  XOM_DISPATCH(KFILE_EX_vfs_mkdir, d ? d->i_ino : 0, a->cx, 0); }
static __used noinline __xom void xom_kf_vfs_create(struct xom_kf_args *a, long ret)
{ struct inode *d = (struct inode *)a->si;
  if (xom_kf_is_syscall_ns((struct dentry *)a->dx, XOM_NS_CREATE)) return;
  XOM_DISPATCH(KFILE_EX_vfs_create, d ? d->i_ino : 0, a->cx, 0); }
static __used noinline __xom void xom_kf_filp_open(struct xom_kf_args *a, long ret)
{ XOM_DISPATCH(KFILE_EX_filp_open, a->si, a->dx, 0); }
/* __kernel_write_iter, not __kernel_write.  The compiler inlines __kernel_write
 * into the exported kernel_write() wrapper, so a hook on __kernel_write records
 * only callers that reach it directly and misses every kernel_write() caller.
 * Both paths converge here, and the system-call path goes through vfs_write
 * instead, so this point cannot double-count a write(2).
 * Args: (struct file *, struct iov_iter *, loff_t *).  The iterator is consumed
 * by the write, so what remains at exit plus what was transferred is what the
 * caller asked for. */
static __used noinline __xom void xom_kf_kernel_write(struct xom_kf_args *a, long ret)
{ struct file *f = (struct file *)a->di;
  struct iov_iter *it = (struct iov_iter *)a->si;
  u64 ino = (f && f->f_inode) ? f->f_inode->i_ino : 0;
  u64 cnt = it ? (u64)iov_iter_count(it) + (ret > 0 ? (u64)ret : 0) : 0;
  XOM_DISPATCH(KFILE_EX___kernel_write, ino, cnt, (u64)ret); }
static __used noinline __xom void xom_kf_kernel_read(struct xom_kf_args *a, long ret)
{ struct file *f = (struct file *)a->di; u64 ino = (f && f->f_inode) ? f->f_inode->i_ino : 0;
  XOM_DISPATCH(KFILE_EX___kernel_read, ino, a->dx, (u64)ret); }
static __used noinline __xom void xom_kf_vfs_unlink(struct xom_kf_args *a, long ret)
{ struct inode *d = (struct inode *)a->si;
  if (xom_kf_is_syscall_ns((struct dentry *)a->dx, XOM_NS_UNLINK)) return;
  XOM_DISPATCH(KFILE_EX_vfs_unlink, d ? d->i_ino : 0, 0, 0); }
static __used noinline __xom void xom_kf_vfs_rmdir(struct xom_kf_args *a, long ret)
{ struct inode *d = (struct inode *)a->si;
  if (xom_kf_is_syscall_ns((struct dentry *)a->dx, XOM_NS_RMDIR)) return;
  XOM_DISPATCH(KFILE_EX_vfs_rmdir, d ? d->i_ino : 0, 0, 0); }
static __used noinline __xom void xom_kf_sock_create_kern(struct xom_kf_args *a, long ret)
{ XOM_DISPATCH(KNET_EX_sock_create_kern, a->si, a->dx, a->cx); }
static __used noinline __xom void xom_kf_kernel_bind(struct xom_kf_args *a, long ret)
{ struct sockaddr *ad = (struct sockaddr *)a->si; u64 fam = 0, port = 0;
  if (ad) { fam = ad->sa_family; port = __builtin_bswap16(((struct sockaddr_in *)ad)->sin_port); }
  XOM_DISPATCH(KNET_EX_kernel_bind, fam, port, 0); }
static __used noinline __xom void xom_kf_kernel_connect(struct xom_kf_args *a, long ret)
{ struct sockaddr *ad = (struct sockaddr *)a->si; u64 fam = 0, port = 0;
  if (ad) { fam = ad->sa_family; port = __builtin_bswap16(((struct sockaddr_in *)ad)->sin_port); }
  XOM_DISPATCH(KNET_EX_kernel_connect, fam, port, 0); }
static __used noinline __xom void xom_kf_kernel_sendmsg(struct xom_kf_args *a, long ret)
{ struct socket *s = (struct socket *)a->di; u64 fam = (s && s->sk) ? s->sk->__sk_common.skc_family : 0;
  XOM_DISPATCH(KNET_EX_kernel_sendmsg, fam, a->r8, 0); }

/* Write convergence beneath ->write_iter (kev hardening).
 *
 * The __kernel_write_iter hook sits on one entry of the write path, and the
 * kernel exports siblings that skip it (vfs_iter_write, vfs_iocb_iter_write) as
 * well as the ->write_iter pointer itself.  Below every one of those entries the
 * data lands through one of two generic routines: generic_perform_write for a
 * buffered write (ext4, tmpfs, ...) and iomap_dio_rw for a direct one.  To miss
 * these, code has to re-implement the page-cache write loop against the
 * filesystem's address-space operations.
 *
 * write(2) reaches the same routines; xom_kf_is_syscall_write skips a record
 * only when the file written is the write system call's own fd.  Everything
 * else is recorded: module code under finit_module, kernel threads, io_uring
 * workers, and a driver that writes some other file from inside a write(2). */
/* Args: (struct kiocb *, struct iov_iter *).  At exit the iterator holds what
 * was not written; that plus ret is what was asked, as for __kernel_write_iter. */
static __always_inline void xom_kf_converged_write(struct xom_kf_args *a, long ret, int rid)
{
	struct kiocb *k = (struct kiocb *)a->di;
	struct iov_iter *it = (struct iov_iter *)a->si;
	struct file *f = k ? k->ki_filp : NULL;
	u64 ino, cnt;

	if (xom_kf_is_syscall_write(f))
		return;
	ino = (f && f->f_inode) ? f->f_inode->i_ino : 0;
	cnt = it ? (u64)iov_iter_count(it) + (ret > 0 ? (u64)ret : 0) : 0;
	XOM_DISPATCH(rid, ino, cnt, (u64)ret);
}
static __used noinline __xom void xom_kf_pagecache_write(struct xom_kf_args *a, long ret)
{ xom_kf_converged_write(a, ret, KFILE_EX_pagecache_write); }
/* The direct-I/O side.  Not iomap_dio_rw: it takes seven arguments, the
 * seventh on the stack, and XOM_TR_KF calls the body from inside its own frame,
 * so the body reads that argument from the wrong slot.  iomap_dio_rw adds it to
 * its result -- every O_DIRECT write returned garbage to its caller (measured:
 * 4096 bytes written, wrote=-93783827314728 returned).  A KF hook must take at
 * most six arguments.
 *
 * kiocb_invalidate_pages(iocb, count) takes two, and both direct-write paths
 * call it unconditionally before the I/O: __iomap_dio_rw's WRITE branch and
 * generic_file_direct_write.  It runs before the data moves, so what it gives is
 * the length asked for; its own result (0 = proceeding) goes in the third field. */
static __used noinline __xom void xom_kf_dio_write(struct xom_kf_args *a, long ret)
{ struct kiocb *k = (struct kiocb *)a->di;
  struct file *f = k ? k->ki_filp : NULL;
  if (xom_kf_is_syscall_write(f)) return;
  XOM_DISPATCH(KFILE_EX_dio_write, (f && f->f_inode) ? f->f_inode->i_ino : 0, a->si, (u64)ret); }

/* the 13 kernel-internal functions (name, symbol, class) — all VMLOG_CLS_KERN.
 * name is a C identifier, symbol is the kallsyms name.  (fcntl moved to
 * VMLOG_SYS_HOOKS as a GX syscall hook; it reads cmd from task_pt_regs.) */
#define VMLOG_KF_HOOKS(X) \
	X(vfs_mkdir,        "vfs_mkdir",        VMLOG_CLS_KERN) \
	X(vfs_create,       "vfs_create",       VMLOG_CLS_KERN) \
	X(filp_open,        "filp_open",        VMLOG_CLS_KERN) \
	X(kernel_write,     "__kernel_write_iter", VMLOG_CLS_KERN) \
	X(kernel_read,      "__kernel_read",    VMLOG_CLS_KERN) \
	X(vfs_unlink,       "vfs_unlink",       VMLOG_CLS_KERN) \
	X(vfs_rmdir,        "vfs_rmdir",        VMLOG_CLS_KERN) \
	X(sock_create_kern, "sock_create_kern", VMLOG_CLS_KERN) \
	X(kernel_bind,      "kernel_bind",      VMLOG_CLS_KERN) \
	X(kernel_connect,   "kernel_connect",   VMLOG_CLS_KERN) \
	X(kernel_sendmsg,   "kernel_sendmsg",   VMLOG_CLS_KERN) \
	X(pagecache_write,  "generic_perform_write", VMLOG_CLS_KERN) \
	X(dio_write,        "kiocb_invalidate_pages", VMLOG_CLS_KERN)

#define XOM_GEN_KF(nm, sym, cls) XOM_TR_KF(nm);
VMLOG_KF_HOOKS(XOM_GEN_KF)


/* registration table: symbol -> its trampoline + coverage class (for hook_mode).
 * All three VMLOG_SYS_HOOKS slots (EN/EX/EE) are SYS, so R_SYS fills all three;
 * only VMLOG_KF_HOOKS carries a per-entry class, and every one of those is KERN. */
#define R_SYS(nm, sym, ...) { sym, xom_trampoline_##nm, VMLOG_CLS_SYS },
#define R_KF(nm, sym, cls)  { sym, xom_trampoline_##nm, cls },
static const struct vmlog_reg { const char *sym; void (*t)(void); enum vmlog_cls cls; } vmlog_regs[] = {
	VMLOG_SYS_HOOKS(R_SYS, R_SYS, R_SYS)
	VMLOG_KF_HOOKS(R_KF)
};
#define VMLOG_NREG  ARRAY_SIZE(vmlog_regs)

/* Resolve kallsyms_lookup_name ONCE (one kprobe), then call it directly for all
 * symbols — avoids a register/unregister_kprobe per function (85x slower init). */
static unsigned long (*vfd_kln_fn)(const char *);

/* Resolve kallsyms_lookup_name once (idempotent).  Shared by vmlog_self_copy (runs
 * first, needs module_alloc/set_memory_*) and vmlog_register_all. */
static int vfd_kln_resolve(void)
{
	struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };

	if (vfd_kln_fn)
		return 0;
	if (register_kprobe(&kp))
		return -ENOENT;
	vfd_kln_fn = (void *)kp.addr;
	unregister_kprobe(&kp);
	return vfd_kln_fn ? 0 : -ENOENT;
}

/* Each ftrace_ops is an INDIVIDUAL persistent kzalloc (deliberately NOT freed by
 * this module) so the hooks survive a normal rmmod: once the module core is
 * freed, ftrace still holds vmlog_ops[i], which must stay valid for the moduleless
 * hooks to keep firing.  clean_vmlog SELF-DISCOVERS each op by walking
 * ftrace_ops_list (no host handoff) and kfree()s it — hence one allocation per
 * op, not a single kcalloc array (whose base clean couldn't recover, and a
 * mid-array kfree would corrupt the heap).  The vmlog_ops[] pointer array itself
 * lives in module memory (freed on unload); only the pointed-to ops persist,
 * which is exactly what ftrace references. */
static struct ftrace_ops *vmlog_ops[VMLOG_NREG];
static bool vmlog_ops_reg[VMLOG_NREG];

/* resolved hook fentry addresses — reused by self_protect to WP each first-5B. */
static unsigned long vmlog_hook_ips[VMLOG_NREG];
static int vmlog_hook_n;

/* ftrace direct-call API portability (one source builds on 6.1 / 6.6 / 6.8).
 * The ops-based helpers were renamed in 6.6 — dropping the _multi suffix — and
 * unregister gained a free_filters arg:
 *   >= 6.6 : register_ftrace_direct(ops, addr) / unregister_ftrace_direct(ops, addr, free)
 *   <  6.6 : register_ftrace_direct_multi(ops, addr) / unregister_ftrace_direct_multi(ops, addr)
 * (On < 6.6 the bare register_ftrace_direct is the OLD ip-based 2-arg call — not
 * what we want.)  6.1 takes the _multi branch; 6.6 and 6.8 the other. */
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
#define VMLOG_REGISTER_DIRECT(ops, addr)    register_ftrace_direct((ops), (addr))
#define VMLOG_UNREGISTER_DIRECT(ops, addr)  unregister_ftrace_direct((ops), (addr), true)
#else
#define VMLOG_REGISTER_DIRECT(ops, addr)    register_ftrace_direct_multi((ops), (addr))
#define VMLOG_UNREGISTER_DIRECT(ops, addr)  unregister_ftrace_direct_multi((ops), (addr))
#endif

static int vmlog_register_all(void)
{
	unsigned int i, armed = 0;
	int ret;

	ret = vfd_kln_resolve();
	if (ret)
		return ret;

	for (i = 0; i < VMLOG_NREG; i++) {
		unsigned long ip;

		if (!vmlog_cls_enabled(vmlog_regs[i].cls))   /* hook_mode coverage filter */
			continue;
		ip = vfd_kln_fn(vmlog_regs[i].sym);
		if (!ip) { pr_warn("vmlog: direct '%s' not found\n", vmlog_regs[i].sym); continue; }
		/* Individual persistent kzalloc (survives unload; clean kfree()s each). */
		vmlog_ops[i] = kzalloc(sizeof(*vmlog_ops[i]), GFP_KERNEL);
		if (!vmlog_ops[i]) { pr_warn("vmlog: ops alloc '%s' failed\n", vmlog_regs[i].sym); continue; }
		ret = ftrace_set_filter_ip(vmlog_ops[i], ip, 0, 0);
		if (ret) { pr_warn("vmlog: direct filter '%s' %d\n", vmlog_regs[i].sym, ret);
			   kfree(vmlog_ops[i]); vmlog_ops[i] = NULL; continue; }
		ret = VMLOG_REGISTER_DIRECT(vmlog_ops[i], xom_map((void *)vmlog_regs[i].t));
		if (ret) { pr_warn("vmlog: direct reg '%s' %d\n", vmlog_regs[i].sym, ret);
			   kfree(vmlog_ops[i]); vmlog_ops[i] = NULL; continue; }
		vmlog_ops_reg[i] = true;
		vmlog_hook_ips[vmlog_hook_n++] = ip;   /* for self_protect first-5B WP */
		armed++;
	}
	if (!armed) { pr_err("vmlog: direct_hook armed 0\n"); return -ENODEV; }
	pr_info("vmlog: direct_hook armed %u/%zu per-fn XOM trampolines (mode=%s) — fully-protected chain\n",
		armed, VMLOG_NREG, hook_mode);
	return 0;
}

static __maybe_unused void vmlog_unregister_all(void)
{
	unsigned int i;

	for (i = 0; i < VMLOG_NREG; i++) {
		if (vmlog_ops_reg[i] && vmlog_ops[i]) {
			VMLOG_UNREGISTER_DIRECT(vmlog_ops[i], xom_map((void *)vmlog_regs[i].t));
			kfree(vmlog_ops[i]);
			vmlog_ops[i] = NULL;
			vmlog_ops_reg[i] = false;
		}
	}
}

/* ── Single-module self-protection (self_protect=1) ──────────────────────── */
/* Protection lives INSIDE this module: after the hooks are registered, WP the
 * hook first-5B (wp+mtf exact ranges) + the XOM region (xom class) in one
 * VMCALL_SET_PROT (102); on exit, VMCALL_UNSET_PROT (103) BEFORE the hooks are
 * unregistered.  There is no separate loader or protection module — vmlog.ko is
 * the whole pipeline.  The XOM extent is self-determined:
 * [&xom_vmfunc (page-aligned start), &vfd_xom_end). */
/* self_copy=0 disables the moduleless relocation.  It exists to test a design
 * question empirically: the XOM region must hold a "zero pc-relative reloc"
 * invariant because vmlog_self_copy() is a fixup-free block memcpy, and gcc-14
 * broke that invariant by emitting `mov %gs:...(%rip)` for current -- after the
 * copy the displacement misaims and the first hooked syscall faults.  With the
 * copy skipped, the hooks and the XOM protection stay on the module's own text,
 * so the security question becomes: does rmmod still take the recorder down?
 * If it does not, self-copy buys nothing that WP does not already buy. */
static bool self_copy = true;
module_param(self_copy, bool, 0444);
MODULE_PARM_DESC(self_copy,
	"1 = relocate the XOM region out of the module (moduleless, default); 0 = protect in place");

static bool self_protect;
module_param(self_protect, bool, 0444);
MODULE_PARM_DESC(self_protect,
	"1 = the module self-WPs hook 5B + XOM region (no separate protection module)");

/* First object emitted into .vmfunc_critical (forward-declared at the top) — its
 * address marks the region START, replacing &xom_vmfunc as the base anchor.  Same
 * form as vfd_xom_end (naked fn, "ax" flags, static -> section-relative reloc that
 * survives STRIP-XOM) plus aligned(4096) so the region begins page-aligned. */
static __attribute__((naked, no_instrument_function,
		      section(".vmfunc_critical"), aligned(4096), used)) void vfd_xom_start(void)
{ asm("ret"); }

/* Last object emitted into .vmfunc_critical — its address marks the region end.
 * A tiny naked fn (not data) matches the section's "ax" flags; static -> the
 * &-reference is a section-relative reloc (survives STRIP-XOM's symbol removal). */
static __attribute__((naked, no_instrument_function,
		      section(".vmfunc_critical"), used)) void vfd_xom_end(void)
{ asm("ret"); }

/* ── fbody-target binding (stack-forge defense) ─────────────────────────────
 * Resolve the fentry continuation for a hooked symbol.  `ip` is the ftrace /
 * kallsyms location (the symbol address); the function body resumes after the
 * 5-byte fentry site (call rel32 or its nop5), past an optional endbr64 (IBT). */
static unsigned long xom_fbody_cont(unsigned long ip)
{
	const u8 *p = (const u8 *)ip;

	if (p[0] == 0xf3 && p[1] == 0x0f && p[2] == 0x1e && p[3] == 0xfa)  /* endbr64 (IBT) */
		return ip + 4 + XOM_FENTRY_SIZE;
	return ip + XOM_FENTRY_SIZE;
}

/* Rewrite the first XOM_FBODY_SENTINEL rel32 placeholder in [tramp, tramp+XOM_TR_SCAN)
 * so the preceding 0xE8/0xE9 direct branch reaches `target`.  The rel32 is computed
 * against the placeholder's own (copy) address: disp = target - (&rel32 + 4).  We
 * require the 4-byte sentinel to be immediately preceded by an E8/E9 opcode, so a
 * coincidental data match is skipped, and we reject a displacement that overflows
 * signed 32-bit (out of ±2GB rel32 reach — fail closed).  Each trampoline carries
 * exactly one, ahead of the next trampoline's, so first-match within the cap is
 * this trampoline's own. */
static bool xom_patch_sentinel(u8 *tramp, unsigned long target)
{
	unsigned int i;

	for (i = 1; i + sizeof(u32) <= XOM_TR_SCAN; i++) {
		u32 v;
		long disp;
		s32 rel;

		memcpy(&v, tramp + i, sizeof(v));
		if (v != XOM_FBODY_SENTINEL)
			continue;
		if (tramp[i - 1] != 0xE8 && tramp[i - 1] != 0xE9)
			continue;   /* not a branch placeholder — skip coincidental match */

		disp = (long)target - (long)((unsigned long)(tramp + i) + sizeof(u32));
		if (disp < INT_MIN || disp > INT_MAX)
			return false;   /* rel32 out of ±2GB reach — fail closed */
		rel = (s32)disp;
		memcpy(tramp + i, &rel, sizeof(rel));
		return true;
	}
	return false;
}

/* Seal every trampoline's fbody-call target (the direct branch to the hooked
 * function body) to its fentry continuation.  `base`/`orig` run this against
 * either the writable self-copy (base=copy, orig=region start) or the in-module
 * region in place (base=orig).  Caller guarantees [base, ...) is writable. */
static void xom_bind_fbody(void *base, unsigned long orig)
{
	unsigned int i, bound = 0;

	if (vfd_kln_resolve())
		return;
	for (i = 0; i < VMLOG_NREG; i++) {
		unsigned long ip = vfd_kln_fn(vmlog_regs[i].sym);
		u8 *tramp;

		if (!ip)
			continue;   /* unresolved: never registered either; sentinel = fail-closed */
		tramp = (u8 *)base + ((unsigned long)vmlog_regs[i].t - orig);
		if (xom_patch_sentinel(tramp, xom_fbody_cont(ip)))
			bound++;
		else
			pr_warn("vmlog: fbody-bind '%s': rel32 placeholder not found or out of range\n",
				vmlog_regs[i].sym);
	}
	pr_info("vmlog: fbody-bind %u/%zu trampolines sealed to fixed fentry continuation\n",
		bound, (size_t)VMLOG_NREG);

#ifndef VMEXIT_CONTROL
	/* Phase 3: rebind xom_emitter's `call xom_vmfunc` (0xE8 + sentinel) to the
	 * crossing stub, in the SAME writable window.  Placed here (not in self_copy)
	 * so it covers both paths that call this: self_copy (base=copy) AND the
	 * in-place seal (base=xbase).  Target is the relocated pocket when self_copy
	 * moved it (xom_stub_copy set), else the stub's identity location in `base`.
	 * (VMexit builds keep a plain `call xom_vmfunc`, so there is no sentinel to
	 * rebind — guarded out.) */
	{
		u8 *emitter = (u8 *)base + ((unsigned long)(void *)&xom_emitter - orig);
		unsigned long stub_target = xom_stub_copy
			? xom_stub_copy
			: (unsigned long)base + ((unsigned long)(void *)&xom_vmfunc - orig);
		if (xom_patch_sentinel(emitter, stub_target))
			pr_info("vmlog: emitter->stub rebind ok (stub@%lx)" VMLOG_ORACLE "\n", stub_target);
		else
			pr_warn("vmlog: emitter->stub rebind: sentinel not found\n");
	}
#endif
}

/* Single-action moduleless self-copy (always on for vmlog; no toggle): the XOM
 * region is copied to a persistent module_alloc block and every hook/stub/
 * protection is pointed at the COPY (via xom_map()).  The copy + the
 * persistent ops outlive the module, so a normal rmmod leaves the hooks firing
 * from the copy with no module present.  clean_vmlog does the final teardown. */

/* Copy [&xom_vmfunc (page-aligned), vfd_xom_end) into a fresh module_alloc
 * block.  All .vmfunc_critical loader relocations are absolute (see the movabs
 * note in xom_va_readable), so the memcpy needs no relocation fixup.  The only
 * location-dependent bytes are each trampoline's body-branch rel32 placeholder,
 * which xom_bind_fbody() re-derives for the copy right after (before RO/XOM).
 * Sets xom_copy_base, which arms xom_map() for every later address computation. */
static int vmlog_self_copy(void)
{
	void *(*p_module_alloc)(unsigned long);
	int (*p_set_memory_ro)(unsigned long, int);
	int (*p_set_memory_x)(unsigned long, int);
	void (*p_svfrp)(void *);
	unsigned long xbase    = (unsigned long)(void *)&vfd_xom_start & PAGE_MASK;
	unsigned long xend     = ((unsigned long)vfd_xom_end + PAGE_SIZE - 1) & PAGE_MASK;
	unsigned long copy_len = xend - xbase;                       /* bytes copied from the module */
	/* Phase 3b: append one slack page.  Condensing the stub (Phase 2) shrank the
	 * region to the point where the only pocket-sized dead space was the ~957 B
	 * last-page tail — 686 placements, a 0.44% 3-try hit, over the 0.1% bar.  The
	 * region has no other >=272 B 0xCC gap (measured), so the tail is the only
	 * home; one extra page lifts placements to ~4.8k (3-try ~0.06%).  The slack is
	 * allocated, not copied (nothing in the module backs it); it is filled with
	 * int3 so a miss faults. */
	unsigned long size     = copy_len + (XOM_SLACK_PAGES * PAGE_SIZE);
	unsigned long npg      = size >> PAGE_SHIFT;
	void *dst;

	if (vfd_kln_resolve())
		return -ENOENT;
	/* module_alloc / set_memory_* are not exported to modules — resolve via kallsyms. */
	p_module_alloc  = (void *)vfd_kln_fn("module_alloc");
	p_set_memory_ro = (void *)vfd_kln_fn("set_memory_ro");
	p_set_memory_x  = (void *)vfd_kln_fn("set_memory_x");
	if (!p_module_alloc || !p_set_memory_ro || !p_set_memory_x) {
		pr_err("vmlog: self_copy resolve failed (module_alloc=%d set_memory_ro=%d set_memory_x=%d)\n",
		       !!p_module_alloc, !!p_set_memory_ro, !!p_set_memory_x);
		return -ENOSYS;
	}

	dst = p_module_alloc(size);
	if (!dst) {
		pr_err("vmlog: self_copy module_alloc(%lu) failed\n", size);
		return -ENOMEM;
	}
	memcpy(dst, (void *)xbase, copy_len);
	/* int3-fill the appended slack (module_alloc does not zero); a stub-probe that
	 * lands in the slack but misses the pocket then faults instead of executing. */
	if (size > copy_len)
		memset((u8 *)dst + copy_len, 0xcc, size - copy_len);
	/* Re-aim every rip-relative displacement at the target it had before the
	 * move.  disp = target - (site + 4); the site just moved by +delta, so the
	 * stored displacement must shrink by the same amount.  Runs before
	 * xom_bind_fbody() and before the region is sealed, i.e. while dst is still
	 * writable. */
	{
		long delta = (long)((unsigned long)dst - xbase);
		unsigned int i, n = 0;

		for (i = 0; i < XOM_PCREL_MAX; i++) {
			/* READ_ONCE, not a plain read.  The table is const and its
			 * initializer is all zeroes, so a plain read lets the compiler
			 * PROVE the loop condition is always false and delete the whole
			 * loop.  That is not hypothetical: it is what happened on the
			 * first attempt -- objcopy filled the table correctly, the
			 * section loaded correctly, and the code that reads it was no
			 * longer in the binary, so the count came out 0 and 6.9 faulted
			 * on an unfixed `current` access.  objcopy runs after the link;
			 * the compiler cannot know that, so the read must be volatile. */
			u32 off = READ_ONCE(xom_pcrel[i]);

			if (!off)
				break;
			*(s32 *)((u8 *)dst + off) -= (s32)delta;
			n++;
		}
		pr_info("vmlog: self_copy pc-rel fixups applied: %u (delta=%ld)\n", n, delta);
	}
	/* Phase 3: rebind xom_emitter's `call xom_vmfunc` (shipped as 0xE8 + sentinel)
	 * to the crossing-stub pocket in the copy.  The emitter and the stub are both
	 * intra-region, but Phase 3b relocates the pocket alone, so this rel32 is not
	 * copy-safe and must be re-derived like an fbody branch — same scanner.
	 *   3a: target = the stub's un-moved copy location (identity, R=0).
	 *   3b: target = the relocated pocket (xom_stub_copy), set above.
	 * Runs in the writable window, before xom_bind_fbody and before RO/XOM. */
	{
		unsigned long p_orig = (unsigned long)(void *)&xom_vmfunc - xbase; /* pocket at 0x10 */
		unsigned long R      = p_orig;                                     /* default: no move */

		/* Phase 3b: relocate the pocket to a random offset in the region's tail
		 * slack — the dead bytes between the end marker and the page-rounded copy
		 * end.  The stub interior has zero rip-relative sites (measured), so the
		 * move needs no interior fixup; only the emitter->stub rel32 (below) is
		 * re-derived.
		 *
		 * The range runs from the last compiled page's tail through the slack, so
		 * it crosses a page boundary and a draw can straddle it; the pocket must
		 * sit in one page (the host maps exactly one).  A straddling draw is drawn
		 * again, never resolved by keeping the origin: the origin is the one
		 * offset an attacker knows, and ~5.7% of draws straddle, so falling back
		 * would hand over the pocket that often.  A draw fails with p < 0.06, so
		 * the bound below is never reached in practice; if it is, refuse to load
		 * rather than run at the known offset. */
		if (stub_rand) {
			unsigned long tail_lo = (((unsigned long)(void *)&vfd_xom_end - xbase)
			                         + 15UL) & ~15UL;              /* 16-B aligned, past end marker */
			unsigned long tail_hi = size - XOM_POCKET_SIZE;        /* last placement that fits */

			if (tail_hi > tail_lo) {
				unsigned long span = tail_hi - tail_lo + 1;
				unsigned long cand = 0;
				unsigned int tries;

				for (tries = 0; tries < XOM_POCKET_DRAWS; tries++) {
					cand = tail_lo + (get_random_u32() % span);
					if ((cand & PAGE_MASK) == ((cand + XOM_POCKET_SIZE - 1) & PAGE_MASK))
						break;
				}
				if (tries == XOM_POCKET_DRAWS) {
					pr_err("vmlog: self_copy found no single-page pocket placement in %u draws\n",
					       XOM_POCKET_DRAWS);
					{
						void (*p_mf)(void *) = (void *)vfd_kln_fn("module_memfree");
						if (p_mf)
							p_mf(dst);
					}
					return -EAGAIN;
				}
				memmove((u8 *)dst + cand, (u8 *)dst + p_orig, XOM_POCKET_SIZE);
				memset((u8 *)dst + p_orig, 0xcc, XOM_POCKET_SIZE);
				R = cand;
			} else {
				pr_warn("vmlog: self_copy tail slack too small (lo=0x%lx hi=0x%lx); keeping origin\n",
					tail_lo, tail_hi);
			}
		}

		xom_stub_copy = (unsigned long)dst + R;   /* emitter rebind happens in xom_bind_fbody */
		pr_info("vmlog: self_copy stub pocket @%lx (R=0x%lx, %s)" VMLOG_ORACLE "\n",
			xom_stub_copy, R, (R == p_orig) ? "origin" : "randomized");
	}
	/* Seal each trampoline's fbody-call target to a fixed fentry continuation
	 * (stack-forge defense) while the copy is still writable, before RO/XOM. */
	xom_bind_fbody(dst, xbase);
	/* Register the copy for automatic W^X-permission reset on vfree, so
	 * clean_vmlog's module_memfree(copy) works without manual set_memory_rw
	 * (best-effort: skip if the symbol is unavailable). */
	p_svfrp = (void *)vfd_kln_fn("set_vm_flush_reset_perms");
	if (p_svfrp)
		p_svfrp(dst);
	/* Make the copy ROX: executable for the trampolines, read-only at the guest
	 * PTE — the EPT XOM (VMCALL 102) adds R=0 on top for execute-only. */
	p_set_memory_ro((unsigned long)dst, npg);
	p_set_memory_x((unsigned long)dst, npg);

	xom_orig_base   = xbase;
	xom_region_size = size;
	xom_copy_base   = dst;   /* arms xom_map() from here on */
	pr_info("vmlog: self_copy XOM region %lu bytes (%lu pg) -> %p (hooks+stub+protection now target the copy)\n",
		size, npg, dst);
	return 0;
}

struct vmlog_range { u64 start, end; };   /* GPA range [start,end) for VMCALL 102 */

static u64 vmlog_gva_to_gpa(unsigned long gva)
{
	unsigned long cr3 = __read_cr3() & ~0xFFFUL;
	pgd_t *pgd = (pgd_t *)__va(cr3) + pgd_index(gva);
	p4d_t *p4d; pud_t *pud; pmd_t *pmd; pte_t *pte; u64 raw;

	if (pgd_none(*pgd) || pgd_bad(*pgd)) return 0;
	p4d = p4d_offset(pgd, gva);
	if (p4d_none(*p4d) || p4d_bad(*p4d)) return 0;
	pud = pud_offset(p4d, gva);
	if (pud_none(*pud)) return 0;
	/* 6.9 folded pud_leaf()/pmd_leaf() into pud_leaf()/pmd_leaf(); same
	 * predicate (is this entry a leaf, i.e. a huge mapping).  This is the
	 * 6.9 tree -- k6.6 keeps the old spelling, deliberately unshared. */
	if (pud_leaf(*pud)) { raw = PFN_PHYS(pud_pfn(*pud)) | (gva & ~PUD_MASK); goto out; }
	pmd = pmd_offset(pud, gva);
	if (pmd_none(*pmd)) return 0;
	if (pmd_leaf(*pmd)) { raw = PFN_PHYS(pmd_pfn(*pmd)) | (gva & ~PMD_MASK); goto out; }
	pte = pte_offset_kernel(pmd, gva);
	if (!pte_present(*pte)) return 0;
	raw = PFN_PHYS(pte_pfn(*pte)) | (gva & ~PAGE_MASK);
out:
	return (u64)__sme_clr((unsigned long)raw);
}

static long vmlog_vmcall(unsigned int nr, u64 gpa, u32 count)
{
	long ret;
	asm volatile("mov %1, %%rax\n\t mov %2, %%rbx\n\t mov %3, %%rcx\n\t"
		     "vmcall\n\t mov %%rax, %0\n\t"
		     : "=r"(ret)
		     : "r"((unsigned long)nr), "r"(gpa), "r"((unsigned long)count)
		     : "rax", "rbx", "rcx", "memory");
	return ret;
}

/* 4-argument variant for VMCALL 102 SET_PROT: pages array (rbx/rcx) + ranges
 * array (rdx/rsi) in one hypercall. */
static long vmlog_vmcall4(unsigned int nr, u64 rbx, u32 rcx, u64 rdx, u32 rsi)
{
	long ret;
	asm volatile("mov %1, %%rax\n\t mov %2, %%rbx\n\t mov %3, %%rcx\n\t"
		     "mov %4, %%rdx\n\t mov %5, %%rsi\n\t"
		     "vmcall\n\t mov %%rax, %0\n\t"
		     : "=r"(ret)
		     : "r"((unsigned long)nr), "r"(rbx), "r"((unsigned long)rcx),
		       "r"(rdx), "r"((unsigned long)rsi)
		     : "rax", "rbx", "rcx", "rdx", "rsi", "memory");
	return ret;
}

static u64 *vmlog_pglist;   /* kept between protect/unprotect */
static u32  vmlog_pgn;

/* pt_protect=1: also protect the translation that reaches the protected code.
 * The EPT fixes where a guest-physical page lives, not which guest-physical
 * page a guest-virtual address names; without this, a kernel-level attacker
 * leaves the hook bytes alone and repoints or unmaps the page-table entry in
 * front of them.  Every entry the CPU reads on the walk to a hook site or an
 * XOM page -- below the per-process top level -- is registered as an 8-byte
 * exact range on a VMLOG_PT_FLAG page: a guest store to it is denied, a store
 * to any other entry of the same table is emulated and goes through.
 *
 * On by default, like the protection of the bytes themselves.  It needs
 * kvm-intel with eptad=0, which is this artifact's kvm-intel default; a host
 * loaded with eptad=1 refuses the pages and the log says so.  pt_protect=0
 * turns it off.  The top-level entry is per-process: cr3_protect covers it. */
static bool pt_protect = true;
module_param(pt_protect, bool, 0444);
MODULE_PARM_DESC(pt_protect,
	"write-protect the page-table entries mapping the hooks and the XOM region (default 1; host needs eptad=0)");

/* cr3_protect=1: close the level pt_protect cannot reach.  pt_protect locks the
 * entries below the top level; the top-level entry is one per address space, and
 * a kernel-level attacker can build a fresh root whose entry for the kernel
 * image names a private copy of the lower tables.  With this set the module
 * tells the host which tables that entry may name (VMCALL 107), and the host
 * then checks every root loaded into CR3 and refuses the ones that name
 * anything else.  Under PTI there are two such tables -- the kernel's and the
 * user-mode copy -- and the user copy's own entries on the way to the protected
 * code are locked here too, present or not, so it cannot be grown into a second
 * way of reaching (a replacement of) that code.
 *
 * On by default.  Needs pt_protect and, on the host, kvm-intel eptad=0
 * nested=0 -- this artifact's kvm-intel defaults.  cr3_protect=0 turns it off. */
static bool cr3_protect = true;
module_param(cr3_protect, bool, 0444);
MODULE_PARM_DESC(cr3_protect,
	"have the host check every CR3 load against the kernel's top-level tables (default 1; needs pt_protect; host eptad=0 nested=0)");

static int  vmlog_cr3g_idx = -1;                 /* top-level index all protected GVAs share */
static u64  vmlog_cr3g_tbl[VMLOG_CR3G_MAX_TABLES];/* [0] kernel table, [1] PTI user table      */
static bool vmlog_cr3g_bad;                      /* something does not fit the model          */

#define VMLOG_PGLIST_MAX  ((u32)(PAGE_SIZE / sizeof(u64)))
#define VMLOG_RL_ORDER    1
#define VMLOG_RL_MAX      ((u32)((PAGE_SIZE << VMLOG_RL_ORDER) / sizeof(struct vmlog_range)))

/* Register one paging-structure entry: its 8 bytes as an exact range, its
 * table page as a PT-class page.  `entry` is a direct-map pointer, which is
 * what the *_offset() helpers return.  Both lists are deduplicated -- sites in
 * the same 2 MB share every entry above the leaf. */
static bool vmlog_prot_add_pt_entry(struct vmlog_range *rl, u32 *rn, void *entry)
{
	u64 gpa = (u64)__sme_clr((unsigned long)virt_to_phys(entry));
	u64 pg = gpa & PAGE_MASK;
	u32 k;

	for (k = 0; k < *rn; k++)
		if (rl[k].start == gpa)
			return true;
	if (*rn >= VMLOG_RL_MAX)
		return false;
	for (k = 0; k < vmlog_pgn; k++)
		if ((vmlog_pglist[k] & PAGE_MASK) == pg)
			break;
	if (k == vmlog_pgn) {
		if (vmlog_pgn >= VMLOG_PGLIST_MAX)
			return false;
		vmlog_pglist[vmlog_pgn++] = pg | VMLOG_PT_FLAG;
	}
	rl[*rn].start = gpa; rl[*rn].end = gpa + sizeof(u64); (*rn)++;
	return true;
}

/* Walk to `gva` the way the CPU does and register each entry below the top
 * level.  The kernel half of every process's top-level table points at the
 * same lower tables, so walking from the current CR3 reaches the shared ones. */
static bool vmlog_prot_add_walk(struct vmlog_range *rl, u32 *rn, unsigned long gva)
{
	unsigned long cr3 = __read_cr3() & ~0xFFFUL;
	pgd_t *pgd = (pgd_t *)__va(cr3) + pgd_index(gva);
	p4d_t *p4d; pud_t *pud; pmd_t *pmd; pte_t *pte;

	if (pgd_none(*pgd) || pgd_bad(*pgd)) return false;
	p4d = p4d_offset(pgd, gva);
	if (p4d_none(*p4d) || p4d_bad(*p4d)) return false;
	/* With 4-level paging the p4d IS the top-level entry: per-process, skipped. */
	if (pgtable_l5_enabled() && !vmlog_prot_add_pt_entry(rl, rn, p4d)) return false;
	pud = pud_offset(p4d, gva);
	if (pud_none(*pud)) return false;
	if (!vmlog_prot_add_pt_entry(rl, rn, pud)) return false;
	if (pud_leaf(*pud)) return true;
	pmd = pmd_offset(pud, gva);
	if (pmd_none(*pmd)) return false;
	if (!vmlog_prot_add_pt_entry(rl, rn, pmd)) return false;
	if (pmd_leaf(*pmd)) return true;
	pte = pte_offset_kernel(pmd, gva);
	if (!pte_present(*pte)) return false;
	return vmlog_prot_add_pt_entry(rl, rn, pte);
}

/* The PTI user-mode top-level table is the page after the kernel one
 * (PTI_PGTABLE_SWITCH_BIT == PAGE_SHIFT); spelled out because the helper's
 * config symbol was renamed between the kernels this module builds on. */
static pgd_t *vmlog_user_pgd(unsigned long gva)
{
	unsigned long cr3 = __read_cr3() & ~0xFFFUL;

	if (!boot_cpu_has(X86_FEATURE_PTI))
		return NULL;
	return (pgd_t *)((unsigned long)__va(cr3) + PAGE_SIZE) + pgd_index(gva);
}

/* Record, for one protected GVA, the top-level index it lives under and the
 * tables that index names in the kernel root and in the PTI user root.  Every
 * protected GVA must agree: the host guards exactly one index. */
static void vmlog_cr3g_note(unsigned long gva)
{
	unsigned long cr3 = __read_cr3() & ~0xFFFUL;
	pgd_t *pgd = (pgd_t *)__va(cr3) + pgd_index(gva);
	pgd_t *upgd = vmlog_user_pgd(gva);
	u64 k, u = 0;

	if (pgtable_l5_enabled() || pgd_none(*pgd) || pgd_bad(*pgd)) {
		vmlog_cr3g_bad = true;
		return;
	}
	k = (u64)__sme_clr(pgd_val(*pgd) & PTE_PFN_MASK);
	if (upgd) {
		if (!pgd_present(*upgd)) {	/* user root would fail the host's check */
			vmlog_cr3g_bad = true;
			return;
		}
		u = (u64)__sme_clr(pgd_val(*upgd) & PTE_PFN_MASK);
	}
	if (vmlog_cr3g_idx < 0) {
		vmlog_cr3g_idx = pgd_index(gva);
		vmlog_cr3g_tbl[0] = k;
		vmlog_cr3g_tbl[1] = u;
	} else if (vmlog_cr3g_idx != pgd_index(gva) ||
		   vmlog_cr3g_tbl[0] != k || vmlog_cr3g_tbl[1] != u) {
		vmlog_cr3g_bad = true;
	}
}

/* The same walk in the PTI user hierarchy.  Unlike the kernel walk it does not
 * expect to arrive: most of the kernel is absent from the user tables, and the
 * entry where the walk stops is registered as it is.  Locking an absent entry
 * is the point -- it keeps it absent. */
static bool vmlog_prot_add_walk_user(struct vmlog_range *rl, u32 *rn, unsigned long gva)
{
	pgd_t *upgd = vmlog_user_pgd(gva);
	p4d_t *p4d; pud_t *pud; pmd_t *pmd; pte_t *pte;

	if (!upgd)
		return true;		/* no PTI: there is no second hierarchy */
	if (!pgd_present(*upgd))
		return false;
	p4d = p4d_offset(upgd, gva);
	pud = pud_offset(p4d, gva);
	if (!vmlog_prot_add_pt_entry(rl, rn, pud)) return false;
	if (!pud_present(*pud) || pud_leaf(*pud)) return true;
	pmd = pmd_offset(pud, gva);
	if (!vmlog_prot_add_pt_entry(rl, rn, pmd)) return false;
	if (!pmd_present(*pmd) || pmd_leaf(*pmd)) return true;
	pte = pte_offset_kernel(pmd, gva);
	return vmlog_prot_add_pt_entry(rl, rn, pte);
}

/* 3-register hypercall with full-width arguments (VMCALL 107). */
static long vmlog_vmcall3(unsigned int nr, u64 rbx, u64 rcx, u64 rdx)
{
	long ret;

	asm volatile("vmcall"
		     : "=a"(ret)
		     : "a"((unsigned long)nr), "b"(rbx), "c"(rcx), "d"(rdx)
		     : "memory");
	return ret;
}

static int vmlog_self_protect(void)
{
	struct vmlog_range *rl;
	unsigned long xbase = xom_map((void *)&vfd_xom_start) & PAGE_MASK;
	/* The region ends where the allocation ends, not where the compiled section
	 * does.  self_copy appends slack past vfd_xom_end and, with stub_rand, moves
	 * the crossing-stub pocket into it -- so an extent taken from the end marker
	 * leaves the page that most often holds the pocket (and the bounce CR3 the
	 * host wrote into it) readable and writable, and the randomisation is undone
	 * by one read.  xom_region_size is the whole block on both the copy and the
	 * in-place path; it is 0 only where there is no copy at all (VM-exit
	 * control), and the end marker is then the right bound. */
	unsigned long xend  = xom_region_size
		? xbase + xom_region_size
		: (xom_map((void *)vfd_xom_end) + PAGE_SIZE - 1) & PAGE_MASK;
	unsigned long a;
	u32 rn = 0, k, code_pgn, code_rn, pt_miss = 0, kern_pgn = 0, kern_rn = 0;
	long taken;
	int i;

	vmlog_pglist = (u64 *)__get_free_page(GFP_KERNEL);
	rl = (struct vmlog_range *)__get_free_pages(GFP_KERNEL, VMLOG_RL_ORDER);
	if (!vmlog_pglist || !rl) { i = -ENOMEM; goto err; }
	vmlog_pgn = 0;

	/* XOM region pages -> xom class (block reads+writes). */
	for (a = xbase; a < xend; a += PAGE_SIZE)
		vmlog_pglist[vmlog_pgn++] = (vmlog_gva_to_gpa(a) & PAGE_MASK) | VMLOG_XOM_FLAG;

	/* hook first-5B -> wp+mtf exact ranges + their (kernel .text) pages. */
	for (i = 0; i < vmlog_hook_n; i++) {
		u64 gpa = vmlog_gva_to_gpa(vmlog_hook_ips[i]);
		u64 pg = gpa & PAGE_MASK;
		bool dup = false;

		rl[rn].start = gpa; rl[rn].end = gpa + 5; rn++;
		for (k = 0; k < vmlog_pgn; k++)
			if ((vmlog_pglist[k] & ~VMLOG_XOM_FLAG) == pg) { dup = true; break; }
		if (!dup)
			vmlog_pglist[vmlog_pgn++] = pg;
	}

	code_pgn = vmlog_pgn; code_rn = rn;

	/* The translation in front of all of the above (pt_protect=1).  Added
	 * last, so a list that fills up drops page-table coverage, never code. */
	if (pt_protect) {
		for (a = xbase; a < xend; a += PAGE_SIZE)
			if (!vmlog_prot_add_walk(rl, &rn, a))
				pt_miss++;
		for (i = 0; i < vmlog_hook_n; i++)
			if (!vmlog_prot_add_walk(rl, &rn, vmlog_hook_ips[i]))
				pt_miss++;
		kern_pgn = vmlog_pgn; kern_rn = rn;
	}
	/* cr3_protect=1: note the top-level tables, and lock the PTI user copy's
	 * entries for the same addresses. */
	if (pt_protect && cr3_protect) {
		for (a = xbase; a < xend; a += PAGE_SIZE) {
			vmlog_cr3g_note(a);
			if (!vmlog_prot_add_walk_user(rl, &rn, a))
				pt_miss++;
		}
		for (i = 0; i < vmlog_hook_n; i++) {
			vmlog_cr3g_note(vmlog_hook_ips[i]);
			if (!vmlog_prot_add_walk_user(rl, &rn, vmlog_hook_ips[i]))
				pt_miss++;
		}
	}

	/* ONE-SHOT SET_PROT (102): pages (WP + XOM for XOM_FLAG) + exact ranges
	 * (a WP page that also has a range becomes MTF-eligible = wp+mtf). */
	taken = vmlog_vmcall4(VMCALL_SET_PROT,
		    vmlog_gva_to_gpa((unsigned long)vmlog_pglist), vmlog_pgn,
		    vmlog_gva_to_gpa((unsigned long)rl), rn);
	free_pages((unsigned long)rl, VMLOG_RL_ORDER);
	pr_info("vmlog: self_protect armed — %u pages (xom+hook), %u exact ranges\n",
		code_pgn, code_rn);
	if (pt_protect) {
		pr_info("vmlog: pt_protect — %u page-table pages, %u entries (walks not covered: %u)\n",
			vmlog_pgn - code_pgn, rn - code_rn, pt_miss);
		if (taken != (long)vmlog_pgn)
			pr_warn("vmlog: pt_protect — host took %ld of %u pages; page tables are NOT protected (kvm-intel eptad=0?)\n",
				taken, vmlog_pgn);
	}
	/* Stage 2.  Only on top of a complete stage 1: a root check that leads to
	 * unlocked lower tables would claim a protection that is not there. */
	if (cr3_protect) {
		long r = -EINVAL;

		if (pt_protect)
			pr_info("vmlog: cr3_protect — PTI user tables: +%u pages, +%u entries; top-level index %d, tables 0x%llx / 0x%llx\n",
				vmlog_pgn - kern_pgn, rn - kern_rn, vmlog_cr3g_idx,
				vmlog_cr3g_tbl[0], vmlog_cr3g_tbl[1]);
		if (pt_protect && !pt_miss && !vmlog_cr3g_bad && vmlog_cr3g_idx >= 0 &&
		    taken == (long)vmlog_pgn)
			r = vmlog_vmcall3(VMCALL_SET_CR3_PROT, (u64)vmlog_cr3g_idx,
					  vmlog_cr3g_tbl[0], vmlog_cr3g_tbl[1]);
		if (r)
			pr_err("vmlog: cr3_protect — NOT armed (err %ld; pt_protect=%d miss=%u model_ok=%d taken=%ld/%u). Host needs kvm-intel eptad=0 nested=0.\n",
			       r, pt_protect, pt_miss, !vmlog_cr3g_bad, taken, vmlog_pgn);
		else
			pr_info("vmlog: cr3_protect armed — host checks every CR3 load\n");
	}
	/* The host copied the page list into its own wp_gpa_list, so the guest no
	 * longer needs vmlog_pglist: UNSET_PROT (clean or vmexit) is host-tracked and
	 * takes no page list.  Free it now — nothing references it afterward. */
	free_page((unsigned long)vmlog_pglist);
	vmlog_pglist = NULL;
	return 0;
err:
	if (vmlog_pglist) { free_page((unsigned long)vmlog_pglist); vmlog_pglist = NULL; }
	if (rl) free_pages((unsigned long)rl, VMLOG_RL_ORDER);
	return i;
}

static __maybe_unused void vmlog_self_unprotect(void)
{
	/* ONE-SHOT UNSET_PROT (103): host walks its own wp_gpa_list to remove all
	 * WP + XOM + exact ranges — no guest page list needed.  (vmexit control uses
	 * this on unload; vmlog's moduleless teardown is done by clean_vmlog.) */
	vmlog_vmcall(VMCALL_UNSET_PROT, 0, 0);
	pr_info("vmlog: self_protect disarmed\n");
}


static int __init vmlog_init(void)
{
	int ret;

	/* No BTF kfunc registration: the direct_hook trigger layer is in-module, so
	 * nothing in the XOM region is resolved by name — the entire region is
	 * symbol-less. (BPF-hook builds are gone.) */

	/* Self-contained bring-up, all from internal &-references (no kallsyms):
	 *   1. EPT[1] + data pages (VMCALL 101)
	 *   2. protection over those pages (VMCALL 102, needs the pages from 1)
	 * (protection uses the region params).
	 * XOM symbols are hidden at BUILD time — the Makefile strips every
	 * .vmfunc_critical symbol with no exception, and the bring-up helpers
	 * live in freed .init.text — so no runtime kallsyms scrub is needed. */

#ifndef VMEXIT_CONTROL
	/* Moduleless self-copy (single action, always on): relocate the XOM region to
	 * a persistent block FIRST, so every subsequent address (EPT[1] stub, hook
	 * trampolines, self-protection extent) is computed against the
	 * copy via xom_map().  Must run before setup_ept so VMCALL 101 patches the
	 * COPY's stub.  (VMexit control has no EPT / no moduleless goal — never copies.) */
	if (self_copy) {
		ret = vmlog_self_copy();
		if (ret)
			return ret;
	} else {
		/* In-place variant.  vmlog_self_copy() does three things, and skipping
		 * it silently skipped all three: it copies, it seals each trampoline's
		 * fbody target while the destination is still writable, and it sets the
		 * region extent that self-protection and the EPT stub are computed
		 * from.  Only the copy is optional -- do the other two here.
		 *   - extent: without it, xom_orig_base/xom_region_size stay 0 and the
		 *     protection is applied from address 0, which faulted the kernel's
		 *     own text (observed on BOTH 6.6 and 6.9).
		 *   - fbody seal: the trampolines must still be bound to a fixed fentry
		 *     continuation or the stack-forge defence is absent.  In place, the
		 *     module text is still writable at this point (set_memory_ro has
		 *     not run yet), and src == dst so the binding is identity-mapped. */
		unsigned long xbase = (unsigned long)(void *)&vfd_xom_start & PAGE_MASK;
		unsigned long xend  = ((unsigned long)vfd_xom_end + PAGE_SIZE - 1) & PAGE_MASK;

		int (*p_set_memory_rw)(unsigned long, int);
		int (*p_set_memory_ro)(unsigned long, int);
		unsigned long npg_ip;

		if (vfd_kln_resolve())
			return -ENOENT;
		npg_ip = (xend - xbase) >> PAGE_SHIFT;
		p_set_memory_rw = (void *)vfd_kln_fn("set_memory_rw");
		p_set_memory_ro = (void *)vfd_kln_fn("set_memory_ro");
		if (!p_set_memory_rw || !p_set_memory_ro) {
			pr_err("vmlog: in-place seal needs set_memory_rw/ro\n");
			return -ENOSYS;
		}
		/* The copy path gets its writable window for free: module_alloc returns
		 * fresh RW memory, so xom_bind_fbody() can stamp each trampoline's
		 * fbody rel32 before anything is sealed.  In place there is no such
		 * window -- module text is already RO under STRICT_MODULE_RWX, and
		 * writing the sentinel faults in xom_patch_sentinel().  Open one
		 * explicitly, seal, then close it again. */
		p_set_memory_rw(xbase, npg_ip);
		xom_bind_fbody((void *)xbase, xbase);   /* src == dst: in-place seal */
		p_set_memory_ro(xbase, npg_ip);
		/* set_memory_rw() CLEARS the X bit (W^X), and set_memory_ro() does not
		 * put it back -- the page ends RO+NX and the very first call into a
		 * trampoline takes an instruction-fetch fault ("PTE 0").  The copy path
		 * calls both ro and x for exactly this reason; the in-place path must
		 * too.  Missing this cost three misdiagnoses. */
		{
			int (*p_set_memory_x)(unsigned long, int) =
				(void *)vfd_kln_fn("set_memory_x");
			if (!p_set_memory_x) {
				pr_err("vmlog: in-place needs set_memory_x\n");
				return -ENOSYS;
			}
			p_set_memory_x(xbase, npg_ip);
		}
		xom_orig_base   = xbase;
		xom_region_size = xend - xbase;
		xom_copy_base   = NULL;                 /* xom_map() stays identity */
		pr_info("vmlog: self_copy=0 — XOM in place at %p, %lu bytes (%lu pg)\n",
			(void *)xbase, xom_region_size, xom_region_size >> PAGE_SHIFT);
	}

	ret = vmlog_setup_ept();
	if (ret)
		return ret;
#else
	/* VMexit control: delivery is a no-op VMCALL 200 (see xom_vmfunc), so
	 * there is no EPT[1]/bounce-CR3 to bring up. Reference the (now unused)
	 * bring-up helpers so -Wunused-function / CONFIG_WERROR stays quiet; their
	 * bodies live in freed .init.text and never run. */
	(void)vmlog_setup_ept;
	(void)vmlog_self_copy;   /* VMexit never self-copies */
#endif

	/* Direct-call XOM trampolines: fully-protected chain (no shared dispatch).
	 * hook_mode picks the coverage (all=default 99 | sys=86 no-kern); unselected is
	 * never armed. Loader/BPF-independent: no eBPF program or loader can detach them. */
	if (direct_hook) {
		ret = vmlog_parse_mode();
		if (ret)
			return ret;
		ret = vmlog_register_all();
		if (ret)
			return ret;
		/* Single-module self-protection: WP the hook 5B + XOM region now that
		 * the hooks are registered.  Must be AFTER register (the 5B is the
		 * fentry-patched call site) and BEFORE we return. No loader needed. */
		if (self_protect) {
			ret = vmlog_self_protect();
			if (ret)
				return ret;
		}
	}

#ifdef VMEXIT_CONTROL
	pr_info("vmexit: bring-up complete (VMCALL-200 delivery, no EPT%s; XOM symbols build-stripped)\n",
		direct_hook ? (self_protect ? " + direct_hook + self_protect" : " + direct_hook") : "");
#else
	pr_info("vmlog: bring-up complete (EPT%s; XOM symbols build-stripped)\n",
		direct_hook ? (self_protect ? " + direct_hook + self_protect" : " + direct_hook") : "");
#endif
	return 0;
}

static void __exit vmlog_exit(void)
{
#ifdef VMEXIT_CONTROL
	/* VMexit control unloads CLEANLY (no moduleless survival, no persistent copy):
	 * unprotect (WP off first so the fentry text-poke in unregister does not #GP)
	 * then unregister the hooks — rmmod vmexit is a full stop. */
	if (direct_hook) {
		if (self_protect)
			vmlog_self_unprotect();
		vmlog_unregister_all();   /* unregisters + kfree()s each individual ops */
	}
	pr_info("vmexit: unloaded (hooks off)\n");
#else
	/* Moduleless unload: leave EVERYTHING active — the persistent kcalloc'd
	 * vmlog_ops, the module_alloc'd XOM copy, the WP+XOM self-protection, and
	 * EPT[1].  All of it lives OUTSIDE this module's freed memory, so the hooks
	 * keep firing from the copy with no module present.  The full teardown
	 * (unprotect -> unregister -> free copy -> EPT teardown) is done later by
	 * clean_vmlog, which retrieves the state from the host.  Doing any of it here
	 * would both defeat moduleless survival AND race an in-flight crossing
	 * (EPT[1]/bounce-CR3) — the original teardown triple-fault. */
	pr_info("vmlog: unloaded — hooks/XOM/EPT[1] left active (moduleless; load clean_vmlog to tear down)\n");
#endif
}

module_init(vmlog_init);
module_exit(vmlog_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("VMLog: single-module XOM log-gen region + xom_vmfunc crossing stub + in-module hooks + self-protection");
