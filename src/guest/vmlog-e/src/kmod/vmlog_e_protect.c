// SPDX-License-Identifier: GPL-2.0
/*
 * vmlog_e_protect.c — asking the host to protect what does the recording.
 *
 * WHAT IS BEING PROTECTED, AND WHY IT IS TWO DIFFERENT THINGS
 *
 *   The recorder is in two pieces and they are not equally protectable.
 *
 *   The kfunc and the crossing stub live in this module's own text, and nothing
 *   else needs to be on the same pages, so they can be made execute-only: the
 *   host's `xom` class clears R and W in EPT and leaves X, so calls still work
 *   and a write injects #GP.  This is the same class VMLog puts its recorder
 *   in.  The rest of the module's text is deliberately left alone.
 *
 *   The eBPF programs do not.  Since bpf_jit_binary_pack_alloc the JIT puts
 *   many programs into one shared allocation and writes them with
 *   text_poke_copy, so our program's bytes sit on a page with other tenants —
 *   seccomp filters, whatever else the system loaded.  Execute-only would break
 *   them, and so would a plain write-protect: on 6.8 a page write-protected
 *   without an exact range took sshd down when seccomp JITed into it.  The host
 *   already has the class this needs: a WP page that also carries a byte-exact
 *   range denies writes *inside* the range and emulates writes outside it.
 *
 *   So: kfunc and stub -> xom.  Program text -> wp+exact.  That asymmetry is
 *   not an implementation shortcut, it is what attaching through the JIT costs.
 *
 * WHAT IT DOES NOT PROTECT
 *
 *   Tamper, not teardown.  Nothing here stops the link being destroyed, the
 *   tracepoint being disabled, or the program array entry being replaced.
 *   VMLog has the same exposure and it is a separate axis of the threat model.
 *
 * HOW THE ADDRESSES ARRIVE
 *
 *   A module cannot resolve a BPF program fd — bpf_prog_get is not exported,
 *   only bpf_prog_put and bpf_prog_inc are.  The loader can: it asks the kernel
 *   with bpf_prog_get_info_by_fd, which reports jited_ksyms and jited_prog_len
 *   to a caller the kernel trusts with kernel addresses, and writes them here
 *   the same way it writes the scratch map's fd.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mm.h>
#include <linux/pgtable.h>
#include <asm/pgtable.h>
#include <asm/tlbflush.h>
#include <asm/mem_encrypt.h>

#include "vmlog_e.h"
#include "vmlog_e_crossing.h"
#include "vmlog_abi.h"
#include "vmlog_e_protect.h"

#define TAG "vmlog-e: "

/*
 * Guest virtual to guest physical, by walking this CPU's page tables.
 *
 * The host's protection list is in guest-physical terms because that is what an
 * EPT entry is keyed by, and a module has no other way to name a page to it.
 * Ported from vmlog.c's vfd_gva_to_gpa; the large-page cases matter because
 * module text and the BPF pack can both be backed by one.
 */
static u64 ve_gva_to_gpa(unsigned long gva)
{
	unsigned long cr3 = __read_cr3() & ~0xFFFUL;
	pgd_t *pgd = (pgd_t *)__va(cr3) + pgd_index(gva);
	p4d_t *p4d; pud_t *pud; pmd_t *pmd; pte_t *pte; u64 raw;

	if (pgd_none(*pgd) || pgd_bad(*pgd)) return 0;
	p4d = p4d_offset(pgd, gva);
	if (p4d_none(*p4d) || p4d_bad(*p4d)) return 0;
	pud = pud_offset(p4d, gva);
	if (pud_none(*pud)) return 0;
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

/* VMCALL 102 takes two arrays, so it needs four registers rather than two. */
static long ve_vmcall4(unsigned int nr, u64 rbx, u32 rcx, u64 rdx, u32 rsi)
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

static long ve_vmcall2(unsigned int nr, u64 rbx, u32 rcx)
{
	long ret;

	asm volatile("mov %1, %%rax\n\t mov %2, %%rbx\n\t mov %3, %%rcx\n\t"
		     "vmcall\n\t mov %%rax, %0\n\t"
		     : "=r"(ret)
		     : "r"((unsigned long)nr), "r"(rbx), "r"((unsigned long)rcx)
		     : "rax", "rbx", "rcx", "memory");
	return ret;
}

/* One GPA range, as VMCALL 102 wants it. */
struct ve_range { u64 start, end; };

/*
 * The execute-only region: the two functions a record actually passes through.
 *
 * The kfunc a BPF program calls, and the crossing stub the kfunc calls to reach
 * the host domain.  Not the module's whole text — the proc interface, this file
 * and what is left of the diagnostics are control plane, are not on the path a
 * record takes, and making them unreadable only means that anything with a
 * legitimate reason to read or patch them faults.
 *
 * The two are not adjacent and their order is the linker's, so the region is the
 * span between them.  Their lengths come from kallsyms, which is the only way a
 * module can ask how long one of its own functions is; a guess that came up
 * short would leave the tail of the kfunc unprotected, so a failed lookup falls
 * back to a whole page rather than to nothing.
 */
extern int bpf_vmlog_emit(__u32 n_chunks);
void vmlog_e_xom_end(void);

/*
 * The programs the loader registered, before anything is armed.
 *
 * Held rather than acted on one at a time because VMCALL 102 is one-shot: the
 * host takes a page list and a range list together, and a second call would
 * have to repeat everything the first one said.
 */
#define VL_MAX_PROGS 8
static struct { u64 addr; u32 len; } ve_progs[VL_MAX_PROGS];
static u32 ve_prog_n;
static bool ve_armed;

int ve_protect_add_prog(u64 addr, u32 len)
{
	if (ve_armed)
		return -EBUSY;
	if (ve_prog_n >= VL_MAX_PROGS)
		return -ENOSPC;
	if (!addr || !len)
		return -EINVAL;
	ve_progs[ve_prog_n].addr = addr;
	ve_progs[ve_prog_n].len  = len;
	ve_prog_n++;
	return 0;
}

/* Add a page to the list unless it is already there, keeping the flag that was
 * asked for first: a page named both xom and wp must not be downgraded. */
static void ve_add_page(u64 *list, u32 *n, u32 max, u64 gpa, u64 flag)
{
	u64 page = gpa & PAGE_MASK;
	u32 i;

	if (!gpa || *n >= max)
		return;
	for (i = 0; i < *n; i++)
		if ((list[i] & PAGE_MASK) == page)
			return;
	list[(*n)++] = page | flag;
}

int ve_protect_arm(void)
{
	u64 *pages;
	struct ve_range *ranges;
	unsigned long a, tbase, tend;
	u32 pn = 0, rn = 0, i;
	int ret = 0;

	if (ve_armed)
		return -EBUSY;

	pages  = (u64 *)__get_free_page(GFP_KERNEL);
	ranges = (struct ve_range *)__get_free_page(GFP_KERNEL);
	if (!pages || !ranges) { ret = -ENOMEM; goto out; }

	/*
	 * The recording path in this module, execute-only.
	 *
	 * Two functions, not the whole module: the kfunc a program calls to deliver
	 * a record, and the crossing stub the kfunc calls to get it into the host
	 * domain.  Everything else here — the proc interface, this file, what is
	 * left of the diagnostics — is control plane, is not on the path a record
	 * takes, and gains nothing from being unreadable.  Protecting the module
	 * text wholesale also meant that anything legitimately reading or patching
	 * an unrelated function in it would fault.
	 *
	 * Page granularity is the residue and it is stated rather than hidden: EPT
	 * permissions are per page, so whatever the linker put on the same pages is
	 * covered too.  The extent below is placed to make that as small as the
	 * linker allows.
	 */
	tbase = (unsigned long)&bpf_vmlog_emit & PAGE_MASK;
	/* Down to the marker's page, not into it: the marker is page-aligned, so
	 * this is exactly the pages the kfunc occupies. */
	tend  = (unsigned long)&vmlog_e_xom_end & PAGE_MASK;
	for (a = tbase; a < tend; a += PAGE_SIZE)
		ve_add_page(pages, &pn, PAGE_SIZE / sizeof(*pages),
			    ve_gva_to_gpa(a), VMLOG_XOM_FLAG);
	/* The stub is its own page by construction — .vmfunc_critical, aligned to
	 * 4096, because the host patches its bounce-CR3 immediate at a fixed page
	 * offset — so one page is exactly it. */
	ve_add_page(pages, &pn, PAGE_SIZE / sizeof(*pages),
		    ve_gva_to_gpa((unsigned long)&vmlog_e_crossing),
		    VMLOG_XOM_FLAG);

	/*
	 * Each program's bytes as an exact range, and the pages they sit on as
	 * plain WP.  A write inside a range is denied; a write elsewhere on the
	 * page — another program being JITed into the same pack — is emulated and
	 * allowed to proceed.  Without the range the page would be WP-only, which
	 * is the shape that took sshd down on 6.8.
	 *
	 * A program can straddle a page boundary, so every page it covers is
	 * named, and the range is expressed per page: the host compares a fault's
	 * GPA against the ranges, and a range in guest-virtual terms would mean
	 * nothing to it.
	 */
	for (i = 0; i < ve_prog_n; i++) {
		unsigned long s = (unsigned long)ve_progs[i].addr;
		unsigned long e = s + ve_progs[i].len;

		for (a = s & PAGE_MASK; a < e; a += PAGE_SIZE) {
			u64 gpa = ve_gva_to_gpa(a);
			unsigned long lo = max(a, s);
			unsigned long hi = min(a + PAGE_SIZE, e);

			if (!gpa) {
				pr_warn(TAG "prog[%u]: no mapping for 0x%lx\n", i, a);
				continue;
			}
			ve_add_page(pages, &pn, PAGE_SIZE / sizeof(*pages), gpa, 0);
			if (rn < PAGE_SIZE / sizeof(*ranges)) {
				ranges[rn].start = (gpa & PAGE_MASK) | (lo & ~PAGE_MASK);
				ranges[rn].end   = (gpa & PAGE_MASK) + (hi - (a & PAGE_MASK));
				rn++;
			}
		}
	}

	if (!pn) { ret = -ENODEV; goto out; }

	ret = (int)ve_vmcall4(VMCALL_SET_PROT,
			      ve_gva_to_gpa((unsigned long)pages), pn,
			      ve_gva_to_gpa((unsigned long)ranges), rn);
	if (ret < 0) {
		pr_err(TAG "VMCALL %d SET_PROT failed: %d\n", VMCALL_SET_PROT, ret);
		goto out;
	}
	ve_armed = true;
	pr_info(TAG "protection armed — kfunc+stub xom (%lu B + 1 page), %u prog range(s), %u page(s) total\n",
		tend - tbase, rn, pn);
	ret = 0;
out:
	/* The host copied both lists into its own state; nothing here is
	 * referenced afterwards, and UNSET takes no arguments. */
	free_page((unsigned long)pages);
	free_page((unsigned long)ranges);
	return ret;
}

void ve_protect_disarm(void)
{
	if (!ve_armed)
		return;
	/*
	 * Before the text this is protecting is freed.  A page the host still has
	 * write-tracked after the guest has reused it for something else traps on
	 * every write to whatever moved in.
	 */
	ve_vmcall2(VMCALL_UNSET_PROT, 0, 0);
	ve_armed = false;
	ve_prog_n = 0;
	pr_info(TAG "protection removed\n");
}

bool ve_protect_is_armed(void)
{
	return ve_armed;
}
