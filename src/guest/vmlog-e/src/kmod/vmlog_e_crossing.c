// SPDX-License-Identifier: GPL-2.0
/*
 * vmlog_e_crossing.c — the domain crossing, byte-identical to VMLog's.
 *
 * This stub is not ours to redesign.  The host locates it by address at
 * VMCALL_SET_EPT, patches the bounce-CR3 immediate into it, and lays the
 * EPT[1] logger image over the page at fixed offsets.  Changing its length or
 * its layout changes the host contract, and keeping the host identical across
 * the two front ends is what makes the comparison between them controlled.
 *
 * It carries no interrupt discipline of its own: in the production design
 * cli/sti live at the XOM entry rather than in the stub, so the stub is pure
 * crossing.  That is convenient here, because it lets the kfunc wrap a whole
 * record's worth of crossings in one interrupt-free region instead of one per
 * chunk, without touching a single byte the host depends on.
 *
 * Five 64-bit registers carry the payload.  No pointer crosses the boundary,
 * because no guest-domain address is mapped under EPT[1].
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/objtool.h>
#include "vmlog_abi.h"
#include "vmlog_e_crossing.h"

/* RIP after vmfunc(1); the entry prologue must be exactly this many bytes. */
#define VL_AFTER_VMFUNC1_OFF VMFUNC_STUB_ENTRY_END_OFF

/*
 * The byte layout of the crossing stub is an ABI: the host patches the
 * bounce-CR3 imm at page offset 0x09 and returns through the anchor at 0x103.
 * A CET-enabled build prepends a 4-byte endbr64 and shifts every one of those
 * offsets, which surfaces much later as VMCALL 101 "stub imm sentinel
 * mismatch".  The Makefile appends -fcf-protection=none after KBUILD's own
 * flags so this cannot happen; the check is here because a silent shift is a
 * far worse failure than a refused build.
 *
 * A per-function nocf_check attribute cannot stand in: GCC ignores it unless
 * -fcf-protection is on, which is the case this file rules out, and it would
 * only ever cover endbr64 on the one function it was attached to.
 */
#ifdef __CET__
#error "build the crossing with -fcf-protection=none (see this module's Makefile)"
#endif

__attribute__((naked, no_instrument_function,
	       section(".vmfunc_critical"), aligned(4096)))
void vmlog_e_crossing(__u64 c0, __u64 c1, __u64 c2, __u64 c3, __u64 c4)
{
	asm(
		/*
		 * Entry prologue, exactly VMFUNC_STUB_ENTRY_END_OFF bytes so the
		 * vmfunc(1) RIP lands where the host expects the EPT[1] image.
		 */
		"movq %cr3, %r10\n\t"          /* save kernel CR3 incl. PCID   */
		"movq %rcx, %r9\n\t"           /* stash arg3 across the switch */
		/*
		 * Sentinel: the host verifies this immediate and overwrites it
		 * with the per-VM randomized bounce-PT base at VMCALL_SET_EPT,
		 * before the stub ever runs.  The guest never learns the base.
		 */
		"movabs $" __stringify(BPT_CR3_PLACEHOLDER) ", %rax\n\t"
		"movq %rax, %cr3\n\t"
		"xorl %eax, %eax\n\t"          /* function 0: EPTP switching    */
		"movl $1, %ecx\n\t"            /* EPTP index 1 = EPT[1]         */
		".byte 0x0f, 0x01, 0xd4\n\t"   /* vmfunc                        */
		/*
		 * The EPT[1] logger image occupies this span and ends with
		 * vmfunc(0), which resumes at the return anchor below.
		 */
		".fill (" __stringify(VMFUNC_RETURN_ANCHOR_OFF) " - "
			 __stringify(VMFUNC_STUB_ENTRY_END_OFF) "), 1, 0xcc\n\t"
		/*
		 * Return anchor.  Restore the saved CR3 with bit 63 (NOFLUSH) set:
		 * the EPT[1] excursion never invalidated the kernel PCID's EPT[0]
		 * mappings, so re-flushing them is redundant and was the dominant
		 * crossing cost.  Requires guest CR4.PCIDE=1, which the host checks.
		 */
		"btsq $63, %r10\n\t"
		".byte 0x41, 0x0f, 0x22, 0xda\n\t"  /* mov %r10, %cr3 */
		"ret\n\t"
		".balign 4096, 0xcc\n\t"
	);
}
STACK_FRAME_NON_STANDARD(vmlog_e_crossing);
