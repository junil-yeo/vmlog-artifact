/* SPDX-License-Identifier: GPL-2.0 */
/*
 * logger_trampoline.S — EPT[1] logger_trampoline hot path
 *
 * This file assembles to a single 4KB page image (logger_trampoline image).
 * The host fills the logger_trampoline page HPA it pre-allocates with 0xCC,
 * copies only the EPT[1]-active span [VMFUNC_STUB_ENTRY_END_OFF,
 * VMFUNC_RETURN_ANCHOR_OFF) to page offset off = stub_gva & 0xFFF, then patches
 * the wrap-cap imm32 at logger_trampoline_cap_patch+3.  Offsets below are
 * image-relative; in the live page they are shifted by off.  At runtime the
 * CPU only ever fetches these bytes when operating in EPT[1] view (i.e. after
 * vmfunc(1) has been executed).
 *
 * ── EPT[1] logger_trampoline page layout ─────────────────────────────────
 *  [0x000..0x01D]  0xCC fill  (mirrors stub-page entry, never fetched in EPT[1])
 *  [0x01E..0x0FF]  logger_trampoline hot path: ingress ring write
 *  [0x100..0x102]  exit_site: vmfunc(0) = 0x0F 0x01 0xD4
 *  [0x103..0xFFF]  0xCC fill, not executed in EPT[1]
 *
 * EPT[0] stub page return anchor lives at VMFUNC_RETURN_ANCHOR_OFF: btsq; mov %r10,%cr3; ret.
 * The 0xCC region there in EPT[1] is not the return anchor itself.
 * ─────────────────────────────────────────────────────────────────────────
 *
 * ── Register convention on entry to after_vmfunc1 (0x01E) ────────────────
 *   rdi  = c0 = BPF_chunk[0..7]
 *   rsi  = c1 = BPF_chunk[8..15]
 *   rdx  = c2 = BPF_chunk[16..23]
 *   r9   = c3 = BPF_chunk[24..31]  (stub saved rcx → r9 before vmfunc(1))
 *   r8   = c4 = BPF_chunk[32..39]
 *   r10  = orig_cr3      (stub saved CR3)
 *   rcx  = 1             (stale vmfunc(1) setup value, free to reuse)
 *   rax  = 0             (stale vmfunc(1) setup value, free to reuse)
 *   r11  = undefined     (free)
 *   rbx,rbp,r12-r15 = callee-saved; the C record builders that call
 *                         xom_emitter (SysV call; xom_emitter is a naked
 *                         pass-through to xom_vmfunc) expect them unchanged.
 *                         Hot path MUST NOT touch these registers.
 *
 * ── No stack usage ────────────────────────────────────────────────────────
 * All temporaries live in the above caller-saved GPRs.  The bounce PT
 * does not map any stack page, so any push/pop would fault in EPT[1].
 *
 * ── Per-vCPU data page (DATA_GVA, per-vCPU HPA) ─────────────
 *   Slots and offsets are the DATA_*_OFF defines in vmlog_abi.h; this hot path
 *   reaches them by name.  trans_counter takes an addq $1 on success.
 *
 * ── per-vCPU ingress buffer (INGRESS_BUF_GVA, per-vCPU HPA) ───────
 *   offset 0x000  tail  u32  (host flusher advances this)
 *   offset 0x004  head  u32  (hot path advances this)
 *   offset 0x008  ring slots, 48B each, cap-1 (CAP=INGRESS_RING_CAP)
 *                 each slot: [0..7] trans_header, [8..47] BPF 40B chunk
 *
 * The logger_trampoline producer advances the physical per-vCPU ingress ring
 * using INGRESS_RING_CAP (21845 = 1024 KB / 48 B) as the assembled default.
 * kvm-intel's ingress_ring_size_kb (0644) patches the wrap cap at
 * logger_trampoline_cap_patch, both at VM setup (vmcall_setup_ept) and live.
 * The flusher's ingress_ring_size_kb (0444, load-time) must match it.
 * ─────────────────────────────────────────────────────────────────────────
 */

#include <linux/linkage.h>
#include "vmlog_abi.h"

.section .logger_trampoline, "ax"
.balign 4096

SYM_DATA_START(logger_trampoline_image)

/* ── [0x000..0x01D] mirror padding — never executed in EPT[1] ────────── */
	.skip VMFUNC_STUB_ENTRY_END_OFF, 0xCC

/* ── [0x01E] after_vmfunc1: hot path entry ─────────────────────────────── */

	/*
	 * Spill orig_cr3 to the per-vCPU data page.
	 *
	 * Every crossing writes its record unconditionally; the crossing routine's
	 * address is hidden by the execute-only XOM region, not by a check here.
	 * BPF chunk word c2 (rdx) moves to r11 because rdx becomes the ingress-ring
	 * base. r10 (orig CR3) is spilled to DATA_SAVED_CR3_OFF here, reused as
	 * next_head scratch, and reloaded from the data page before exit
	 * (.Lcr3_reload).
	 */
	movabs $DATA_GVA, %rax
	movq  %r10, DATA_SAVED_CR3_OFF(%rax)

	movq  %rdx, %r11                    /* r11 = c2  (ring write expects it here) */

.Lring_write:
	/*
	 * Write the 48B physical slot to the per-vCPU ingress buffer.
	 *
	 * Registers here (BPF chunk words as the stub left them):
	 *   rdi = c0 = BPF_chunk[0..7]
	 *   rsi = c1 = BPF_chunk[8..15]
	 *   r11 = c2 = BPF_chunk[16..23]
	 *   r9  = c3 = BPF_chunk[24..31]
	 *   r8  = c4 = BPF_chunk[32..39]
	 *   rax, rcx, rdx, r10 = scratch
	 *
	 * Ring layout: tail@+0(u32), head@+4(u32), slots from +8, 48B each.
	 * Each slot: [0..7] trans_header (trans_counter++ only after full-check pass),
	 *            [8..47] BPF_chunk (c0..c4 u64 words).
	 */
	movabs $INGRESS_BUF_GVA, %rdx

	movl  0(%rdx), %eax                 /* eax = tail                       */
	movl  4(%rdx), %ecx                 /* ecx = head                       */
	leal  1(%ecx), %r10d                /* r10d = next_head = head + 1      */
	/*
	 * Runtime-patchable wrap cap (ingress ring size
	 * is tuned live via kvm-intel ingress_ring_size_kb sysfs, which re-patches
	 * the imm32 below). Two safety requirements for a live patch that a
	 * running vCPU may observe mid-flight:
	 *   (1) imm32 must be 4-byte aligned so the host's u32 store is atomic
	 *       (no torn read of a giant/garbage cap). We force cap_patch % 4 == 1
	 *       via .p2align + a 1-byte nop, so the imm32 at (cap_patch+3) is 4B-aligned.
	 *   (2) wrap uses `jb` (unsigned next_head < cap → no wrap) instead of the
	 *       old `jne` (== cap). If a cap SHRINK ever leaves head already past
	 *       the new cap, `jne` would never match and head would run off the end
	 *       of the 1MB physical ingress page (host memory corruption). `jb`
	 *       self-heals: any next_head >= cap wraps to 0. Normal steady-state
	 *       (head increments by 1) still hits cap exactly, so behavior is
	 *       identical when no resize is in flight.
	 */
	.p2align 2, 0x90                    /* align to 4; pad with NOP (0x90)   */
	nop                                 /* +1 byte: cap_patch lands at (4k)+1 */
.global logger_trampoline_cap_patch
logger_trampoline_cap_patch:
	cmpl  $INGRESS_RING_CAP, %r10d
	jb    .Lno_wrap                     /* next_head < cap → no wrap         */
	xorl  %r10d, %r10d                  /* next_head >= cap → wrap to 0      */
.Lno_wrap:
	cmpl  %eax, %r10d                   /* full? next_head == tail          */
	je    .Lring_full

.Ldo_write:
	imulq $(SLOT_SIZE), %rcx, %rcx   /* head * 48                    */
	leaq  INGRESS_BUF_HDR_SIZE(%rdx,%rcx), %rcx /* slot_ptr         */

	movabs $DATA_GVA, %rax
	addq  $1, DATA_TRANS_HEADER_OFF(%rax) /* seq56++ in trans_counter; vCPU byte preinit */
	movq  DATA_TRANS_HEADER_OFF(%rax), %rax
	movq  %rax, 0(%rcx)                            /* trans_header @ slot+0 */
	movq  %rdi,  TRANS_HEADER_SIZE(%rcx)          /* c0 @ +8 */
	movq  %rsi,  (TRANS_HEADER_SIZE + 8)(%rcx)    /* c1 @ +16 */
	movq  %r11,  (TRANS_HEADER_SIZE + 16)(%rcx)   /* c2 @ +24 */
	movq  %r9,   (TRANS_HEADER_SIZE + 24)(%rcx)   /* c3 @ +32 */
	movq  %r8,   (TRANS_HEADER_SIZE + 32)(%rcx)   /* c4 @ +40 */

	movl  %r10d, 4(%rdx)               /* advance head to next_head        */
	jmp   .Lcr3_reload

.Lring_full:
	movabs $DATA_GVA, %rax
	addq  $1, DATA_RING_FULL_OFF(%rax)  /* ring_full_count++ (stall, not drop) */
	movabs $INGRESS_BUF_GVA, %rdx          /* restore rdx for tail re-reads       */

.Lring_spin:
	pause
	movl  0(%rdx), %eax                    /* re-read tail                        */
	cmpl  %eax, %r10d                      /* next_head == tail? (still full)     */
	je    .Lring_spin
	jmp   .Ldo_write                       /* space available → commit record     */

	/*
	 * Reload saved CR3 from the data page, then exit EPT[1].
	 */
.Lcr3_reload:
	movabs $DATA_GVA, %rax
	movq  DATA_SAVED_CR3_OFF(%rax), %r10
	jmp   .Lexit_setup

	/*
	 * exit_setup: prepare vmfunc(0) back to EPT[0].
	 *
	 * CRUCIAL: `.Lexit_setup:` MUST be defined *after* the `.org` directive.
	 * VMFUNC_EXIT_SITE_OFF (0x100) is the byte offset of vmfunc(0) in this page.
	 */
	.org  (VMFUNC_EXIT_SITE_OFF - 4), 0xCC
.Lexit_setup:
	xorl  %eax, %eax
	xorl  %ecx, %ecx
	.byte 0x0f, 0x01, 0xd4             /* vmfunc(0) */

	.skip (0x1000 - VMFUNC_RETURN_ANCHOR_OFF), 0xCC

SYM_DATA_END(logger_trampoline_image)
