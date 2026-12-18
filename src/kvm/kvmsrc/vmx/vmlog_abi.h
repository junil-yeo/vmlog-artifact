/* SPDX-License-Identifier: GPL-2.0 */
/*
 * vmlog_abi.h — Host-centric VMLog ABI
 *
 * Host copy.  Constants shared with the guest copy
 * (src/guest/vmlog/include/vmlog_abi.h: GPAs, page/ring layout, VMCALL
 * numbers) must agree.  The record/body format lives only in the guest copy
 * (see end of file).  Host consumers: vmx.c, logger_trampoline.S,
 * vmlog_staging_buffer.c, src/flusher/vmlog_flusher.c (via -I$(KVMBUILD)/vmx).
 *
 * All GPAs/GVAs in this header are fake addresses outside guest RAM.  The
 * bounce cluster sits at 256 GB in the default layout (BPT_BASE_DEFAULT); when
 * the base is randomized it sits anywhere in [vmlog_bounce_lo, vmlog_bounce_hi)
 * (docker/run.sh: 64 GB..256 GB), so guest RAM must end below vmlog_bounce_lo.
 * These GPAs exist ONLY in the host-built EPT structures; they are
 * never registered as KVM memslots.
 *
 * Terminology:
 *   stub page (EPT[0])           — the guest collector crosses here
 *   logger_trampoline page (EPT[1]) — per-vCPU ingress buffer write hot path
 *   per-vCPU ingress buffer      — 1024 KB canonical physical ingress ring
 *                                  physical slot: [trans_header:8B][BPF_chunk:40B] = 48B
 *   per-vCPU data page        — saved_cr3, ingress write/stall counters and
 *                                  trans_counter
 *   per-VM staging ring          — host-side SPSC ring between the flusher's copy_task and write_task
 */
#ifndef _VMLOG_ABI_H
#define _VMLOG_ABI_H
 
 /* ======================================================================
  * Bounce CR3 chain: X0~X3
  *
  * X0  = BOUNCE_CR3_GPA  (PML4 root loaded into CR3)
  * X1  = BOUNCE_PUD_GPA  (PDPT/PUD page)
  * X2  = BOUNCE_PMD_GPA  (PD/PMD page)
  * X3  = BOUNCE_PTE_GPA  (PT/PTE page — only needed for 4KB mappings)
  *
  * EPT[0]: X0~X3 → guest PT HPAs  (maps stub GVA only)
  * EPT[1]: X0~X3 → host PT HPAs  (maps stub GVA + logger_trampoline / data / ingress GVAs)
  *
  * These four GPAs are spaced 4KB apart in a naturally aligned 16KB block
  * so a single PTE page (X3) can cover all four PML4-chain pages if the
  * host decides to build a 4-level hierarchy.  In practice the host builds
  * its own HPAs and just uses these as the "GPA labels".
  * ====================================================================== */
 /*
  * NOTE: All logger-trampoline GPAs must lie within the guest's maxphyaddr.
  * Most QEMU guests are 39-bit (~512 GB) so anything with bit 39 or higher
  * set causes #GP on `mov cr3, X0`.  We park the bounce/logger-trampoline
  * region at 256 GB in the default layout (the randomized base stays in
  * [vmlog_bounce_lo, vmlog_bounce_hi), see below), which is well above the
  * typical guest RAM (≤ 32 GB) and inside the 39-bit limit.
  */
#define BOUNCE_CR3_GPA    0x0000004000000000   /* X0 */
#define BOUNCE_PUD_GPA    0x0000004000001000   /* X1 */
#define BOUNCE_PMD_GPA    0x0000004000002000   /* X2 */
#define BOUNCE_PTE_GPA    0x0000004000003000   /* X3 */
 
 /* ======================================================================
  * Data / ingress GPAs (EPT[1]-only)
  *
  * DATA_GPA      — per-vCPU data page (counters + CR3 scratch).
  *   Each vCPU's EPT[1] maps this GPA to a different HPA so the hot path
  *   always writes to "its own" data page without any lock.
  * INGRESS_BUF_GPA  — per-vCPU ingress buffer (1024 KB ring).
  *   Each vCPU's EPT[1] maps this GPA to a different HPA so the hot path
  *   always writes to "its own" ingress buffer without any ID check.
  * ====================================================================== */
#define DATA_GPA             0x0000004000011000      /* per-vCPU HPA */
#define INGRESS_BUF_GPA         0x0000004000020000      /* per-vCPU HPA */

 /* ======================================================================
  * BPT_WATCH window — brute-force GVA-aliasing probe detection.
  *
  * Only BOUNCE_CR3/PUD/PMD/PTE_GPA (X0-X3, the "guest PT" used to walk the
  * bounce CR3 while still under EPT[0], before vmfunc switches views) are
  * mapped RWX in every vCPU's EPT[0] (see vacuum_map_4k() call sites in
  * vmx.c) — the CPU's own page-walker needs read+write there for A/D bits,
  * and EPT cannot distinguish "page-walk access" from "guest code doing a
  * plain load/store to the same GPA via an aliased GVA in its own page
  * tables". So a guest that already knows these 4 exact addresses gets a
  * silent, undetectable RWX hit — no EPT violation, nothing this window
  * can catch. That is a separate, unresolved problem (secrecy of the
  * constant / not this counter's job).
  *
  * What this window DOES catch: a guest that does NOT yet know the exact
  * address and is sweeping GVA aliases across physical address space to
  * find it. DATA_GPA/INGRESS_BUF_GPA above are
  * EPT[1]-only (never mapped in EPT[0] at all), and the whole neighborhood
  * around BOUNCE_CR3_GPA out to this window's edge is unmapped guest RAM
  * territory no legitimate access — demand paging or passthrough-device
  * MMIO — should ever reach (deployment precondition, not yet asserted at
  * boot: guest RAM size and any assigned device MMIO must stay clear of
  * this window). Any EPT[0] violation whose GPA lands in this window is a
  * probe attempt; every miss on the way to the real 4 addresses lands here
  * first with overwhelming probability. Sized to 1GB starting at
  * BOUNCE_CR3_GPA — deliberately far larger than the 16KB it protects, to
  * maximize the chance an in-progress sweep trips this before ever reaching
  * the real target, while remaining a small, easily-documented slice of the
  * 39-bit (512GB) guest-physical space this deployment uses (see the
  * maxphyaddr note above).
  *
  * IMPORTANT: hitting this window must produce EXACTLY the same
  * guest-visible outcome as any other unmapped GPA elsewhere (silent MMIO
  * completion via kvm_mmu_page_fault(), not an injected exception) — the
  * counter increment in vmx.c is a host-only side effect that must never
  * change control flow, or a guest could use the differing behavior as an
  * oracle for "am I inside the watched window yet".
  * ====================================================================== */
/* Window base is the runtime-randomized kvm_vmx->bounce_base (see vmx.c);
 * only the SIZE is a compile-time constant. */
#define BPT_WATCH_WINDOW_SIZE   0x0000000040000000ULL   /* 1GB */

 /* ======================================================================
  * Runtime bounce-base randomization.
  *
  * The bounce region is one contiguous cluster; all GPAs above are a FIXED
  * offset from a base. That base is RANDOMIZED per-VM at runtime by KVM,
  * within a deployment-provided safe range (vmlog_bounce_lo/hi module
  * params), so a guest-kernel attacker cannot know which GPA hole holds the
  * bounce PT (the base never transits guest memory and is never declared in
  * guest firmware). BPT_BASE_DEFAULT is the layout the constants above
  * encode, and the fallback when randomization is disabled. The actual
  * (randomized) GPA for a constant C is:
  *     kvm_vmx->bounce_base + (C - BPT_BASE_DEFAULT)
  * (see BPT_GPA() in vmx.c).
  *
  * BPT_CR3_PLACEHOLDER is the sentinel the guest stub compiles into its
  * `movabs $imm, %rax` (offset 0x09). The host verifies this sentinel is
  * present, then overwrites it with the real base at VMCALL_SET_EPT,
  * before the stub ever runs and before XOM. Kept as a bare hex literal so
  * __stringify() in the guest naked-asm produces a valid GAS immediate.
  * ====================================================================== */
#define BPT_BASE_DEFAULT      0x0000004000000000ULL
#define BPT_CR3_PLACEHOLDER   0x0000cafebabe0000
/*
 * Byte offset of the movabs imm64 within the crossing stub (pocket-relative).
 * Stub prologue:
 *   movq %cr3,%r10(4) + movq %rcx,%r9(3) + movabs opcode 48 B8(2)
 *   => imm64 begins at 0x09. Host patches BPT_CR3_PLACEHOLDER here with the
 *   real (randomized) base at setup.
 */
#define BPT_STUB_IMM_OFF      0x09   /* movabs imm64 location (cli lives at the XOM entry) */

 /* ======================================================================
  * Bounce-PT GVAs for counter / ingress access from EPT[1] hot path
  *
  * These virtual addresses live in the kernel's vmalloc hole
  * (0xffffc9... range) which is not used by any guest kernel mapping.
  * The host bounce PT maps them:
  *   DATA_GVA        → DATA_GPA        → per-vCPU data-page HPA
  *   INGRESS_BUF_GVA → INGRESS_BUF_GPA → per-vCPU ingress HPA
  *
  * The hot path in logger_trampoline.S accesses these with movabs + deref.
  * ====================================================================== */
#define DATA_GVA             0xffffc90000000000
#define INGRESS_BUF_GVA         0xffffc90000001000
 
 /* ======================================================================
  * Per-vCPU data page layout (one 4KB page at DATA_GVA)
  *   Each vCPU's EPT[1] maps this GVA to a different HPA.
  *   No lock needed — per-vCPU + cli ensures exclusive access.
  *
  * The offsets are the defines below; this note carries only what an offset
  * cannot say.
  *
  * trans_counter layout (logical u64):
  *   bits  0..55  per-vCPU seq56 (little-endian in physical bytes [0..6])
  *   bits 56..63  vcpu_id (physical byte [7])
  *   logical: trans_header = (vcpu_id << 56) | seq56
  *
  * Host initializes MAGIC and trans_counter as (vcpu_id << 56) before
  * logger_trampoline use.
  * logger_trampoline writes trans_header after incrementing trans_counter.
  * Parser must use seq56 only for same-vCPU ordering; it must not assume that
  * the first observed seq56 is zero.
  *
  * 2^56 wrap is unsupported within a single boot/logging session; the hot path
  * does not mask or prevent vCPU-byte carry.
  * ====================================================================== */
/* ASCII "VMLOGCAF" little-endian — evaluation canary, not a secret. */
#define DATA_PAGE_MAGIC           0x464143474f4c4d56
#define DATA_MAGIC_OFF            0x000   /* u64: host canary; the hot path NEVER
                                           * writes this slot, which is what makes
                                           * it a leak probe */
#define DATA_SAVED_CR3_OFF        0x008   /* u64: caller CR3 scratch, hot path */
#define DATA_RING_FULL_OFF        0x010   /* u64: ingress ring found full; stalled */
#define DATA_TRANS_HEADER_OFF     0x018   /* u64: transport counter, see above */
#define DATA_BOUNCE_PT_PROBE_OFF  0x020   /* u64: EPT[0] violation in BPT_WATCH
                                           * window; host-side write, never
                                           * touched by guest code */
#define DATA_XOM_READ_PROBE_OFF   0x028   /* u64: blocked XOM data-read faults;
                                           * host-side write */

 /* ======================================================================
  * per-vCPU ingress buffer layout (1024 KB at INGRESS_BUF_GVA)
  *
  *   Bytes [0..3]  : tail  (u32 LE) — consumed by host flusher
  *   Bytes [4..7]  : head  (u32 LE) — advanced by EPT[1] hot path
  *   Bytes [8..]   : ring slots, each SLOT_SIZE (48B) physical slot:
  *                   [0..7] trans_header = [seq56:7B][vcpu:1B] (u64 LE)
  *                   [8..47] BPF_chunk (BPF_CHUNK_SIZE bytes)
  *
  * cap-1 ring principle:
  *   RING_CAP  = 21845           (= floor((1024*1024 - 8) / 48))
  *   usable    = 21844           (= RING_CAP - 1)
  *   full condition: (head + 1) % RING_CAP == tail
  *
  * Safety invariant: max written slot index is RING_CAP-1 = 21844 (at the
  *   maximum 1024 KB ring; a live-resized cap is smaller),
  *   ends at byte 8 + 21844*48 + 47 = 1048567 — within 1 MB.
  * ====================================================================== */
#define BPF_CHUNK_SIZE          40UL
#define TRANS_HEADER_SIZE        8UL
#define SLOT_SIZE               48UL
#define INGRESS_BUF_HDR_SIZE    8UL
#define INGRESS_BUF_SIZE      (1024UL * 1024UL)  /* 1024 KB = 256 pages */
 /* RING_CAP = floor((1024*1024 - 8) / 48) = 21845 */
#define INGRESS_RING_CAP      21845U
 /* Order for alloc_pages(): 1024 KB / 4 KB = 256 = 2^8 */
#define INGRESS_PAGE_ORDER    8U
 
 /* ======================================================================
  * Stub page byte-level layout constants
  *
  * The stub (xom_vmfunc) is a ~269 B pocket at page offset off = stub_gva &
  * 0xFFF; it must not straddle a page (vmx.c rejects off +
  * VMFUNC_RETURN_ANCHOR_OFF + 16 > PAGE_SIZE).  Every offset below is relative
  * to off.
  * Both EPT[0] and EPT[1] address the same stub GPA at the same stub GVA.
  *
  * EPT[0] view (stub page HPA):
  *   [0x000 .. 0x01D]  stub entry: cr3-save + bounce-cr3-load + vmfunc(1)
  *   [0x01E .. 0x102]  0xCC padding
  *   [0x103 .. 0x10D]  return anchor (EPT[0] only): btsq + mov %r10,%cr3 + ret
  *
  * EPT[1] view (logger_trampoline page HPA):
  *   [0x000 .. 0x01D]  0xCC padding (mirrors stub entry, never fetched in EPT[1])
  *   [0x01E .. 0x0FF]  logger_trampoline hot path: per-vCPU ingress buffer write
  *   [0x100 .. 0x102]  exit_site: vmfunc(0) = 0x0F 0x01 0xD4
  *   [0x103 .. 0xFFF]  0xCC fill (not executed in EPT[1]; the return anchor is
  *                     in the EPT[0] stub view)
  *
  * Key relationship:
  *   vmfunc(1) is bytes [0x1B .. 0x1D]  →  RIP after vmfunc(1) = 0x01E
  *   EXIT_SITE_OFF = 0x100
  *   vmfunc(0) is bytes [0x100 .. 0x102] → RIP after vmfunc(0) = 0x103 = RETURN_ANCHOR_OFF
  * ====================================================================== */
 /* VMFUNC instruction offset ABI — canonical names unchanged */
#define VMFUNC_STUB_ENTRY_END_OFF    0x01E   /* RIP after vmfunc(1) in stub page (cli lives at the XOM entry, not the stub) */
#define VMFUNC_EXIT_SITE_OFF         0x100   /* offset of vmfunc(0) in logger_trampoline page */
#define VMFUNC_RETURN_ANCHOR_OFF     0x103   /* offset of return anchor in stub page */
 /* Return anchor: btsq, mov %r10,%cr3, ret, then padding out to the size below.
  * No sti -- interrupt discipline lives at the XOM entry and exit, not here.
  * Documentation of the EPT[0] anchor window [0x103..0x10D]; vmx.c bounds the
  * pocket with VMFUNC_RETURN_ANCHOR_OFF + 16 instead. */
#define VMFUNC_RETURN_ANCHOR_SIZE    11

 /* ======================================================================
  * XOM log-generation region layout  (BPF log-gen -> XOM relocation)
  *
  * The legacy path "BPF builds 40B chunk -> callq xom_vmfunc" is replaced
  * by a single contiguous execute-only (XOM) region owned by
  * vmlog.ko:
  *
  *   [ vfd_xom_start (aligned(4096), offset 0) | xom_vmfunc crossing stub
  *     pocket (~269 B, not page-aligned) | page-walk readers | xom_emitter /
  *     xom_slicer | record machinery + per-record builders | xom_dispatcher |
  *     per-hook trampolines + KF shims | vfd_xom_end ]
  *   (link-time order; self_copy may move the stub pocket to a random in-page
  *   offset at run time.)  Bring-up locates the stub via &xom_vmfunc and
  *   passes its GVA/GPA to the host (VMCALL 101). Its prologue cli /
  *   return-anchor sti are DELETED (moved to XOM entry/exit); prologue offsets
  *   pull in by 1 byte (see below).
  *
  * Entry contract:
  *   - Each hooked function's trampoline enters the region with its record_id
  *     and the raw arguments.  Both the patched call site and the trampoline
  *     itself are write-protected, which is what makes the record_id
  *     trustworthy: a caller that is neither cannot present one without first
  *     defeating that protection.
  *   - The entry does CLI, dispatches on record_id, builds each 40B chunk, and
  *     calls the crossing stub once per chunk.
  *   - CLI is held from entry through every vmfunc(1); there is therefore NO
  *     interrupt window between the (single) emit call-site and vmfunc.
  *
  * Why only the pocket offsets are fixed:
  *   Log-gen runs under EPT[0] with the process CR3, BEFORE the bounce-CR3
  *   switch, so it needs NO bounce-PT mapping and NO EPT[1] view. Only the
  *   crossing stub (cr3 save/load + vmfunc(1) + return anchor) crosses domains,
  *   and bounce PT still maps exactly one page (the crossing stub). The
  *   pocket offsets VMFUNC_EXIT_SITE_OFF (0x100) and VMFUNC_RETURN_ANCHOR_OFF
  *   (0x103) are fixed by the constants above and never move.
  *
  * One interrupt-free region:
  *   The XOM entry does ONE cli before the first chunk and ONE sti after the
  *   last, so a whole (possibly multi-chunk) record is a single interrupt-free
  *   region.  The stub carries no interrupt discipline of its own -- every hook
  *   routes through the entry.  Both sides read the offsets from the constants
  *   above (the logger places its hot path via `.skip
  *   VMFUNC_STUB_ENTRY_END_OFF`, vmx.c patches the imm at `stub_gpa +
  *   (stub_gva & 0xFFF) + BPT_STUB_IMM_OFF`), so changing one changes both with
  *   no asm edits.
  *
  * XOM constraints the log-gen object MUST obey (EPT denies data reads on
  * execute-only pages):
  *   - build with -fno-jump-tables: a switch jump table is rodata emitted into
  *     .text; on an X-only page the indirect table load faults. Use if/else or
  *     computed dispatch instead.
  *   - no data loads from the region's own text: string literals / const tables
  *     must live on a separate readable page, never on the XOM pages.
  *   - all guest-memory reads via *_nofault kernel APIs only: CLI is held, so a
  *     sleeping fault (demand paging) would BUG; nofault variants fail closed.
  *
  * The region has NO fixed page count: the guest module marks exactly the pages
  * the loader discovers at deploy time (sysfs base + ELF sh_size of
  * .vmfunc_critical), and the crossing stub is found by kallsyms symbol.
  * ====================================================================== */

 /* ======================================================================
  * VMCALL numbers
  *
  * Active crossing/protection VMCALLs are 101-104 and 107. The retired LBR
  * VMCALLs (105-106) are reserved no-ops.
  *
  * 101  VMCALL_SET_EPT      — host builds EPT[0] guest-view + EPT[1] crossing stub
  *                            in: RBX = stub GVA, RCX = stub GPA; out: RAX = 0
  * 102  VMCALL_SET_PROT     — ONE-SHOT: WP pages (XOM) + WP-exact ranges
  * 103  VMCALL_UNSET_PROT   — ONE-SHOT: remove ALL protection (host-tracked)
  * 104  VMCALL_UNSET_EPT    — tear down EPT[1] + crossing pages
  * 105  VMCALL_LBR_ENABLE   — RETIRED (reserved, no-op); LBR pipeline removed
  * 106  VMCALL_LBR_SEAL     — RETIRED (reserved, no-op); LBR pipeline removed
  * ====================================================================== */
#define VMCALL_SET_EPT       101   /* host builds EPT[0] guest-view + EPT[1] crossing stub  */
#define VMCALL_SET_PROT      102   /* ONE-SHOT: WP pages (XOM) + WP-exact ranges (MTF)      */
#define VMCALL_UNSET_PROT    103   /* ONE-SHOT: remove ALL protection (host-tracked list)   */
#define VMCALL_UNSET_EPT     104   /* tear down EPT[1] + crossing pages                     */
#define VMCALL_LBR_ENABLE    105   /* RETIRED, reserved: per-vCPU LBR passthrough           */
#define VMCALL_LBR_SEAL      106   /* RETIRED, reserved: sealed LBR whitelist               */

/*
 * 107  VMCALL_SET_CR3_PROT — arm the CR3 guard (stage 2 of the page-table
 *      defence; needs the stage-1 PT pages of VMCALL 102 and kvm-intel eptad=0).
 *        in:  RBX = top-level index every protected GVA shares (511 on x86-64)
 *             RCX = GPA of the table that entry must name (kernel)
 *             RDX = GPA of the second allowed table (PTI user tables), 0 = none
 *        out: RAX = 0, or -errno (nothing armed)
 *      From then on the host checks every root the guest loads into CR3: the
 *      entry at RBX must name one of the allowed tables, or the load is refused
 *      (#GP).  A root that passes has that entry write-locked for as long as
 *      it can be loaded without a check.  Removed by VMCALL_UNSET_PROT (103).
 */
#define VMCALL_SET_CR3_PROT  107
#define VMLOG_CR3G_MAX_TABLES 2

/*
 * VMCALL_SET_PROT / VMCALL_UNSET_PROT page-list entry encoding.
 *
 * Each entry is a page-aligned GPA (lower 12 bits = 0) with an optional
 * class flag in bit 0 (VMLOG_XOM_FLAG) or bit 1 (VMLOG_PT_FLAG).  VMX strips
 * the flags before GFN arithmetic.
 *
 *   plain GPA             — standard WP page (wp-only or wp+mtf)
 *   GPA | VMLOG_XOM_FLAG  — execute-only page (R=0, W=0, X=1 in EPT)
 */
#define VMLOG_XOM_FLAG  BIT_ULL(0)
/*   GPA | VMLOG_PT_FLAG   — guest page-table page on the walk to a protected
 *                           GVA.  Write-protected like any wp+exact page (its
 *                           protected entries arrive as 8-byte exact ranges),
 *                           with one difference: the CPU's own page walker may
 *                           set Accessed/Dirty in it, and the host performs that
 *                           update on the walker's behalf.  Needs kvm-intel
 *                           eptad=0 -- with EPT A/D on, every walk through the
 *                           page counts as a write.                            */
#define VMLOG_PT_FLAG   BIT_ULL(1)

 /* VMCALL 200: VMExit dummy benchmark path (guest VMEXIT_CONTROL build).
  * Host handler is a deliberate no-op; guest returns immediately.
  */
#define VMCALL_VMEXIT_DUMMY 200

 /* VMCALL 300: MEASUREMENT ONLY -- turn LBR on for the calling vCPU, so that
  * every VM exit stores and every VM entry loads the LBR MSR block.  It exists
  * to price what a VM-exit costs once the vCPU carries extra MSR state; nothing
  * in the VMLog pipeline uses it, and a guest that never issues it sees the
  * unmodified exit path.  Issue once per vCPU (the VMCS is per-vCPU).
  */
#define VMCALL_LBR_TEST_ENABLE 300
 
 /* Staging buffer: host-side shared staging buffer between ingress drain and disk write.
  * One ring per VM, allocated in kvm-intel.ko when the VM registers (end of
  * VMCALL 101); vzalloc'd at STAGING_MB_MAX, effective size = kvm-intel
  * staging_mb (live-resizable, must match flusher staging_mb). */
#define STAGING_MB_DEFAULT    32U
#define STAGING_MB_MIN         2U
#define STAGING_MB_MAX        64U

 /* ======================================================================
  * VMLog compressed on-disk container ABI  (zstd-framed log files)
  *
  * Rationale:
  *   Under sustained high-rate logging the host SSD's pseudo-SLC write cache
  *   exhausts (~900 MB of continuous writes on the reference SATA drive), after
  *   which durable write throughput collapses (~27 MB/s) far below the ingress
  *   push rate (~135 MB/s).  The writer thread can then no longer drain the
  *   shared staging buffer fast enough and staging_full_count rises.  Compressing
  *   each drain batch before it reaches the disk cuts the on-disk byte rate ~18x
  *   (zstd level 1 on repetitive syscall streams), keeping the writer permanently
  *   inside the fast SLC regime.  Compression is LOSSLESS: every physical slot is
  *   reproduced byte-for-byte after decompression, so the record ABI above is
  *   untouched.  This is purely a transport/container layer between the host
  *   flusher writer and the parser.
  *
  * File layout (one file per VM slot and run, append-only):
  *
  *   +------------------+-----------+-----------+     +-----------+
  *   | file_header (8B) |  frame 0  |  frame 1  | ... |  frame N  |
  *   +------------------+-----------+-----------+     +-----------+
  *
  *   file_header (8 bytes at offset 0):
  *     bytes [0..7] = VMLOG_ZSTD_FILE_MAGIC ("VMZSTD1\0", 8 bytes incl. NUL).
  *
  *     Format discrimination (parser):
  *       The legacy raw format (uncompressed) reuses these same 8 bytes as an
  *       LE u64 "written_slots" counter.  A real counter is tiny (<< 2^53) and
  *       can never collide with the magic (which as an LE u64 is ~1.4e16 and would
  *       demand ~6.3e17 bytes of log).  Therefore:
  *         first 8 bytes == VMLOG_ZSTD_FILE_MAGIC -> zstd-framed container
  *         otherwise                              -> legacy raw slot file
  *       Legacy files stay fully parseable; this container is purely additive.
  *
  *   frame (repeated until EOF):
  *
  *     frame_header (VMLOG_ZFRAME_HDR_SIZE = 24 bytes, all integers little-endian):
  *       off  0  u32   magic    = VMLOG_ZFRAME_MAGIC ('V','Z','F','R' in file order).
  *                               Per-frame sync marker; also validates alignment.
  *       off  4  u32   raw_len  = uncompressed payload length in bytes.
  *                               Invariant: raw_len % SLOT_SIZE == 0, i.e. the frame
  *                               decompresses to exactly raw_len / SLOT_SIZE whole
  *                               physical [trans_header:8B|BPF_chunk:40B] slots.
  *       off  8  u32   comp_len = length in bytes of the payload that immediately
  *                               follows this header (== raw_len when STORED).
  *       off 12  u8    method   = VMLOG_ZFRAME_METHOD_* payload codec:
  *                                 0 STORED — payload is the raw slots verbatim,
  *                                            emitted when compression did not shrink
  *                                            the batch (e.g. incompressible data).
  *                                 1 ZSTD   — payload is a single zstd frame.
  *       off 13  u8[3] reserved = 0.
  *       off 16  u32   crc32    = crc32(0, payload, comp_len) over the on-disk
  *                               payload bytes (Linux crc32(): reflected poly
  *                               0xEDB88320, seed 0, no final inversion).  This is
  *                               an integrity aid only; the codec is authoritative.
  *                               A decode MUST fail closed if decompression errors
  *                               or does not yield exactly raw_len bytes.
  *       off 20  u32   reserved2 = 0.
  *
  *     payload: comp_len bytes.  STORED -> the raw slots.  ZSTD -> one zstd frame
  *              that decodes to exactly raw_len bytes.
  *
  * Producer (host flusher writer thread):
  *   - Writes VMLOG_ZSTD_FILE_MAGIC once at file creation.
  *   - Per drain batch (<= STAGING_DRAIN_BATCH_SLOTS slots) emits exactly one frame,
  *     appended at the current EOF.  Frames are self-delimiting via comp_len, so
  *     the legacy per-batch offset-0 metadata rewrite is NOT used in this format.
  *   - Selects STORED when zstd_compress_cctx() errors or fails to shrink the batch.
  *   - fsync() is codec-agnostic: the writer flushes whole frames either way.
  *
  * Consumer (parser):
  *   - Detects the container via the file magic, then walks frames to EOF.
  *   - A trailing short/torn frame (fewer than VMLOG_ZFRAME_HDR_SIZE header bytes,
  *     or fewer than comp_len payload bytes remaining) marks a crash-truncated tail
  *     and is dropped; every preceding whole frame stays valid.
  *   - Decompresses each frame into raw slots and feeds them into the SAME physical
  *     slot decode path used for legacy files, preserving global order by same-vCPU
  *     seq exactly as before.
  *
  * Versioning: the trailing "1" in VMLOG_ZSTD_FILE_MAGIC together with the reserved
  *   header fields reserve forward-compatible expansion (e.g. per-frame dictionaries
  *   or an alternate codec) without breaking the discrimination rule above.
  * ====================================================================== */
 #define VMLOG_ZSTD_FILE_MAGIC       "VMZSTD1"     /* 8 bytes including NUL terminator */
 #define VMLOG_ZSTD_FILE_MAGIC_SIZE  8U
 #define VMLOG_ZFRAME_MAGIC          0x52465A56U   /* 'V','Z','F','R' little-endian */
 #define VMLOG_ZFRAME_HDR_SIZE       24U
 #define VMLOG_ZFRAME_OFF_MAGIC       0U
 #define VMLOG_ZFRAME_OFF_RAW_LEN     4U
 #define VMLOG_ZFRAME_OFF_COMP_LEN    8U
 #define VMLOG_ZFRAME_OFF_METHOD     12U
 #define VMLOG_ZFRAME_OFF_CRC32      16U
 #define VMLOG_ZFRAME_METHOD_STORED   0U
 #define VMLOG_ZFRAME_METHOD_ZSTD     1U
 #define VMLOG_ZSTD_LEVEL             1

 /* ======================================================================
  * Record ABI (base/body chunk format, record_id + layout enums)
  *
  * The host (kvm/vmx) transports 40-byte chunks opaquely and does NOT parse
  * them, so the record/body format is intentionally NOT duplicated here. The
  * authoritative definition lives in the guest+parser copy:
  *   src/guest/vmlog/include/vmlog_abi.h  (v2 body-stream format)
  * ====================================================================== */
#endif /* _VMLOG_ABI_H */