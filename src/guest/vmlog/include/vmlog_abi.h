/* SPDX-License-Identifier: GPL-2.0 */
/*
 * vmlog_abi.h — Host-centric VMLog ABI
 *
 * Single source of truth shared between:
 *   - Host:  src/kvm/kvmsrc/vmx/vmx.c + logger_trampoline.S
 *   - Guest: src/guest/vmlog/src/vmlog.c (via src/guest/vmlog/include/)
 *
 * All GPAs/GVAs in this header are fake addresses outside guest RAM: the
 * bounce cluster is parked at 256 GB, above any guest RAM this deployment
 * gives out and inside the 39-bit guest-physical limit (see the maxphyaddr
 * note below).  These GPAs exist ONLY in the host-built EPT structures; they
 * are never registered as KVM memslots.
 *
 * Terminology:
 *   stub page (EPT[0])           — the guest collector crosses here
 *   logger_trampoline page (EPT[1]) — per-vCPU ingress buffer write hot path
 *   per-vCPU ingress buffer      — 1024 KB canonical physical ingress ring
 *                                  physical slot: [trans_header:8B][BPF_chunk:40B] = 48B
 *   per-vCPU data page        — saved_cr3, ingress write/stall counters and
 *                                  trans_counter
 *   shared staging buffer        — host-side SPSC buffer between flusher copy_task and writer_task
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
  * EPT[1]: X0~X3 → host PT HPAs  (maps stub GVA + logger_trampoline / counter / ingress GVAs)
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
  * region at 256 GB which is well above the typical guest RAM (≤ 32 GB) and
  * inside the 39-bit limit.
  */
#define BOUNCE_CR3_GPA    0x0000004000000000   /* X0 */
#define BOUNCE_PUD_GPA    0x0000004000001000   /* X1 */
#define BOUNCE_PMD_GPA    0x0000004000002000   /* X2 */
#define BOUNCE_PTE_GPA    0x0000004000003000   /* X3 */
 
 /* ======================================================================
  * Logger trampoline / counter / ingress GPAs (EPT[1]-only)
  *
  * LOGGER_TRAMPOLINE_GPA — logger_trampoline page GPA (EPT[1] hot path).
  *   In the common case the logger_trampoline image is placed at the EPT[1]
  *   view of the stub GPA, so this GPA is only needed for the PT-chain leaf
  *   entry or if the host maps the image at a separate GVA.
  *
  * DATA_GPA      — per-vCPU data page (counters + CR3 scratch).
  *   Each vCPU's EPT[1] maps this GPA to a different HPA so the hot path
  *   always writes to "its own" data page without any lock.
  * INGRESS_BUF_GPA  — per-vCPU ingress buffer (1024 KB ring).
  *   Each vCPU's EPT[1] maps this GPA to a different HPA so the hot path
  *   always writes to "its own" ingress buffer without any ID check.
  * ====================================================================== */
#define LOGGER_TRAMPOLINE_GPA   0x0000004000010000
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
  * find it. LOGGER_TRAMPOLINE/COUNTER/INGRESS_BUF_GPA above are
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
/* Window base is the runtime-randomized bounce_base (host side); only SIZE
 * is a compile-time constant. */
#define BPT_WATCH_WINDOW_SIZE   0x0000000040000000ULL   /* 1GB */

 /* ======================================================================
  * Runtime bounce-base randomization (see src/kvm/kvmsrc/vmx/vmlog_abi.h for the
  * full rationale). The bounce cluster's base is randomized per-VM by KVM
  * within a deployment-provided safe range; the guest stub compiles the
  * sentinel below into its `movabs` immediate and the host overwrites it
  * with the real base at setup (before the stub runs, before XOM). The
  * guest never learns the real base.
  * ====================================================================== */
#define BPT_BASE_DEFAULT      0x0000004000000000ULL
#define BPT_CR3_PLACEHOLDER   0x0000cafebabe0000
#define BPT_STUB_IMM_OFF      0x09   /* movabs imm64 location (cli lives at the XOM entry) */

 /* ======================================================================
  * Bounce-PT GVAs for counter / ingress access from EPT[1] hot path
  *
  * These virtual addresses live in the kernel's vmalloc hole
  * (0xffffc9... range) which is not used by any guest kernel mapping.
  * The host bounce PT maps them:
  *   GVA_COUNTER     → GPA_COUNTER     → per-vCPU counter HPA
  *   GVA_INGRESS     → GPA_INGRESS     → per-vCPU ingress HPA
  *
  * The hot path in logger_trampoline.S accesses these with movabs + deref.
  * ====================================================================== */
 /* Note: no ULL suffix so this header is usable from both C and GAS (.S).
  * On 64-bit kernel these values are promoted to unsigned long long by context. */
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
  * Safety invariant: max written slot index is RING_CAP-2 = 21843,
  *   ends at byte 8 + 21843*48 + 47 = 1048575 — within 1 MB.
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
  * The stub (xom_vmfunc) occupies exactly one 4KB page.
  * Both EPT[0] and EPT[1] address the same stub GPA at the same stub GVA.
  *
  * EPT[0] view (stub page HPA):
  *   [0x000 .. 0x01E]  stub entry: cli + cr3-save + bounce-cr3-load + vmfunc(1)
  *   [0x01F .. 0x102]  0xCC padding
  *   [0x103 .. 0x10D]  return anchor (EPT[0] only): btsq + mov %r10,%cr3 + ret
  *
  * EPT[1] view (logger_trampoline page HPA):
  *   [0x000 .. 0x01E]  0xCC padding (mirrors stub entry, never fetched in EPT[1])
  *   [0x01F .. 0x0FF]  logger_trampoline hot path: per-vCPU ingress buffer write
  *   [0x100 .. 0x102]  exit_site: vmfunc(0) = 0x0F 0x01 0xD4
  *   [0x103 .. 0xFFF]  return anchor, then 0xCC fill
  *
  * Key relationship:
  *   vmfunc(1) is bytes [0x1C .. 0x1E]  →  RIP after vmfunc(1) = 0x01F
  *   EXIT_SITE_OFF = 0x100
  *   vmfunc(0) is bytes [0x100 .. 0x102] → RIP after vmfunc(0) = 0x103 = RETURN_ANCHOR_OFF
  * ====================================================================== */
 /* VMFUNC instruction offset ABI — canonical names unchanged */
#define VMFUNC_STUB_ENTRY_END_OFF    0x01E   /* RIP after vmfunc(1) in stub page (cli lives at the XOM entry, not the stub) */
#define VMFUNC_EXIT_SITE_OFF         0x100   /* offset of vmfunc(0) in logger_trampoline page */
#define VMFUNC_RETURN_ANCHOR_OFF     0x103   /* offset of return anchor in stub page */
 /* Return anchor: btsq, mov %r10,%cr3, ret, then padding out to the size below.
  * No sti -- interrupt discipline lives at the XOM entry and exit, not here. */
#define VMFUNC_RETURN_ANCHOR_SIZE    11

 /* ======================================================================
  * XOM log-generation region layout
  *
  * Log generation is a single contiguous execute-only (XOM) region owned by
  * vmlog.ko:
  *
  *   [ page-aligned crossing stub (xom_vmfunc) + entry / dispatch / xom_emitter
  *     / per-record_id chunk builders / page-walk readers, in compiler order.
  *     The stub may sit at ANY region page, not necessarily first: bring-up
  *     locates it via &xom_vmfunc and passes its GVA/GPA to the host
  *     (VMCALL 101). Its prologue cli / return-anchor sti are DELETED (moved to
  *     XOM entry/exit); prologue offsets pull in by 1 byte (see below). ]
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
  * Why only the page-end offsets are fixed:
  *   Log-gen runs under EPT[0] with the process CR3, BEFORE the bounce-CR3
  *   switch, so it needs NO bounce-PT mapping and NO EPT[1] view. Only the
  *   crossing stub (cr3 save/load + vmfunc(1) + return anchor) crosses domains,
  *   and bounce PT still maps exactly one page (the crossing stub). The
  *   page offsets VMFUNC_EXIT_SITE_OFF (0x100) and VMFUNC_RETURN_ANCHOR_OFF
  *   (0x103) are fixed by the constants above and never move.
  *
  * One interrupt-free region:
  *   The XOM entry does ONE cli before the first chunk and ONE sti after the
  *   last, so a whole (possibly multi-chunk) record is a single interrupt-free
  *   region.  The stub carries no interrupt discipline of its own -- every hook
  *   routes through the entry.  Both sides read the offsets from the constants
  *   above (the logger places its hot path via `.skip
  *   VMFUNC_STUB_ENTRY_END_OFF`, vmx.c patches the imm at `stub_gpa +
  *   BPT_STUB_IMM_OFF`), so changing one changes both with no asm edits.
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
  * ====================================================================== */
/*
 * The execute-only region has NO fixed page count: the module marks exactly
 * the pages the loader discovers at deploy time (sysfs base + ELF sh_size of
 * .vmfunc_critical), and the crossing stub is found by kallsyms symbol. So no
 * VMLOG_XOM_*_PAGES / CROSSING_PAGE_OFF constant is needed or defined.
 */

 /* ======================================================================
  * VMCALL numbers
  *
  * Active crossing/protection VMCALLs are contiguous 101-104. The retired LBR
  * VMCALLs are parked LAST (105-106) so removing them later leaves no gap.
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
#define VMCALL_LBR_ENABLE    105   /* RETIRED, reserved LAST: per-vCPU LBR passthrough      */
#define VMCALL_LBR_SEAL      106   /* RETIRED, reserved LAST: sealed LBR whitelist          */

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
 * class flag in bit 0.  VMX strips the flag before GFN arithmetic.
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
 
 /* VMCALL 200: VMExit dummy benchmark path (vm_exit_log_write kfunc).
  * Host handler is a deliberate no-op; guest returns immediately.
  */
#define VMCALL_VMEXIT_DUMMY 200
 
 /* Staging buffer: host-side shared staging buffer between ingress drain and disk write.
  * Allocated in kvm-intel.ko at KVM module init. Size configurable via module param. */
#define STAGING_MB_DEFAULT    32U
#define STAGING_MB_MIN         2U
#define STAGING_MB_MAX        64U

 /* ======================================================================
  * VMLog compressed on-disk container ABI  (zstd-framed log files)
  *
  * Rationale:
  *   Under sustained high-rate logging a consumer SSD's pseudo-SLC write cache
  *   exhausts after some hundreds of megabytes of continuous writes, after
  *   which durable write throughput collapses well below the ingress push rate.
  *   The writer thread can then no longer drain the shared staging buffer fast
  *   enough and staging_full_count rises.  Compressing each drain batch before
  *   it reaches the disk cuts the on-disk byte rate by roughly an order of
  *   magnitude (zstd level 1 on repetitive syscall streams), keeping the writer
  *   inside the fast regime.  Compression is LOSSLESS: every physical slot is
  *   reproduced byte-for-byte after decompression, so the record ABI above is
  *   untouched.  This is purely a transport/container layer between the host
  *   flusher writer and the parser.
  *
  * File layout (append-only):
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
  *   - Per drain batch (<= DRAIN_BATCH_SLOTS slots) emits exactly one frame,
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
  * Record ABI (BPF base/body chunks — parser + BPF only, not GAS)
  *
  * Physical slot:
  *   [trans_header:8B][BPF_chunk:40B]
  *
  * This section defines only the BPF_chunk ABI (BPF_CHUNK_SIZE bytes).
  * The 8B trans_header is defined by the ingress transport ABI above.
  * ====================================================================== */
 
  /* ----------------------------------------------------------------------
   * Base chunk layout
   *
   *   [rec_meta:1B][ts(TSC):8B][width_desc:1B][base_payload:0..30B]
   *
   * rec_meta:
   *   bit  7    = BODY_FLAG
   *   bits 6..0 = record_id
   *
   * width_desc:
   *   bits 7..6 = pidtid width code
   *   bits 5..4 = A1 width code
   *   bits 3..2 = A2 width code
   *   bits 1..0 = A3 width code
   *
   * width code:
   *   0 = 1B signed
   *   1 = 2B signed
   *   2 = 4B signed
   *   3 = 8B signed
   *
   * A4/A5 are not described by width_desc. If they remain in base, they are
   * encoded as fixed 8B little-endian values.
   * ---------------------------------------------------------------------- */
 #define BASE_HDR_SIZE              10U
 #define BASE_OFF_META               0U
 #define BASE_OFF_TS              1U
 #define BASE_OFF_WIDTH_DESC         9U
 #define BASE_OFF_PAYLOAD           10U
 #define BASE_PAYLOAD_CAP           30U
  
 #define RECORD_ID_MASK           0x7f
 #define BODY_FLAG                0x80
  
  /* ----------------------------------------------------------------------
   * Body chunk layout — see the header definition below. BODY_MAGIC is only
   * a fast filter; the parser accepts a body chunk only when expected by the
   * currently decoded base record (owner_tid == base.tid, body_type == expected,
   * body_idx == expected, same-vCPU seq order after the base anchor).
   * ---------------------------------------------------------------------- */
 /*
  * Body header — ONE stream per body_type per record, so a chunk is placed by
  * (body_type, body_idx) and carries no separate stream id:
  *   [owner_tid:4B][meta:1B][idxlo:1B][payload:34B]
  *   meta byte:  bit7      = BODY_MAGIC (weak body-candidate filter)
  *               bits[6:5] = body_type (A/S/D/SA)
  *               bit4      = BODY_TRUNC (safety-cap hit before natural end)
  *               bit3      = BODY_END   (last chunk of this body_type stream)
  *               bits[2:0] = body_idx[10:8]
  *   idxlo byte: body_idx[7:0]
  *   => body_idx is 11-bit (0..2047): chunk sequence within the stream.
  *
  * Per-type field encoding inside a stream (COUNT from record layout, or from C1
  * argc for SA):
  *   S  (strings): NUL-terminated fields   [s\0][s\0]...      (paths, argv)
  *   SA (argv)   : NUL-terminated fields    [a\0][a\0]...      (count = C1 argc)
  *   D  (data)   : [len:1B][bytes]          (sockaddr; MAX_DATA_LEN=128 fits 1B)
  *   A  (numeric): fixed 8B values in body_idx order
  * base-inline S/D keep [len:1B][bytes] (short fields that fit the base chunk).
  */
 #define BODY_HDR_SIZE               6U
 #define BODY_PAYLOAD_SIZE          34U
 #define BODY_OFF_OWNER_TID          0U
 #define BODY_OFF_META               4U
 #define BODY_OFF_IDXLO              5U
 #define BODY_OFF_PAYLOAD            6U

 #define BODY_MAGIC               0x80
 #define BODY_TYPE_SHIFT             5U
 #define BODY_TYPE_MASK           0x60
 #define BODY_TRUNC               0x10
 #define BODY_END                 0x08
 #define BODY_IDX_HI_MASK         0x07   /* meta bits[2:0] = body_idx[10:8] */
 #define BODY_IDX_MAX             2047U
 #define BODY_STREAM_MAX_CHUNKS   2048U  /* infinite-loop safety cap (~68 KB/stream) */
  
 #define BODY_TYPE_A                 0U
 #define BODY_TYPE_S                 1U
 #define BODY_TYPE_D                 2U
 #define BODY_TYPE_SA                3U
  
  /* ----------------------------------------------------------------------
   * Base/body placement rules
   *
   * General base prefix:
   *   pidtid + A1 + A2 + A3
   *
   * If a layout has fewer than three numeric arguments, only existing A
   * fields are present.
   *
   * Full-inline rule:
   *   If all payload fits in the base chunk, BODY_FLAG=0 and there is no body.
   *
   * Body rule:
   *   If any payload must be moved to body, BODY_FLAG=1.
   *   Under BODY_FLAG=1, S/D fields are not partially left in base.
   *
   * A4/A5 rule:
   *   A4:
   *     R >= 8  -> A4 base-inline fixed8
   *     R < 8   -> BODY_TYPE_A id0 = A4
   *
   *   A5:
   *     R >= 16 -> A4,A5 base-inline fixed8
   *     R >= 8  -> A4 base-inline fixed8, BODY_TYPE_A id0 = A5
   *     R < 8   -> BODY_TYPE_A id1 = A4,A5
   * ---------------------------------------------------------------------- */
  /* ----------------------------------------------------------------------
   * Base-inline S/D field format
   *   [field_len:1B][field_bytes...]
   *
   * In base-inline context, field_len=0 is a valid empty field.
   * This does not conflict with packed BODY_TYPE_S/SA sentinel semantics,
   * because packed sentinel is interpreted only inside BODY_TYPE_S/SA payload.
   * ---------------------------------------------------------------------- */
  
  /* ----------------------------------------------------------------------
   * BODY_TYPE_A
   *
   * Payload is fixed8 little-endian numeric values.
   *
   * Current valid mappings:
   *   normal A4 spill:
   *     body_id=0 -> A4
   *
   *   normal A5 spill:
   *     body_id=0 -> A5
   *     body_id=1 -> A4,A5
   *
   *   mmap special fallback:
   *     body_id=0 -> A3,A4,A5
   *
   * Current BODY_TYPE_A always fits in one body chunk:
   *   body_idx=0, BODY_END set
   * ---------------------------------------------------------------------- */
  
  /* ----------------------------------------------------------------------
   * BODY_TYPE_S
   *
   * BODY_TYPE_S has two modes:
   *
   * 1. Standalone S stream
   *    Used when a string is not packed with other S fields.
   *    Payload is raw string bytes streamed over one or more body chunks.
   *
   *    Parser rule:
   *      - payload bytes are concatenated in body_idx order.
   *      - BODY_END terminates the stream.
   *      - if the final payload has no NUL, parser treats the string as
   *        logically NUL-terminated immediately after the final byte.
   *      - BODY_TRUNC means capture cap was reached before NUL.
   *
   * 2. Packed S stream
   *    Used when multiple S fields fit together in one body payload.
   *    Payload format:
   *
   *      [field_len:1B][S_bytes...][field_len:1B][S_bytes...]...
   *
   *    field_len:
   *      - includes trailing NUL when present.
   *      - is never 0 for a real S field.
   *      - field_len=0 is a packed-list sentinel.
   *
   *    If there is no room for field_len=0, BODY_END also terminates the
   *    packed field list.
   *
   * S body_id mapping:
   *
   *   S1 layout:
   *     body_id=0 -> S1 standalone
   *
   *   S2 layout:
   *     body_id=0 -> pack(S1+S2)
   *     body_id=1 -> S1 standalone
   *     body_id=2 -> S2 standalone
   *
   *   S3 layout:
   *     body_id=0 -> pack(S1+S2+S3)
   *     body_id=1 -> pack(S1+S2)
   *     body_id=2 -> pack(S1+S3)
   *     body_id=3 -> pack(S2+S3)
   *     body_id=4 -> S1 standalone
   *     body_id=5 -> S2 standalone
   *     body_id=6 -> S3 standalone
   * ---------------------------------------------------------------------- */
 /* S/SA streams: NUL-terminated fields, capped only by BODY_STREAM_MAX_CHUNKS. */
  
  /* ----------------------------------------------------------------------
   * BODY_TYPE_D
   *
   * D is binary data, not a NUL-terminated string.
   *
   * Stream format:
   *   first body payload:
   *     payload[0]    = data_len, clamped to MAX_DATA_LEN
   *     payload[1..]  = first data bytes
   *
   *   continuation payload:
   *     payload[0..]  = remaining data bytes
   *
   * data_len > MAX_DATA_LEN:
   *   - only MAX_DATA_LEN bytes are captured.
   *   - BODY_TRUNC is set on the final BODY_TYPE_D chunk.
   *
   * First chunk data capacity:
   *   BODY_PAYLOAD_SIZE - 1
   *
   * Continuation chunk data capacity:
   *   BODY_PAYLOAD_SIZE
   * ---------------------------------------------------------------------- */
 #define MAX_DATA_LEN                128U
 #define D_BODY_MAX_CHUNKS             4U
  
  /* ----------------------------------------------------------------------
   * BODY_TYPE_SA — exec argv only.
   *
   * Single NUL-terminated stream for the whole argv:
   *   [argv0\0][argv1\0]...[argv(argc-1)\0]
   * chunks sequenced by body_idx. Parser reads exactly argc (= C1) fields; a
   * field ends at its NUL. No per-field length prefix, no per-argv body_id.
   *
   * Caps (infinite-loop safety only; real records are not length-truncated):
   *   argv count : <= 255 (C1 argc is 1 byte)
   *   total argv : <= BODY_STREAM_MAX_CHUNKS * BODY_PAYLOAD_SIZE (~68 KB)
   * ---------------------------------------------------------------------- */
 #define EXEC_ARGC_MAX               256U   /* C1 argc is 1 byte -> 0..255; array size */
 #define EXEC_ENVC_MAX               256U   /* C2 envc is 1 byte -> 0..255; array size.
                                             * execve/execveat SA stream = argv[argc] ++
                                             * env[envc]; base carries both counts. */
  
 #ifndef __ASSEMBLY__
  enum record_id {
      FORK_EN_fork = 0,
      FORK_EN_vfork = 1,
      PIPE_EX_ID_EXT_pipe = 2,
      PIPE_EX_ID_EXT_pipe2 = 3,
      SOCKPAIR_EX_ID_EXT_socketpair = 4,
      KILL_EX_kill = 5,
      KILL_EX_tkill = 6,
      KILL_EX_tgkill = 7,
      PTRACE_EX_ptrace = 8,
      CLONE_EN_clone = 9,
      CLONE_EN_clone3 = 10,
      EXIT_EN_exit = 11,
      EXITGRP_EN_exit_group = 12,
      DUP_EX_ID_EXT_dup = 13,
      DUP2_EX_ID_EXT_dup2 = 14,
      DUP2_EX_ID_EXT_dup3 = 15,
      DUP_EX_ID_EXT_fcntl = 16,
      KILL_EN_kill = 17,
      KILL_EN_tkill = 18,
      KILL_EN_tgkill = 19,
      PTRACE_EN_ptrace = 20,
      FTRUNC_EX_ftruncate = 21,
      CLOSE_EN_close = 22,
      READ_EX_read = 23,
      READ_EX_readv = 24,
      READ_EX_recvmsg = 25,
      READ_EX_recvmmsg = 26,
      READ_EX_pread64 = 27,
      READ_EX_preadv = 28,
      READ_EX_preadv2 = 29,
      WRITE_EX_write = 30,
      WRITE_EX_writev = 31,
      WRITE_EX_pwrite64 = 32,
      WRITE_EX_pwritev = 33,
      WRITE_EX_pwritev2 = 34,
      WRITE_EX_sendmsg = 35,
      WRITE_EX_sendmmsg = 36,
      VMSPLICE_EX_vmsplice = 37,
      FCHMOD_EX_fchmod = 38,
      FCHDIR_EX_fchdir = 39,
      FORK_EX_fork = 40,
      FORK_EX_vfork = 41,
      CLONE_EX_clone = 42,
      CLONE_EX_clone3 = 43,
      EXECVE_EX_execve = 44,
      EXECVE_EX_execveat = 45,
      MPROTECT_EX_mprotect = 46,
      /* transfer syscalls: one record captures BOTH endpoints
       * (A5 = in_fd, in_obj, out_fd, out_obj, ret). */
      XFER_EX_sendfile64 = 47,
      XFER_EX_copy_file_range = 48,
      XFER_EX_splice = 49,
      XFER_EX_tee = 50,
      FCHOWN_EX_fchown = 51,
      SETUID_EX_setuid = 52,
      SETUID_EX_setreuid = 53,
      SETUID_EX_setresuid = 54,
      SETGID_EX_setgid = 55,
      SETGID_EX_setregid = 56,
      SETGID_EX_setresgid = 57,
      MMAP_EX_mmap = 58,
      INITMOD_EX_init_module = 59,
      RMDIR_EX_rmdir = 60,
      CHDIR_EX_chdir = 61,
      TRUNC_EX_truncate = 62,
      UMOUNT_EX_umount = 63,
      UNLINK_EX_unlink = 64,
      UNLINK_EX_unlinkat = 65,
      MKDIR_EX_mkdir = 66,
      MKDIR_EX_mkdirat = 67,
      FINITMOD_EX_finit_module = 68,
      CHMOD_EX_chmod = 69,
      CHMOD_EX_fchmodat = 70,
      MKNOD_EX_mknod = 71,
      MKNOD_EX_mknodat = 72,
      OPEN_EX_open = 73,
      OPEN_EX_openat = 74,
      OPEN_EX_creat = 75,
      CHOWN_EX_chown = 76,
      CHOWN_EX_lchown = 77,
      CHOWN_EX_fchownat = 78,
      SYMLINK_EX_symlink = 79,
      SYMLINK_EX_symlinkat = 80,
      LINK_EX_link = 81,
      LINK_EX_linkat = 82,
      RENAME_EX_rename = 83,
      RENAME_EX_renameat = 84,
      RENAME_EX_renameat2 = 85,
      MOUNT_EX_mount = 86,
      BIND_EX_bind = 87,
      /* recvfrom/sendto: one record; the sockaddr rides in an optional
       * D-field (empty when the caller passed NULL addr). */
      SENDTO_EX_sendto = 88,
      ACCEPT_EX_accept = 89,
      ACCEPT_EX_accept4 = 90,
      CONNECT_EX_connect = 91,
      GETPEER_EX_getpeername = 92,
      RECVFROM_EX_recvfrom = 93,
      EXECVE_EN_execve = 94,
      EXECVE_EN_execveat = 95,
      /* --- kernel-internal fentry hooks (numeric-only) --- */
      /* KFILE 96-102: file-system operations                             */
      KFILE_EX_vfs_mkdir        = 96,   /* L_A2: dir_ino, mode */
      KFILE_EX_vfs_create       = 97,   /* L_A2: dir_ino, mode */
      KFILE_EX_filp_open        = 98,   /* L_A2: flags, mode */
      KFILE_EX___kernel_write   = 99,   /* L_A3: ino, count, ret */
      KFILE_EX___kernel_read    = 100,  /* L_A3: ino, count, ret */
      KFILE_EX_vfs_unlink       = 101,  /* L_A1: dir_ino */
      KFILE_EX_vfs_rmdir        = 102,  /* L_A1: dir_ino */
      /* KNET 103-106: network operations                                 */
      KNET_EX_sock_create_kern  = 103,  /* L_A3: family, type, protocol */
      KNET_EX_kernel_bind       = 104,  /* L_A2: family, port */
      KNET_EX_kernel_connect    = 105,  /* L_A2: family, port */
      KNET_EX_kernel_sendmsg    = 106,  /* L_A2: family, size */
      /* KFILE 107-108: write convergence beneath ->write_iter (kev hardening) */
      KFILE_EX_pagecache_write  = 107,  /* L_A3: ino, count, ret  (generic_perform_write) */
      KFILE_EX_dio_write        = 108,  /* L_A3: ino, count, ret  (kiocb_invalidate_pages: direct-write entry) */
      RECORD_ID_MAX = 109,
  };
  
  enum layout_kind {
      L_A0,
      L_A1,
      L_A2,
      L_A3,
      L_A4,
      L_A5,
  
      L_A1S1,
      L_A2S1,
      L_A3S1,
      L_A4S1,
      L_A5S1,
  
      L_A1S2,
      L_A3S2,
      L_A5S2,
      L_A2S3,
  
      L_A2D1,
      L_A3D1,
  
      L_C1S1SA16,
      L_A3C1S1SA16,
  };
 #endif /* !__ASSEMBLY__ */
#endif /* _VMLOG_ABI_H */