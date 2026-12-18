/* SPDX-License-Identifier: GPL-2.0 */
/*
 * vmlog_e.h — the contract between the eBPF recorder and the kernel module.
 *
 * Both halves must agree on the scratch layout, because the kfunc deliberately
 * does not interpret what it finds there: it copies a fixed number of chunks
 * from a fixed offset.  That is what keeps intermediate assembly state and the
 * finished record from being confusable.
 */
#ifndef _VMLOG_E_H
#define _VMLOG_E_H

/* One wire chunk.  Fixed by the host, not by us: the crossing carries exactly
 * five 64-bit registers and neither front end may change that. */
#define VL_CHUNK_SIZE     40u

/*
 * The per-CPU scratch, in two zones.
 *
 *   [0 .. VL_OUTPUT_OFF)              STAGING
 *       where bpf_probe_read_user_str and friends land raw guest bytes.
 *       Holds whatever the assembly needed; nobody downstream reads it.
 *
 *   [VL_OUTPUT_OFF .. VL_SCRATCH_SIZE) OUTPUT
 *       finished chunks, back to back, VL_CHUNK_SIZE each.
 *       The kfunc reads n_chunks * VL_CHUNK_SIZE bytes from here and nothing else.
 */
/*
 * 12 KB staging against 20 KB output, not 16/16.
 *
 * Output is what a bigger stream actually costs — 40 bytes per chunk against
 * staging's 34 — so the half that has to grow faster is the one that gets the
 * room.  The two together are pinned at 32 KB by PCPU_MIN_UNIT_SIZE.
 */
#define VL_STAGING_SIZE  12800u
#define VL_OUTPUT_SIZE   19968u
/*
 * STAGING is shared by every stream rather than split between them.
 *
 * Sharing is safe only because every stream stages and lays before the next one
 * starts, so no two streams hold STAGING at the same time.  That is a claim
 * about call order, and it is worth stating where it can be checked: ve_emit
 * calls ve_put_data then ve_put_strings, both of which end in ve_lay_body; the
 * exec path calls ve_put_strings and then tail-calls.  Add a stream that stages
 * without laying and this stops being true.
 *
 * Sharing is worth that constraint.  Split, each half would have to hold its
 * own stream's worst case at once, and the argument vector — the stream that
 * actually runs out — would get half of what it can otherwise have.
 */
#define VL_STAGE_STR_OFF     0u
/* A second staging offset, for the one path that must hold two strings at once
 * before it can decide whether either goes inline.  A page apart so neither
 * read can reach the other; both are far inside VL_STAGING_SIZE. */
#define VL_STAGE_S2_OFF   4096u
#define VL_STAGE_SA_OFF      0u
/*
 * The bound on a staging write is the loop's own guard (`used < VL_STR_MAX`,
 * `u < VL_SA_MAX`), not this mask; the mask is only what stops the verifier
 * having to re-derive it across a helper call.  It therefore has to be a power
 * of two at least as large as either cap, and no promise is made that a value
 * this large is reachable — nothing writes past its cap.
 */
#define VL_STAGE_MASK    16383u
#define VL_OUTPUT_OFF     VL_STAGING_SIZE
#define VL_SCRATCH_SIZE   (VL_STAGING_SIZE + VL_OUTPUT_SIZE)

/* Ceiling the kfunc enforces.  A caller asking for more is refused rather than
 * allowed to walk off the end of its own zone. */
#define VL_MAX_CHUNKS     (VL_OUTPUT_SIZE / VL_CHUNK_SIZE)   /* 499; the
                                            * static asserts below sit at 498 */

/* How the loader hands the scratch map to the module.  bpf_map_get() resolves a
 * file descriptor, so it needs the owning process's fd table and must run in
 * that process's context; a write() gives us exactly that. */
#define VL_PROC_NAME      "vmlog_e"
#define VL_PROC_PATH      "/proc/" VL_PROC_NAME

/* The program the loader puts in the tail-call table and must not attach.
 * Named here so the two halves cannot drift: a typo would leave it attached to
 * the tracepoint, where it would run the vector reader on every system call
 * against whatever exec set the state last. */
#define VL_TAIL_PROG      "ve_sa_tail"

/* Where a protected run pins its links.  The pin is what owns the programs
 * once protection is armed, so that no process dying can free text the host
 * is denying writes to; the disarm-then-unpin teardown is the other half. */
#define VL_PIN_DIR        "/sys/fs/bpf/vmlog_e"

/*
 * Base-chunk layout, mirrored from vmlog_abi.h.
 *
 * These are duplicated rather than included because vmlog_abi.h is a kernel
 * header and the eBPF side cannot take it.  Duplication of a contract is how
 * contracts drift, so the kernel module includes both and asserts at compile
 * time that every value here matches the original; a divergence is a build
 * error, not a decode failure three layers away.
 *
 *   [rec_meta:1][ts:8][width_desc:1][payload:0..30]
 *     rec_meta    bit7 = BODY_FLAG, bits 6..0 = record_id
 *     width_desc  2 bits per slot, 0 = 1B signed, 1 = 2B, 2 = 4B, 3 = 8B
 */
#define VL_BASE_HDR_SIZE     10u
#define VL_OFF_META           0u
#define VL_OFF_TS             1u
#define VL_OFF_WIDTH_DESC     9u
#define VL_OFF_PAYLOAD       10u
#define VL_PAYLOAD_CAP       30u
#define VL_RECORD_ID_MASK  0x7fu
#define VL_BODY_FLAG       0x80u

#define VL_W_PIDTID           6u
#define VL_W_A1               4u
#define VL_W_A2               2u
#define VL_W_A3               0u

/*
 * Body chunk, mirrored from vmlog_abi.h.
 *   [owner_tid:4][meta:1][idxlo:1][payload:34]
 *   meta: bit7 magic, bits[6:5] type, bit4 trunc, bit3 end, bits[2:0] idx[10:8]
 */
#define VL_BODY_HDR_SIZE      6u
#define VL_BODY_PAYLOAD      34u
#define VL_BODY_OFF_TID       0u
#define VL_BODY_OFF_META      4u
#define VL_BODY_OFF_IDXLO     5u
#define VL_BODY_OFF_PAYLOAD   6u
#define VL_BODY_MAGIC      0x80u
#define VL_BODY_TYPE_SHIFT    5u
#define VL_BODY_TRUNC      0x10u
#define VL_BODY_END        0x08u
#define VL_BODY_IDX_HI_MASK 0x07u   /* meta bits[2:0] = body_idx[10:8] */
#define VL_BODY_TYPE_A        0u
#define VL_BODY_TYPE_S        1u
#define VL_BODY_TYPE_D        2u
#define VL_BODY_TYPE_SA       3u

/* A socket address is length-prefixed and capped, so one D stream is bounded. */
#define VL_MAX_DATA_LEN     128u

/*
 * Stream caps: what bounds them, and where they sit against eAudit.
 *
 * Two ceilings, and it matters which one is being quoted.
 *
 *   BYTES are bounded by the 32 KB the map allows — PCPU_MIN_UNIT_SIZE; a
 *   64 KB scratch fails to be created at all — divided the way a chunk actually
 *   spends it.  Every chunk costs 34 bytes of staging and 40 of output, and the
 *   vector cannot begin before the filename ends, so the arithmetic is
 *   34T + VL_SA_OFF_MAX + 40T <= 32768, which lands on T = 376 and a
 *   12784-byte stream.  That is the design's ceiling, not a verifier one: 376
 *   verifies, and it is memory that stops it going further.  The vector's start
 *   is clamped rather than masked, because rounding it up to a power of two is
 *   what the verifier could not get past.
 *
 *   ENTRIES are bounded by the verifier, per program run — but that bound is a
 *   batch size, not a cap: on_sys_enter hands the vectors to a second program
 *   that reads VL_SA_BATCH of them and tail-calls itself for the next batch,
 *   which is what eAudit's add_str_array0_32 does.  The cap is therefore the
 *   wire format's, 255 each, because C1 argc and C2 envc are one byte.
 *
 * Against eAudit, which is the bar that matters (VMLog does not truncate at
 * all, so it cannot be one):
 *
 *   string      eAudit MAX_SLEN  128 B   here 12784 B  100x
 *   data        eAudit MAX_DLEN  128 B   here   128 B  equal, and deliberately:
 *                                                      the wire format fixes it
 *                                                      at MAX_DATA_LEN, so going
 *                                                      higher would diverge from
 *                                                      VMLog rather than
 *                                                      improve on eAudit
 *   argv+env    eAudit BUFSIZE ~16000 B here 12784 B   80% of it, and the one
 *                                                      axis still short
 *   argv count  eAudit MAX_ARG 512,     here 255      the wire format's own
 *   env count   argv and env sharing    here 255      ceiling, and VMLog's;
 *               one pool                              510 split against 512
 *                                                      shared
 *
 * Raising the caps costs nothing to run.  The laying loop stops at the chunk
 * count the record has, so a cap is a trip bound and not work; measured under
 * the recorder at 180 against 376, getpid 1295 -> 1297 ns, a long open 4916 ->
 * 4864, a 63-argument exec 1.173 -> 1.204 ms, every one inside its own spread.
 * What it does cost is 184 bytes of code and nothing else.
 *
 * eAudit's MAX_ARG is a count, not a byte budget — "Max arguments that can be
 * logged in execve syscall", and nargvl accumulates the number of strings
 * add_str_array0_32 returned.  Its byte budget is BUFSIZE, separately.  The two
 * belong in different rows of the table above and must not be conflated.
 *
 * Checked against VMLog over a range of argument and environment counts up to
 * the wire maximum: the counts agree, and the only records where the two differ
 * are ones long enough to hit a truncation cap on both sides.  The ceiling also
 * has to clear the case of two paths in one record, which together can reach
 * 8192 bytes.
 */
/*
 * An exec's *filename* is capped separately, and lower.
 *
 * The vector stream starts after the filename's chunks, so how far into OUTPUT
 * it may begin is what limits the laying loop: the verifier has to accept
 * VL_SA_OFF_MAX + 40 * trip <= VL_OUTPUT_SIZE.  Every chunk the filename is
 * allowed costs the vector forty bytes of ceiling.
 *
 * PATH_MAX is what makes the trade free.  execve rejects a longer name with
 * ENAMETOOLONG, so a record that carried more would be carrying bytes no exec
 * could have used — VMLog-E records at sys_enter, before the kernel has looked,
 * which is the only reason a longer one can be presented at all.  121 chunks is
 * 4114 bytes, just over PATH_MAX.  Other records' paths are not capped here:
 * they have no vector to make room for.
 */
#define VL_EXEC_PATH_CHUNKS 121u
#define VL_EXEC_PATH_MAX    (VL_EXEC_PATH_CHUNKS * VL_BODY_PAYLOAD)
/* Two chunks of base and A body, then the filename.  A clamp rather than a
 * mask: the largest honest value is 4920, and rounding that up to 8191 to make
 * a mask of it would have cost the vector eighty chunks of ceiling. */
#define VL_SA_OFF_MAX     (2u * VL_CHUNK_SIZE + VL_EXEC_PATH_CHUNKS * VL_CHUNK_SIZE)

/*
 * The laying loop's trip count, and the caps that ride on it.  Bounded by
 * (VL_OUTPUT_SIZE - VL_SA_OFF_MAX) / 40 above, by staging below, and by what
 * one record may hold at once — the asserts after VL_SA_MAX state all three.
 */
#define VL_MAX_BODY_CHUNKS  376u
#define VL_MAX_S_CHUNKS     376u   /* 12784 B of path fields */
#define VL_MAX_SA_CHUNKS    376u   /* 12784 B of argv ++ env */
#define VL_MAX_ARGV         255u   /* wire max: C1 argc is one byte */
#define VL_MAX_ENVP         255u   /* wire max: C2 envc is one byte */
/*
 * Entries per program run.  Not a cap — the tail call repeats.  32 is eAudit's
 * own batch and is known to verify; the continuation carries only the vector
 * loops, so it can likely afford more, and that is a measurement to make rather
 * than an argument to have.
 *
 * The round count has to stay under MAX_TAIL_CALL_CNT, which is 33.  The worst
 * record is 255 arguments and 255 environment entries: eight rounds each plus
 * one to change over, seventeen in all.  Raising the batch lowers that; halving
 * it to 16 would need 33 and reach the limit exactly, so 32 is also the floor.
 */
#define VL_SA_BATCH          32u
#define VL_STR_MAX  (VL_MAX_S_CHUNKS * VL_BODY_PAYLOAD)
#define VL_SA_MAX   (VL_MAX_SA_CHUNKS * VL_BODY_PAYLOAD)

/*
 * The budgets, stated where a future edit trips over them rather than in a
 * comment it can ignore.  These are not verifier limits — the verifier bounds
 * each call site on its own — they are what stops one record from outrunning
 * the zone the kfunc reads, or a stream from outrunning staging.
 */
_Static_assert(1u + VL_EXEC_PATH_CHUNKS + VL_MAX_SA_CHUNKS <= VL_MAX_CHUNKS,
	       "an exec's base, filename and vector must fit the OUTPUT zone");
_Static_assert(1u + VL_MAX_S_CHUNKS <= VL_MAX_CHUNKS,
	       "a base and a path stream must fit the OUTPUT zone");
_Static_assert(VL_SA_OFF_MAX + VL_MAX_SA_CHUNKS * VL_CHUNK_SIZE <= VL_OUTPUT_SIZE,
	       "the vector stream must fit between where it starts and the end");
_Static_assert(VL_MAX_BODY_CHUNKS <= 2048u,
	       "body_idx is eleven bits: a longer stream wraps onto itself");
_Static_assert(VL_EXEC_PATH_MAX >= 4096u,
	       "an exec filename cap below PATH_MAX would truncate a legal exec");
_Static_assert(VL_MAX_S_CHUNKS <= VL_MAX_BODY_CHUNKS &&
	       VL_MAX_SA_CHUNKS <= VL_MAX_BODY_CHUNKS,
	       "a cap above the laying loop's trip count silently truncates");
_Static_assert(VL_STR_MAX <= VL_STAGING_SIZE && VL_SA_MAX <= VL_STAGING_SIZE,
	       "a stream must fit the staging area it is written into");
_Static_assert(VL_STR_MAX <= VL_STAGE_MASK + 1u && VL_SA_MAX <= VL_STAGE_MASK + 1u,
	       "the staging mask must not cut a stream short of its cap");


#endif /* _VMLOG_E_H */
