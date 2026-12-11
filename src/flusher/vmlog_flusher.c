// SPDX-License-Identifier: GPL-2.0
/*
 * vmlog_flusher.ko — VMLog host disk flusher.
 *
 * Why occupancy and not a timer
 * -----------------------------
 * Draining on a TIMER makes the wake interval a throughput knob: a wrong value
 * is a correctness problem rather than a tuning miss.  A 3.2 s writer period
 * once demanded 206% of staging capacity between drains, an unsatisfiable
 * setting that a tuner could not even observe, because its probe window was
 * shorter than the time the buffer took to fill.
 *
 * So OCCUPANCY drives the drain here:
 *   copy  : after each ingress->staging pass, if staging occupancy exceeds
 *           threshold_pct it kicks the write thread.  Staging-full keeps the
 *           emergency handshake (kick + immediate ingress-tail publish + wait).
 *   write : event-driven.  Drains staging to a SINGLE log file, wakes copy,
 *           fsyncs its own file when it wrote something, then sleeps until the
 *           next kick or write_wake_us elapses.
 * write_wake_us is demoted from "throughput" to "staleness bound": how long a
 * record may sit in RAM when the guest is too quiet to reach the threshold.
 *
 * Two threads, one file, no handoff
 * ---------------------------------
 * The A/B double bank and its swap_gen/write_gen generation counters existed to
 * prove "the writer is no longer touching the file sync wants to fsync".  With
 * a single appender fsyncing its own single file that proposition is vacuous,
 * so the sync thread, both generation counters, the gen/sync waitqueues, the
 * bank index threaded through every write path, and the bank-swap logic are all
 * gone.  Cost: fsync now serialises with draining (same thread).  That is
 * absorbed as long as drain throughput exceeds guest production — the one
 * stability condition of this design.
 *
 * Log file: {log_dir}/vm{slot}_s{N}.log   one file per VM slot and run index.
 *
 * The rest of the pipeline is zstd framing, CRC, the ingress ring geometry, the
 * multi-VM manager, and the liveness watchdog.  Only one flusher may be loaded
 * at a time: it owns the kvm-intel staging rings and the log directory.
 *
 * Uses exported symbols from kvm-intel.ko:
 *   vmlog_vm_active / vmlog_vm_ingress_va / vmlog_vm_data_va /
 *   vmlog_vm_vcpus_per_vm / vmlog_staging_push / _drain / _avail /
 *   vmlog_staging_full_count.
 *
 * Module parameters:
 *   ingress_ring_size_kb, staging_mb, threshold_pct, copy_poll_us,
 *   write_wake_us, compress, log_dir, manager_poll_us.
 * Read-only aggregate stats: ingress_full_counter, staging_full_count,
 *   staging_max_occupied.
  */

#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/wait.h>
#include <linux/fs.h>
#include <linux/vmalloc.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/uaccess.h>
#include <linux/minmax.h>
#include <linux/atomic.h>
#include <linux/ktime.h>
#include <linux/sched/prio.h>
#include <linux/zstd.h>
#include <linux/crc32.h>
#include <asm/unaligned.h>

#include "vmlog_abi.h"

#define BUF_HDR_SIZE	INGRESS_BUF_HDR_SIZE
#define DISK_META_SIZE	8UL
#define FLUSHER_MAX_VCPUS	256	/* array sizing; must be >= kvm VMLOG_VCPUS_PER_VM */

/* staging→disk: one batch (4096 slots, 192 KB); staging is large so drains in chunks. */
#define STAGING_DRAIN_BATCH_SLOTS  4096U

/* ---------- kvm-intel.ko multi-VM registry + per-VM staging ---------- */
extern int  vmlog_vm_active(int *slots, u64 *epochs, int max);
extern void *vmlog_vm_ingress_va(int slot, u64 epoch, int vcpu);
extern void *vmlog_vm_data_va(int slot, u64 epoch, int vcpu);
extern int  vmlog_vm_vcpus_per_vm(void);
extern unsigned int vmlog_staging_push(int slot, const void *slots, unsigned int n);
extern unsigned int vmlog_staging_drain(int slot, void *out, unsigned int n);
extern unsigned int vmlog_staging_avail(int slot);
extern atomic64_t vmlog_staging_full_count;

/* ---------- module parameters (global policy) ---------- */

static unsigned int ingress_ring_size_kb = 1024;
module_param(ingress_ring_size_kb, uint, 0444);
MODULE_PARM_DESC(ingress_ring_size_kb,
		 "Effective ingress ring size in KB (4/8/16/32/64/128/256/512/1024). "
		 "Must match kvm-intel ingress_ring_size_kb.");

/* Staging capacity is owned by kvm-intel and it exports no accessor, so the
 * operator states it here — the same contract ingress_ring_size_kb already
 * carries.  Only used to turn threshold_pct into a slot count; if it is set
 * larger than the real capacity the threshold simply never fires and the
 * staging-full emergency path takes over (safe, but the wrong regime). */
static unsigned int staging_mb = 32;
module_param(staging_mb, uint, 0444);
MODULE_PARM_DESC(staging_mb, "Staging ring size in MB. MUST match kvm-intel staging_mb (default 32)");

static unsigned int threshold_pct = 80;
/* derived from staging_mb x threshold_pct; recomputed whenever either changes */
static u32 threshold_slots;

static void recompute_threshold_slots(void)
{
	if (threshold_pct < 1)  threshold_pct = 1;
	if (threshold_pct > 99) threshold_pct = 99;
	threshold_slots = (u32)(((u64)staging_mb * 1024ULL * 1024ULL / SLOT_SIZE)
				* threshold_pct / 100ULL);
	if (!threshold_slots)
		threshold_slots = 1;
}

/* threshold_pct is 0644, so a sysfs write must take effect — deriving the slot
 * count only at __init would make this a knob that silently does nothing. */
static int threshold_pct_set(const char *val, const struct kernel_param *kp)
{
	unsigned int x;
	int ret = kstrtouint(val, 10, &x);

	if (ret)
		return ret;
	threshold_pct = x;
	recompute_threshold_slots();
	pr_info("[VMLOG-FLUSHER] threshold_pct=%u -> %u slots\n",
		threshold_pct, threshold_slots);
	return 0;
}

static const struct kernel_param_ops threshold_pct_ops = {
	.set = threshold_pct_set,
	.get = param_get_uint,
};
module_param_cb(threshold_pct, &threshold_pct_ops, &threshold_pct, 0644);
MODULE_PARM_DESC(threshold_pct,
		 "Staging occupancy percent at which copy kicks the write thread "
		 "(default 80; clamped to 1..99). The remainder is stall headroom: "
		 "at 64MB/900k-slots-per-s, 20% absorbs ~310ms of production, which "
		 "covers a 32ms fsync or ordinary scheduling jitter with room to "
		 "spare. Steady-state overshoot past the mark measured only 0.86% of "
		 "capacity (~13ms of drain response), so the mark can sit high; "
		 "higher means fewer, larger drains and fewer fsyncs. If it is ever "
		 "exceeded anyway the staging-full handshake takes over, which costs "
		 "guest latency but never a record.");


#define MIN_POLL_US	10U

static unsigned int copy_poll_us = 100;
/* 1 s.  Not a throughput knob and not a measured value — occupancy drives
 * the drain.  This is purely how fresh the operator wants records on disk when
 * the guest is too quiet to reach the threshold. */
static unsigned int write_wake_us = 1000000;
static unsigned int manager_poll_us = 50000;   /* 50 ms: bound pipeline-spawn lag after VM register */

static int poll_us_param_set(const char *val, const struct kernel_param *kp)
{
	unsigned int x;
	int ret;

	ret = kstrtouint(val, 10, &x);
	if (ret)
		return ret;
	if (x == 0) {
		pr_warn("[VMLOG-FLUSHER] %s=0 clamped to %u\n", kp->name, MIN_POLL_US);
		x = MIN_POLL_US;
	}
	*((unsigned int *)kp->arg) = x;
	return 0;
}

static const struct kernel_param_ops poll_us_param_ops = {
	.set = poll_us_param_set,
	.get = param_get_uint,
};

module_param_cb(copy_poll_us, &poll_us_param_ops, &copy_poll_us, 0644);
MODULE_PARM_DESC(copy_poll_us, "Copy thread poll interval in us (default 100; 0 clamped to 10)");
module_param_cb(write_wake_us, &poll_us_param_ops, &write_wake_us, 0644);
MODULE_PARM_DESC(write_wake_us,
		 "How often the write thread wakes on its own, in us (default "
		 "1000000 = 1s; 0 clamped to 10). This is NOT a throughput knob and "
		 "is not tuned by any measurement: the drain trigger is "
		 "threshold_pct. It only bounds how long a record may sit in "
		 "staging RAM when the guest is too quiet to reach the threshold, "
		 "so set it from whatever freshness you want and nothing else.");
module_param_cb(manager_poll_us, &poll_us_param_ops, &manager_poll_us, 0644);
MODULE_PARM_DESC(manager_poll_us, "Manager VM-discovery poll interval in us");

static unsigned int compress = 1;
module_param(compress, uint, 0444);
MODULE_PARM_DESC(compress, "Compress each drain batch into a zstd frame on disk (default 1)");

static char *log_dir = "/var/log/vmfunc";
module_param(log_dir, charp, 0444);
MODULE_PARM_DESC(log_dir, "Log directory path (default /var/log/vmfunc)");

/* ---------- read-only aggregate stat counters ---------- */

static atomic64_t ingress_full_counter;
static atomic64_t flush_seq;
static atomic64_t staging_max_occupied = ATOMIC64_INIT(0);
static atomic64_t liveness_silence;   /* aggregate: liveness silence-window detections */

#define RO_COUNTER(name, src)						\
static int name##_set(const char *v, const struct kernel_param *kp)	\
{ return -EINVAL; }							\
static int name##_get(char *b, const struct kernel_param *kp)		\
{ return scnprintf(b, PAGE_SIZE, "%lld\n", (long long)atomic64_read(src)); } \
static const struct kernel_param_ops name##_ops = {			\
	.set = name##_set, .get = name##_get,				\
}

RO_COUNTER(ingress_full_counter, &ingress_full_counter);
module_param_cb(ingress_full_counter, &ingress_full_counter_ops, NULL, 0444);
MODULE_PARM_DESC(ingress_full_counter, "Aggregate: times a per-vCPU ingress buffer was seen at/above cap-1");

RO_COUNTER(staging_full_count, &vmlog_staging_full_count);
module_param_cb(staging_full_count, &staging_full_count_ops, NULL, 0444);
MODULE_PARM_DESC(staging_full_count, "Aggregate cumulative staging-full stall events (no data lost)");

RO_COUNTER(staging_max_occupied, &staging_max_occupied);
module_param_cb(staging_max_occupied, &staging_max_occupied_ops, NULL, 0444);
MODULE_PARM_DESC(staging_max_occupied, "Peak staging occupancy in slots seen by any write thread (for sizing)");

/* Liveness watchdog: flag + count when a VM that has produced records goes
 * silent for > liveness_ms (advisory silent-evasion/halt detector; the
 * mechanism-agnostic backstop for GVA-remap/event-stream-silence that WP/EPT
 * cannot catch). 0 = off. Tune threshold above the guest's idle gaps. */
static unsigned int liveness_ms;
module_param(liveness_ms, uint, 0644);
MODULE_PARM_DESC(liveness_ms, "Liveness silence threshold in ms (0=off). Counts windows where an active VM drained no record for this long.");

RO_COUNTER(liveness_silence, &liveness_silence);
module_param_cb(liveness_silence, &liveness_silence_ops, NULL, 0444);
MODULE_PARM_DESC(liveness_silence, "Aggregate: liveness silence-window detections (possible evasion/halt)");

/* ---------- per-VM pipeline ---------- */

struct vmlog_vm_pipeline {
	struct list_head link;
	int slot;
	u64 epoch;

	/* liveness watchdog (per-VM): jiffies_64 of last drained record + check gate. */
	u64 last_record_j;
	u64 last_liveness_check_j;

	int nr_vcpus;                       /* vmlog_vm_vcpus_per_vm(), clamped */
	void *ingress_va[FLUSHER_MAX_VCPUS];/* cached at spawn (stable for VM life) */

	struct task_struct *copy_task;
	struct task_struct *write_task;

	/* Single appender, single file: no bank index, no generation counters. */
	struct file *log_filp;
	u64 total_written;
	loff_t file_bytes;
	unsigned int log_run_index;
	u32 ingress_ring_cap;

	/* Event handshake — replaces poll-sleeps that sat on the guest-critical
	 * path.  A staging-full copy thread used to sleep a whole write_wake_us
	 * per retry while the guest spun in .Lring_spin; now it asks the write thread
	 * to drain and waits for the answer.  Every wait keeps its original poll
	 * value as a timeout, so a lost wakeup degrades to the old polling
	 * behaviour instead of hanging.
	 *
	 * write_kick is a "note left on the desk": it is set before wake_up()
	 * and consumed by the write thread *before* it starts working, so a kick that
	 * lands mid-drain survives and short-circuits the next wait.
	 * drain_seq lets a stalled copy thread tell "the write thread ran" apart from
	 * a spurious wakeup.
	 */
	wait_queue_head_t copy_wq;   /* copy waits here for staging room */
	wait_queue_head_t write_wq;  /* write thread waits here for work */
	atomic_t write_kick;
	atomic_t drain_seq;           /* bumped by the write thread after each drain */

	/* zstd state (this VM's write thread is the only user) */
	zstd_parameters zparams;
	zstd_cctx *zcctx;
	void *zcctx_wksp;
	u8 *comp_out;
	size_t comp_out_cap;
	u8 frame_hdr[VMLOG_ZFRAME_HDR_SIZE];

	u8 *drain_tmp;                      /* STAGING_DRAIN_BATCH_SLOTS * SLOT_SIZE */
};

/* Manager-owned list of live pipelines (only the manager thread touches it). */
static LIST_HEAD(pipelines);
static struct task_struct *manager_task;

/* ---------- helpers ---------- */

static bool ingress_ring_size_kb_valid(unsigned int kb)
{
	return kb >= 4 && kb <= 1024 && (kb & (kb - 1)) == 0;
}

static u32 calc_ingress_ring_cap(unsigned int kb)
{
	return (u32)(((u64)kb * 1024ULL - BUF_HDR_SIZE) / SLOT_SIZE);
}

static void sanitize_poll_on_load(void)
{
	if (!copy_poll_us) copy_poll_us = MIN_POLL_US;
	if (!write_wake_us) write_wake_us = MIN_POLL_US;
	if (!manager_poll_us) manager_poll_us = MIN_POLL_US;
}

/* ---------- per-pipeline zstd ---------- */

static int zstd_pl_init(struct vmlog_vm_pipeline *pl)
{
	size_t raw_max = (size_t)STAGING_DRAIN_BATCH_SLOTS * SLOT_SIZE;
	size_t wksp_sz;

	pl->zparams = zstd_get_params(VMLOG_ZSTD_LEVEL, raw_max);
	wksp_sz = zstd_cctx_workspace_bound(&pl->zparams.cParams);
	pl->zcctx_wksp = vmalloc(wksp_sz);
	if (!pl->zcctx_wksp)
		return -ENOMEM;
	pl->zcctx = zstd_init_cctx(pl->zcctx_wksp, wksp_sz);
	if (!pl->zcctx) {
		vfree(pl->zcctx_wksp);
		pl->zcctx_wksp = NULL;
		return -EINVAL;
	}
	pl->comp_out_cap = zstd_compress_bound(raw_max);
	pl->comp_out = vmalloc(pl->comp_out_cap);
	if (!pl->comp_out) {
		vfree(pl->zcctx_wksp);
		pl->zcctx_wksp = NULL;
		pl->zcctx = NULL;
		return -ENOMEM;
	}
	return 0;
}

static void zstd_pl_free(struct vmlog_vm_pipeline *pl)
{
	if (pl->comp_out) { vfree(pl->comp_out); pl->comp_out = NULL; }
	if (pl->zcctx_wksp) { vfree(pl->zcctx_wksp); pl->zcctx_wksp = NULL; }
	pl->zcctx = NULL;
}

static void write_meta(struct vmlog_vm_pipeline *pl)
{
	u8 meta[DISK_META_SIZE];
	loff_t pos = 0;

	put_unaligned_le64(pl->total_written, meta);
	kernel_write(pl->log_filp, meta, DISK_META_SIZE, &pos);
}

static u32 write_frame_to_disk(struct vmlog_vm_pipeline *pl,
			       const u8 *src, u32 nslots)
{
	u32 raw_len = nslots * (u32)SLOT_SIZE;
	const u8 *payload;
	u32 comp_len;
	u8 method;
	size_t csize;
	loff_t pos;
	ssize_t ret;
	u32 crc;

	if (!nslots)
		return 0;

	csize = zstd_compress_cctx(pl->zcctx, pl->comp_out, pl->comp_out_cap,
				   src, raw_len, &pl->zparams);
	if (zstd_is_error(csize) || csize >= raw_len) {
		method = VMLOG_ZFRAME_METHOD_STORED;
		payload = src;
		comp_len = raw_len;
	} else {
		method = VMLOG_ZFRAME_METHOD_ZSTD;
		payload = pl->comp_out;
		comp_len = (u32)csize;
	}

	crc = crc32(0, payload, comp_len);

	memset(pl->frame_hdr, 0, sizeof(pl->frame_hdr));
	put_unaligned_le32(VMLOG_ZFRAME_MAGIC, pl->frame_hdr + VMLOG_ZFRAME_OFF_MAGIC);
	put_unaligned_le32(raw_len,  pl->frame_hdr + VMLOG_ZFRAME_OFF_RAW_LEN);
	put_unaligned_le32(comp_len, pl->frame_hdr + VMLOG_ZFRAME_OFF_COMP_LEN);
	pl->frame_hdr[VMLOG_ZFRAME_OFF_METHOD] = method;
	put_unaligned_le32(crc, pl->frame_hdr + VMLOG_ZFRAME_OFF_CRC32);

	pos = pl->file_bytes;
	ret = kernel_write(pl->log_filp, pl->frame_hdr, VMLOG_ZFRAME_HDR_SIZE, &pos);
	if (ret != (ssize_t)VMLOG_ZFRAME_HDR_SIZE)
		return 0;
	ret = kernel_write(pl->log_filp, payload, comp_len, &pos);
	if (ret != (ssize_t)comp_len)
		return 0;

	pl->file_bytes = pos;
	pl->total_written += nslots;
	return nslots;
}

static u32 write_seg_to_disk(struct vmlog_vm_pipeline *pl,
			     const u8 *src, u32 nslots)
{
	loff_t pos;
	size_t sz;
	ssize_t ret;

	if (!nslots)
		return 0;
	pos = (loff_t)DISK_META_SIZE + (loff_t)pl->total_written * SLOT_SIZE;
	sz  = (size_t)nslots * SLOT_SIZE;
	ret = kernel_write(pl->log_filp, src, sz, &pos);
	if (ret != (ssize_t)sz)
		return 0;
	pl->total_written += nslots;
	write_meta(pl);
	return nslots;
}

/* ---------- copy thread: this VM's per-vCPU ingress → its staging ---------- */

static void drain_vcpu_to_staging(struct vmlog_vm_pipeline *pl, int vcpu)
{
	void *sec = pl->ingress_va[vcpu];
	u32 tail, head, avail, cap = pl->ingress_ring_cap;
	u64 seq;

	if (!sec)
		return;

	tail = READ_ONCE(*(u32 *)sec);
	head = READ_ONCE(*((u32 *)sec + 1));

	if (head >= tail)
		avail = head - tail;
	else
		avail = head + cap - tail;

	if (avail == 0)
		return;

	/* liveness: records present → refresh this VM's last-record timestamp. */
	WRITE_ONCE(pl->last_record_j, get_jiffies_64());

	seq = (u64)atomic64_inc_return(&flush_seq);

	if (cap > 1 && avail >= cap - 1) {
		long long nhit = atomic64_inc_return(&ingress_full_counter);

		pr_info_ratelimited("[VMLOG-FLUSHER] INGRESS_FULL slot=%d vcpu=%d cap=%u avail=%u tail=%u head=%u ingress_full=%lld seq=%llu\n",
			pl->slot, vcpu, cap, avail, tail, head, nhit, (unsigned long long)seq);
	}

	{
		u32 consumed;
		u32 p1 = min(avail, cap - tail);
		u32 p2 = avail - p1;
		const char *base = (const char *)sec + BUF_HDR_SIZE;

		u32 got1 = vmlog_staging_push(pl->slot, base + (u64)tail * SLOT_SIZE, p1);
		u32 got2 = (got1 == p1 && p2 > 0) ?
			   vmlog_staging_push(pl->slot, base, p2) : 0;
		consumed = got1 + got2;

		/* Publish progress NOW.  The guest trampoline spins on this tail
		 * (.Lring_spin in logger_trampoline.S), so every slot we free has
		 * to reach it immediately.  Holding the update until the retry
		 * loop below finished is what turned one staging-full event into a
		 * multi-second guest freeze. */
		WRITE_ONCE(*(u32 *)sec, (tail + consumed) % cap);

		if (consumed < avail) {
			atomic64_inc(&vmlog_staging_full_count);
			pr_info_ratelimited("[VMLOG-FLUSHER] STAGING_FULL slot=%d vcpu=%d stalled=%u seq=%llu\n",
				pl->slot, vcpu, avail - consumed, (unsigned long long)seq);

			while (consumed < avail && !kthread_should_stop()) {
				u32 cur, need, r1, r2, g1, g2;
				int seq0 = atomic_read(&pl->drain_seq);

				/* Ask the write thread to drain right now and wait for it to
				 * report progress, instead of sleeping a full
				 * write_wake_us per retry.  The timeout keeps the old
				 * polling behaviour as the fail-safe. */
				atomic_set(&pl->write_kick, 1);
				wake_up(&pl->write_wq);
				wait_event_hrtimeout(pl->copy_wq,
					atomic_read(&pl->drain_seq) != seq0 ||
					kthread_should_stop(),
					ns_to_ktime((u64)write_wake_us * NSEC_PER_USEC));

				cur  = (tail + consumed) % cap;
				need = avail - consumed;
				r1   = min(need, cap - cur);
				r2   = need - r1;
				g1   = vmlog_staging_push(pl->slot, base + (u64)cur * SLOT_SIZE, r1);
				g2   = (g1 == r1 && r2 > 0) ?
				       vmlog_staging_push(pl->slot, base, r2) : 0;
				consumed += g1 + g2;

				if (g1 + g2)
					WRITE_ONCE(*(u32 *)sec,
						   (tail + consumed) % cap);
			}
		}
	}
}

static int copy_thread_fn(void *data)
{
	struct vmlog_vm_pipeline *pl = data;

	while (!kthread_should_stop()) {
		int i;

		for (i = 0; i < pl->nr_vcpus; i++)
			drain_vcpu_to_staging(pl, i);

		/* THRESHOLD: this is what replaces the writer's timer as the drain
		 * trigger.  Self-limiting — once the write thread has emptied
		 * staging the next pass sees occupancy below the mark and stays
		 * quiet; if it is already running the kick is just a flag set. */
		if (threshold_slots &&
		    vmlog_staging_avail(pl->slot) > threshold_slots) {
			atomic_set(&pl->write_kick, 1);
			wake_up(&pl->write_wq);
		}

		/* liveness watchdog: a VM that has produced records but drained none
		 * for > liveness_ms is flagged (mechanism-agnostic silence detector).
		 * Rate-gated to one check per window; gate short-circuits most polls. */
		if (liveness_ms) {
			u64 now = get_jiffies_64();
			unsigned long thr = msecs_to_jiffies(liveness_ms);

			if (time_after64(now, READ_ONCE(pl->last_liveness_check_j) + thr)) {
				WRITE_ONCE(pl->last_liveness_check_j, now);
				if (pl->last_record_j &&
				    time_after64(now, READ_ONCE(pl->last_record_j) + thr)) {
					long long n = atomic64_inc_return(&liveness_silence);

					pr_warn_ratelimited("[VMLOG-LIVENESS] slot=%d silence>%ums silence_count=%lld (possible evasion/halt)\n",
						pl->slot, liveness_ms, n);
				}
			}
		}

		usleep_range(copy_poll_us, copy_poll_us);
	}
	return 0;
}

/* ---------- write thread: this VM's staging → its disk file ---------- */

/* Returns the number of slots actually freed from staging.  Callers use a
 * non-zero return as "there is room now" — signalling on a zero-slot pass
 * would let copy and the write thread wake each other in a tight loop whenever the
 * disk cannot make progress. */
static u32 drain_staging_to_disk(struct vmlog_vm_pipeline *pl)
{
	u32 remaining = vmlog_staging_avail(pl->slot);
	u32 drained = 0;

	if ((long long)remaining > atomic64_read(&staging_max_occupied))
		atomic64_set(&staging_max_occupied, (long long)remaining);

	while (remaining > 0) {
		u32 want = min_t(u32, remaining, STAGING_DRAIN_BATCH_SLOTS);
		u32 got, written;

		got = vmlog_staging_drain(pl->slot, pl->drain_tmp, want);
		if (got == 0)
			break;

		written = compress ? write_frame_to_disk(pl, pl->drain_tmp, got)
				   : write_seg_to_disk(pl, pl->drain_tmp, got);
		if (written < got)
			pr_warn_ratelimited("[VMLOG-FLUSHER] partial staging->disk slot=%d: %u/%u\n",
					    pl->slot, written, got);
		remaining -= got;
		drained += got;
		if (kthread_should_stop())
			break;
	}
	return drained;
}

static int write_thread_fn(void *data)
{
	struct vmlog_vm_pipeline *pl = data;

	while (!kthread_should_stop()) {
		u32 drained;

		/* Consume the kick BEFORE working: one raised while we drain then
		 * survives and makes the wait below return immediately. */
		atomic_set(&pl->write_kick, 0);

		drained = drain_staging_to_disk(pl);

		/* Tell a staging-full copy thread that there is room again — only
		 * when we actually freed slots, so a stuck disk falls back to the
		 * timeout instead of ping-ponging wakeups with copy. */
		if (drained) {
			atomic_inc(&pl->drain_seq);
			wake_up(&pl->copy_wq);
		}

		/* We are the only appender, so we can fsync our own file with
		 * nothing to prove and nobody to hand off to.  One fsync per pass
		 * amortises the fixed cost (device flush + journal commit) over
		 * every frame the pass wrote; there is no cheaper way to make a
		 * write durable, only a wider batch to spread the cost over.
		 * Skip empty passes — an fsync with nothing dirty is pure cost.
		 * NOTE: this serialises fsync with draining (same thread). It is
		 * absorbed while drain throughput > guest production, which is the
		 * single stability condition of this design. */
		if (drained) {
			if (!compress)
				write_meta(pl);
			vfs_fsync(pl->log_filp, 0);
		}

		wait_event_hrtimeout(pl->write_wq,
				     atomic_read(&pl->write_kick) ||
				     kthread_should_stop(),
				     ns_to_ktime((u64)write_wake_us * NSEC_PER_USEC));
	}
	return 0;
}

/* ---------- pipeline files ---------- */

static bool file_exists_kernel(const char *path)
{
	struct file *f = filp_open(path, O_RDONLY, 0);

	if (IS_ERR(f))
		return false;
	filp_close(f, NULL);
	return true;
}

static unsigned int choose_log_run_index(int slot)
{
	char path[512];
	unsigned int idx;

	for (idx = 0; idx < 10000; idx++) {
		snprintf(path, sizeof(path), "%s/vm%d_s%u.log", log_dir, slot, idx);
		if (!file_exists_kernel(path))
			return idx;
	}
	return 0;
}

static int pl_open_files(struct vmlog_vm_pipeline *pl)
{
	char path[512];
	u8 meta_zero[DISK_META_SIZE];
	loff_t pos;
	int ret;

	pl->log_run_index = choose_log_run_index(pl->slot);
	memset(meta_zero, 0, DISK_META_SIZE);

	snprintf(path, sizeof(path), "%s/vm%d_s%u.log",
		 log_dir, pl->slot, pl->log_run_index);
	pl->log_filp = filp_open(path, O_RDWR | O_CREAT | O_EXCL | O_LARGEFILE, 0644);
	if (IS_ERR(pl->log_filp)) {
		ret = PTR_ERR(pl->log_filp);
		pl->log_filp = NULL;
		pr_err("[VMLOG-FLUSHER] slot=%d cannot open %s: %d\n", pl->slot, path, ret);
		return ret;
	}
	ret = vfs_truncate(&pl->log_filp->f_path, (loff_t)DISK_META_SIZE);
	if (ret < 0) {
		filp_close(pl->log_filp, NULL);
		pl->log_filp = NULL;
		return ret;
	}
	pl->total_written = 0;
	pos = 0;
	if (compress) {
		kernel_write(pl->log_filp, VMLOG_ZSTD_FILE_MAGIC,
			     VMLOG_ZSTD_FILE_MAGIC_SIZE, &pos);
		pl->file_bytes = VMLOG_ZSTD_FILE_MAGIC_SIZE;
	} else {
		kernel_write(pl->log_filp, meta_zero, DISK_META_SIZE, &pos);
	}
	return 0;
}

/* ---------- manager: spawn / reap per-VM pipelines ---------- */

static void pl_reset_ring_full(struct vmlog_vm_pipeline *pl)
{
	int i;

	for (i = 0; i < pl->nr_vcpus; i++) {
		void *data = vmlog_vm_data_va(pl->slot, pl->epoch, i);

		if (data)
			WRITE_ONCE(*(u64 *)((u8 *)data + DATA_RING_FULL_OFF), 0ULL);
	}
}

static struct vmlog_vm_pipeline *pl_find(int slot, u64 epoch)
{
	struct vmlog_vm_pipeline *pl;

	list_for_each_entry(pl, &pipelines, link)
		if (pl->slot == slot && pl->epoch == epoch)
			return pl;
	return NULL;
}

static void pl_reap(struct vmlog_vm_pipeline *pl)
{
	if (pl->copy_task)  { kthread_stop(pl->copy_task);  pl->copy_task = NULL; }
	if (pl->write_task) { kthread_stop(pl->write_task); pl->write_task = NULL; }

	if (pl->log_filp) {
		if (!compress)
			write_meta(pl);
		vfs_fsync(pl->log_filp, 0);
		filp_close(pl->log_filp, NULL);
		pl->log_filp = NULL;
	}
	zstd_pl_free(pl);
	if (pl->drain_tmp) { vfree(pl->drain_tmp); pl->drain_tmp = NULL; }
	pr_info("[VMLOG-FLUSHER] slot=%d pipeline reaped (run=%u)\n", pl->slot, pl->log_run_index);
	list_del(&pl->link);
	kfree(pl);
}

static void pl_spawn(int slot, u64 epoch)
{
	struct vmlog_vm_pipeline *pl;
	int i, maxv;

	pl = kzalloc(sizeof(*pl), GFP_KERNEL);
	if (!pl)
		return;
	pl->slot = slot;
	pl->epoch = epoch;
	pl->ingress_ring_cap = calc_ingress_ring_cap(ingress_ring_size_kb);
	if (pl->ingress_ring_cap > INGRESS_RING_CAP)
		pl->ingress_ring_cap = INGRESS_RING_CAP;
	init_waitqueue_head(&pl->copy_wq);
	init_waitqueue_head(&pl->write_wq);
	atomic_set(&pl->write_kick, 0);
	atomic_set(&pl->drain_seq, 0);

	maxv = vmlog_vm_vcpus_per_vm();
	if (maxv > FLUSHER_MAX_VCPUS)
		maxv = FLUSHER_MAX_VCPUS;
	pl->nr_vcpus = maxv;
	for (i = 0; i < maxv; i++)
		pl->ingress_va[i] = vmlog_vm_ingress_va(slot, epoch, i);

	pl->drain_tmp = vmalloc((size_t)STAGING_DRAIN_BATCH_SLOTS * SLOT_SIZE);
	if (!pl->drain_tmp)
		goto err_free;
	if (compress && zstd_pl_init(pl))
		goto err_tmp;
	if (pl_open_files(pl))
		goto err_zstd;

	pl_reset_ring_full(pl);

	pl->copy_task = kthread_run(copy_thread_fn, pl, "vmlog_copy%d", slot);
	if (IS_ERR(pl->copy_task)) { pl->copy_task = NULL; goto err_files; }
	sched_set_fifo(pl->copy_task);

	pl->write_task = kthread_run(write_thread_fn, pl, "vmlog_write%d", slot);
	if (IS_ERR(pl->write_task)) {
		pl->write_task = NULL;
		kthread_stop(pl->copy_task); pl->copy_task = NULL;
		goto err_files;
	}
	sched_set_fifo_low(pl->write_task);

	list_add_tail(&pl->link, &pipelines);
	pr_info("[VMLOG-FLUSHER] slot=%d pipeline started (epoch=%llu run=%u vcpus=%d ring_cap=%u thres=%u slots): %s/vm%d_s%u.log\n",
		slot, (unsigned long long)epoch, pl->log_run_index, pl->nr_vcpus,
		pl->ingress_ring_cap, threshold_slots, log_dir, slot, pl->log_run_index);
	return;

err_files:
	if (pl->log_filp) { filp_close(pl->log_filp, NULL); pl->log_filp = NULL; }
err_zstd:
	zstd_pl_free(pl);
err_tmp:
	if (pl->drain_tmp) { vfree(pl->drain_tmp); pl->drain_tmp = NULL; }
err_free:
	kfree(pl);
	pr_err("[VMLOG-FLUSHER] slot=%d pipeline spawn failed\n", slot);
}

#define MANAGER_MAX_VMS_SNAP  256   /* snapshot buffer; count may exceed (rare) */

static int manager_thread_fn(void *data)
{
	int *slots;
	u64 *epochs;

	slots = kmalloc_array(MANAGER_MAX_VMS_SNAP, sizeof(*slots), GFP_KERNEL);
	epochs = kmalloc_array(MANAGER_MAX_VMS_SNAP, sizeof(*epochs), GFP_KERNEL);
	if (!slots || !epochs) {
		kfree(slots);
		kfree(epochs);
		pr_err("[VMLOG-FLUSHER] manager: snapshot alloc failed\n");
		return -ENOMEM;
	}

	while (!kthread_should_stop()) {
		struct vmlog_vm_pipeline *pl, *tmp;
		int n, i;

		n = vmlog_vm_active(slots, epochs, MANAGER_MAX_VMS_SNAP);
		if (n > MANAGER_MAX_VMS_SNAP)
			n = MANAGER_MAX_VMS_SNAP;

		/* Spawn pipelines for newly-active VMs. */
		for (i = 0; i < n; i++)
			if (!pl_find(slots[i], epochs[i]))
				pl_spawn(slots[i], epochs[i]);

		/* Reap pipelines whose VM is no longer active (or slot reused). */
		list_for_each_entry_safe(pl, tmp, &pipelines, link) {
			bool still = false;

			for (i = 0; i < n; i++)
				if (slots[i] == pl->slot && epochs[i] == pl->epoch) {
					still = true;
					break;
				}
			if (!still)
				pl_reap(pl);
		}

		usleep_range(manager_poll_us, manager_poll_us);
	}

	/* Module unload: reap all remaining pipelines. */
	{
		struct vmlog_vm_pipeline *pl, *tmp;

		list_for_each_entry_safe(pl, tmp, &pipelines, link)
			pl_reap(pl);
	}

	kfree(slots);
	kfree(epochs);
	return 0;
}

/* ---------- init / exit ---------- */

static int __init vmlog_flusher_init(void)
{
	if (!ingress_ring_size_kb_valid(ingress_ring_size_kb)) {
		pr_err("[VMLOG-FLUSHER] invalid ingress_ring_size_kb=%u\n", ingress_ring_size_kb);
		return -EINVAL;
	}
	sanitize_poll_on_load();

	/* staging_mb is operator-stated (kvm-intel owns the ring and exports no
	 * capacity accessor), same contract as ingress_ring_size_kb. */
	recompute_threshold_slots();

	atomic64_set(&vmlog_staging_full_count, 0);
	atomic64_set(&staging_max_occupied, 0);
	atomic64_set(&ingress_full_counter, 0);

	manager_task = kthread_run(manager_thread_fn, NULL, "vmlog_manager");
	if (IS_ERR(manager_task)) {
		int ret = PTR_ERR(manager_task);

		manager_task = NULL;
		pr_err("[VMLOG-FLUSHER] failed to start manager thread: %d\n", ret);
		return ret;
	}

	pr_info("[VMLOG-FLUSHER] threshold flusher started: log_dir=%s ingress_ring_size_kb=%u staging_mb=%u threshold=%u%%(%u slots) copy_poll=%uus write_poll=%uus manager_poll=%uus compress=%u\n",
		log_dir, ingress_ring_size_kb, staging_mb, threshold_pct, threshold_slots,
		copy_poll_us, write_wake_us, manager_poll_us, compress);
	return 0;
}

static void __exit vmlog_flusher_exit(void)
{
	if (manager_task) {
		kthread_stop(manager_task);   /* reaps all pipelines on the way out */
		manager_task = NULL;
	}
	{
		long long occ = atomic64_read(&staging_max_occupied);

		pr_info("[VMLOG-FLUSHER] peak staging occupancy = %lld slots (%lld MB)\n",
			occ, occ * (long long)SLOT_SIZE / (1024 * 1024));
	}
	pr_info("[VMLOG-FLUSHER] stopped\n");
}

module_init(vmlog_flusher_init);
module_exit(vmlog_flusher_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("VMLog host disk flusher (multi-VM: per-VM copy/write, single log file, occupancy-driven drain)");
