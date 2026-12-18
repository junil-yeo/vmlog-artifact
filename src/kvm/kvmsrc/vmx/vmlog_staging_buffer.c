// SPDX-License-Identifier: GPL-2.0
/*
 * vmlog_staging_buffer.c — Host-side staging ring buffer for VMLog.
 *
 * Purpose
 * -------
 * The per-vCPU 1024 KB ingress buffer (INGRESS_RING_CAP=21845 slots)
 * provides a large in-EPT[1] buffer to absorb bursts.  The staging buffer
 * here acts as the intermediate cushion between the per-vCPU ingress buffer
 * drain loop and the slower kernel_write() / vfs_fsync() path on disk.
 *
 * Multi-VM (per-slot rings)
 * -------------------------
 * VMLog supports N concurrently-running VMs, each assigned a registration-order
 * slot (0,1,2,...) by the VM registry in vmx.c.  Each VM gets its OWN staging
 * ring so its records never merge with another VM's.  Rings are keyed by slot in
 * an xarray (unbounded — no structural VM cap; the only limit is host memory,
 * which is the operator's concern).  Slot 0 (the single-VM common case) is also
 * cached in a static pointer so its push/drain hot path is a single READ_ONCE,
 * byte-for-byte the cost of the old single-global design.
 *
 * Architecture (per VM)
 * ---------------------
 *   EPT[1] logger_trampoline → per-vCPU ingress buffer (1024 KB, per-vCPU)
 *                    ↓  (this VM's copy_task in vmlog_flusher.ko)
 *               this VM's staging ring (this module; staging_mb, default 32 MB, in a 64 MB allocation)
 *                    ↓  (this VM's write_task in vmlog_flusher.ko)
 *                this VM's disk file  (kernel_write + vfs_fsync)
 *
 * API (slot_alloc/slot_free: called by the vmx.c registry in this module;
 *      push/drain/avail/full_count: EXPORT_SYMBOL for vmlog_flusher.ko)
 * ----------------------------------------------------------
 *   vmlog_staging_slot_alloc(slot)      — allocate this VM's ring (VM register)
 *   vmlog_staging_slot_free(slot)       — free it (VM destroy)
 *   vmlog_staging_push(slot, slots, n)  — copy n×48B physical slots into staging
 *   vmlog_staging_drain(slot, out, n)   — consume up to n slots from staging
 *   vmlog_staging_avail(slot)           — snapshot of available (unconsumed) slots
 *   vmlog_staging_full_count            — cumulative stall events (aggregate; the
 *                                         flusher owns/increments this counter)
 *
 * Lifecycle note (UAF safety)
 * ---------------------------
 *   A VM's ring is freed only at VM destroy (vmx_vm_destroy), NOT at VMCALL 104
 *   (vmlog unload).  Under the harness teardown order (disarm unloads the
 *   flusher before the guest powers off / the VM is destroyed) the flusher — the
 *   only push/drain caller — is already gone by the time a ring is freed, so the
 *   hot path never races a free.  Lookups tolerate a missing ring (return 0).
 *
 * Ring parameters (per ring)
 * ---------------
 *   Size: module parameter staging_mb (2..64 MB, default 32, 2MB granularity).
 *   Slot: SLOT_SIZE (48B) = [trans_header:8B][BPF_chunk:40B] opaque.
 *   SPSC lock-free: producer = a VM's copy_task, consumer = its write_task.
 *   Cap-1 principle: full when (head+1) % cap == tail.  Non-power-of-2 capacity.
 *   Physical buffer always vzalloc'd at STAGING_MB_MAX so staging_mb can be
 *   retuned live without reallocation.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/vmalloc.h>
#include <linux/atomic.h>
#include <linux/cache.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/xarray.h>
#include <linux/spinlock.h>
#include <linux/moduleparam.h>
#include <linux/export.h>
#include "vmlog_abi.h"

#define STAGING_SLOT_SIZE   SLOT_SIZE

/* Per-VM staging ring.  head/tail on separate cache lines to avoid false sharing. */
struct vmlog_staging_ring {
	u32 head ____cacheline_aligned_in_smp;  /* producer (copy_task) */
	u32 tail ____cacheline_aligned_in_smp;  /* consumer (write_task) */
	u32 cap;                                /* effective slot count (non-pow2 OK) */
	u8 *buf;                                /* vzalloc'd ring storage (MAX size) */
};

/* slot -> struct vmlog_staging_ring*.  Unbounded (no VM cap). */
static DEFINE_XARRAY(vmlog_staging_rings);
/* Fast path cache for slot 0 (single-VM common case): avoids the xarray lookup so
 * the slot-0 hot path is identical in cost to the old single-global design. */
static struct vmlog_staging_ring *primary_ring;
/* Serializes alloc/free/live-resize against each other (not against push/drain:
 * rings are freed only at VM destroy, after the flusher is gone). */
static DEFINE_SPINLOCK(vmlog_staging_map_lock);

/* Module parameter: staging buffer size in MB (2..64, default 32).  Applies to
 * every VM's ring.  0644 (runtime-writable): a write retunes the EFFECTIVE
 * capacity of all live rings and resets them. */
static unsigned int staging_mb = STAGING_MB_DEFAULT;
static const struct kernel_param_ops staging_mb_ops;
module_param_cb(staging_mb, &staging_mb_ops, &staging_mb, 0644);
MODULE_PARM_DESC(staging_mb, "Per-VM staging buffer size in MB (2..64, step 2; default 32). "
	"Runtime-writable (0644): retunes effective capacity of all VM rings, resets them.");

/* Cumulative stall count (aggregate across VMs): times a copy thread blocked
 * waiting for staging space.  The flusher increments and resets this. */
atomic64_t vmlog_staging_full_count;
EXPORT_SYMBOL(vmlog_staging_full_count);

static inline struct vmlog_staging_ring *ring_get(int slot)
{
	if (slot == 0)
		return READ_ONCE(primary_ring);
	if (slot < 0)
		return NULL;
	return xa_load(&vmlog_staging_rings, (unsigned long)slot);
}

static inline u32 staging_eff_cap(unsigned int mb)
{
	return (u32)((u64)mb * 1024 * 1024 / STAGING_SLOT_SIZE);
}

/*
 * vmlog_staging_slot_alloc — allocate a VM's staging ring (called on VM register).
 * The physical buffer is vzalloc'd at MAX so staging_mb live-resize needs no
 * realloc.  Idempotent: re-alloc of an existing slot just returns 0.
 */
int vmlog_staging_slot_alloc(int slot)
{
	struct vmlog_staging_ring *r, *old;
	u64 alloc_bytes = (u64)STAGING_MB_MAX * 1024 * 1024;

	if (slot < 0)
		return -EINVAL;

	spin_lock(&vmlog_staging_map_lock);
	old = xa_load(&vmlog_staging_rings, (unsigned long)slot);
	spin_unlock(&vmlog_staging_map_lock);
	if (old)
		return 0;  /* already present */

	r = kzalloc(sizeof(*r), GFP_KERNEL);
	if (!r)
		return -ENOMEM;

	r->buf = vzalloc(alloc_bytes);
	if (!r->buf) {
		kfree(r);
		pr_err("[KVM-STAGING] slot %d: failed to alloc %u MB ring\n",
		       slot, STAGING_MB_MAX);
		return -ENOMEM;
	}
	r->cap  = staging_eff_cap(clamp_val(staging_mb, STAGING_MB_MIN, STAGING_MB_MAX));
	r->head = 0;
	r->tail = 0;

	spin_lock(&vmlog_staging_map_lock);
	if (xa_store(&vmlog_staging_rings, (unsigned long)slot, r, GFP_ATOMIC)) {
		/* store failed (ENOMEM inside xarray) */
		spin_unlock(&vmlog_staging_map_lock);
		vfree(r->buf);
		kfree(r);
		return -ENOMEM;
	}
	if (slot == 0)
		WRITE_ONCE(primary_ring, r);
	spin_unlock(&vmlog_staging_map_lock);

	pr_info("[KVM-STAGING] slot %d ring: alloc=%u MB, effective cap=%u slots\n",
		slot, STAGING_MB_MAX, r->cap);
	return 0;
}

/*
 * vmlog_staging_slot_free — free a VM's ring (called at VM destroy only, when the
 * flusher is already unloaded, so no push/drain can race this).
 */
void vmlog_staging_slot_free(int slot)
{
	struct vmlog_staging_ring *r;

	if (slot < 0)
		return;

	spin_lock(&vmlog_staging_map_lock);
	r = xa_erase(&vmlog_staging_rings, (unsigned long)slot);
	if (slot == 0)
		WRITE_ONCE(primary_ring, NULL);
	spin_unlock(&vmlog_staging_map_lock);

	if (r) {
		vfree(r->buf);
		kfree(r);
		pr_info("[KVM-STAGING] slot %d ring freed\n", slot);
	}
}

/*
 * vmlog_staging_push — copy n 48-byte physical slots into a VM's staging ring.
 * Single producer (that VM's copy_task).  Returns slots actually pushed.
 */
unsigned int vmlog_staging_push(int slot, const void *slots, unsigned int n)
{
	struct vmlog_staging_ring *r = ring_get(slot);
	u32 cap, head, tail, free, to_push, first, second;

	if (!r)
		return 0;

	cap  = READ_ONCE(r->cap);
	head = r->head;
	tail = smp_load_acquire(&r->tail);

	if (!cap || head >= cap || tail >= cap)
		return 0;

	free = (tail > head) ? (tail - head - 1)
			     : (cap - head + tail - 1);
	to_push = min_t(u32, n, free);
	if (!to_push)
		return 0;

	first = min_t(u32, to_push, cap - head);
	second = to_push - first;

	memcpy(r->buf + (u64)head * STAGING_SLOT_SIZE,
	       slots, (u64)first * STAGING_SLOT_SIZE);
	if (second)
		memcpy(r->buf,
		       (const u8 *)slots + (u64)first * STAGING_SLOT_SIZE,
		       (u64)second * STAGING_SLOT_SIZE);

	head += to_push;
	if (head >= cap)
		head -= cap;
	smp_store_release(&r->head, head);

	return to_push;
}
EXPORT_SYMBOL(vmlog_staging_push);

/*
 * vmlog_staging_drain — consume up to n slots from a VM's staging ring.
 * Single consumer (that VM's write_task).  Returns slots copied to *out.
 */
unsigned int vmlog_staging_drain(int slot, void *out, unsigned int n)
{
	struct vmlog_staging_ring *r = ring_get(slot);
	u32 cap, tail, head, avail, to_drain, first, second;

	if (!r)
		return 0;

	cap  = READ_ONCE(r->cap);
	tail = r->tail;
	head = smp_load_acquire(&r->head);

	if (!cap || head >= cap || tail >= cap)
		return 0;

	avail = (head >= tail) ? (head - tail)
			       : (cap - tail + head);
	to_drain = min_t(u32, n, avail);
	if (!to_drain)
		return 0;

	first = min_t(u32, to_drain, cap - tail);
	second = to_drain - first;

	memcpy(out,
	       r->buf + (u64)tail * STAGING_SLOT_SIZE,
	       (u64)first * STAGING_SLOT_SIZE);
	if (second)
		memcpy((u8 *)out + (u64)first * STAGING_SLOT_SIZE,
		       r->buf,
		       (u64)second * STAGING_SLOT_SIZE);

	tail += to_drain;
	if (tail >= cap)
		tail -= cap;
	smp_store_release(&r->tail, tail);
	return to_drain;
}
EXPORT_SYMBOL(vmlog_staging_drain);

/*
 * vmlog_staging_avail — snapshot of available (unconsumed) slot count for a VM.
 */
unsigned int vmlog_staging_avail(int slot)
{
	struct vmlog_staging_ring *r = ring_get(slot);
	u32 h, t, cap;

	if (!r)
		return 0;

	cap = READ_ONCE(r->cap);
	h = smp_load_acquire(&r->head);
	t = smp_load_acquire(&r->tail);
	if (!cap)
		return 0;
	return (h >= t) ? (h - t) : (cap - t + h);
}
EXPORT_SYMBOL(vmlog_staging_avail);

/* Called from vmx_init(): clamp/align the staging_mb param.  Per-VM rings are
 * allocated later on VM register. */
int vmlog_staging_init(void)
{
	unsigned int mb = clamp_val(staging_mb, STAGING_MB_MIN, STAGING_MB_MAX);

	mb = ALIGN(mb, 2);
	staging_mb = mb;
	atomic64_set(&vmlog_staging_full_count, 0);
	pr_info("[KVM-STAGING] multi-VM staging ready: per-VM alloc=%u MB, effective=%u MB (%u slots), %lu B/slot\n",
		STAGING_MB_MAX, mb, staging_eff_cap(mb), STAGING_SLOT_SIZE);
	return 0;
}

/*
 * staging_mb_set — 0644 setter for live staging resize.
 * Retunes cap of EVERY live VM ring to the clamped/aligned size and
 * resets each ring.  No reallocation (physical buffers are MAX-sized).
 */
static int staging_mb_set(const char *val, const struct kernel_param *kp)
{
	struct vmlog_staging_ring *r;
	unsigned long slot;
	unsigned int mb;
	u32 new_cap;
	int rc;

	rc = kstrtouint(val, 0, &mb);
	if (rc)
		return rc;
	mb = clamp_val(mb, STAGING_MB_MIN, STAGING_MB_MAX);
	mb = ALIGN(mb, 2);
	new_cap = staging_eff_cap(mb);

	spin_lock(&vmlog_staging_map_lock);
	*(unsigned int *)kp->arg = mb;
	xa_for_each(&vmlog_staging_rings, slot, r) {
		WRITE_ONCE(r->cap, new_cap);
		WRITE_ONCE(r->head, 0);
		WRITE_ONCE(r->tail, 0);
	}
	spin_unlock(&vmlog_staging_map_lock);
	pr_info("[KVM-STAGING] staging_mb live-resized to %u MB (cap=%u slots); all VM rings reset\n",
		mb, new_cap);
	return 0;
}

static const struct kernel_param_ops staging_mb_ops = {
	.set = staging_mb_set,
	.get = param_get_uint,
};

/* Called from __vmx_exit(): free any rings still present (defensive; normally all
 * VMs are destroyed first). */
void vmlog_staging_exit(void)
{
	struct vmlog_staging_ring *r;
	unsigned long slot;

	spin_lock(&vmlog_staging_map_lock);
	xa_for_each(&vmlog_staging_rings, slot, r) {
		xa_erase(&vmlog_staging_rings, slot);
		vfree(r->buf);
		kfree(r);
	}
	WRITE_ONCE(primary_ring, NULL);
	spin_unlock(&vmlog_staging_map_lock);
	xa_destroy(&vmlog_staging_rings);
}
