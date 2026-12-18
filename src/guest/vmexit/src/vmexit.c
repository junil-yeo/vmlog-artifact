// SPDX-License-Identifier: GPL-2.0
/*
 * vmexit.c — VMexit control baseline (single module, self-owned entry point).
 *
 * PERFORMANCE-COMPARISON CONTROL ONLY.  No security, no isolation, no EPT[1],
 * no XOM, no WP self-protection, no self-copy.  It reuses VMLog's record
 * generation VERBATIM (via #include) but its delivery is a bare no-op VMCALL 200
 * instead of the VMFUNC EPT[0]->EPT[1] crossing.  So the guest per-record work is
 * IDENTICAL to vmlog and the vmlog-vs-vmexit sweep isolates ONLY the delivery
 * cost (VMFUNC crossing vs a plain no-op VM exit).
 *
 * DESIGN RULE: vmlog.c stays COMPLETELY vmexit-agnostic — every vmexit-specific
 * action lives in THIS file:
 *   - `#define VMEXIT_CONTROL` selects vmlog.c's existing compile-time branches:
 *     the delivery stub becomes `mov $200,%eax; vmcall; ret` (no crossing) and
 *     vmlog_init/exit skip the EPT[1]/bounce-CR3/LBR/self-copy bring-up+teardown.
 *   - vmlog.c registers its own module_init/exit; we SUPPRESS that registration
 *     (push_macro + neutralize around the include) so THIS file owns the entry
 *     point.  The include re-includes <linux/module.h>, but its header guard
 *     skips it, so the neutralized macros survive through vmlog.c; pop_macro then
 *     restores the real ones for our own registration below.
 *
 * Why a self-owned init: vmlog binds each trampoline's fbody-branch (the direct
 * branch into the hooked function body) inside self_copy, which vmexit skips.
 * We therefore seal those branches IN PLACE (flip .vmfunc_critical RW, bind,
 * restore ROX) and — critically — do it BEFORE vmlog_init arms the hooks, so no
 * armed-but-unbound trampoline can ever branch to the 0xB0D1B0D1 sentinel.
 *
 * Load: insmod vmexit.ko direct_hook=1 self_protect=0 hook_mode=all
 *       (the same hook set VMLog is measured with -- the ablation isolates the
 *        crossing, so anything else that differs would be measured as if it
 *        were the crossing)
 */
#include <linux/module.h>   /* set the header guard so the neutralized macros below survive the include */

#pragma push_macro("module_init")
#pragma push_macro("module_exit")
#undef  module_init
#undef  module_exit
#define module_init(fn)     /* suppress vmlog.c's registration; vmexit owns the entry point */
#define module_exit(fn)
#define VMEXIT_CONTROL
#include "../../vmlog/src/vmlog.c"
#pragma pop_macro("module_exit")
#pragma pop_macro("module_init")

/*
 * Seal each trampoline's fbody-branch to its real fentry continuation IN PLACE.
 * vmlog does this inside self_copy (against the writable copy); vmexit has no
 * copy, so bind the module's own .vmfunc_critical text: flip it RW, seal
 * (base==orig, the in-place mode xom_bind_fbody documents), restore ROX.
 * All referenced symbols (xom_vmfunc, vfd_xom_end, xom_bind_fbody, vfd_kln_*)
 * come from the #included vmlog.c — same translation unit, so they resolve
 * directly with no export needed.
 */
static int __init vmexit_bind_fbodies_inplace(void)
{
	int (*p_smrw)(unsigned long, int);
	int (*p_smro)(unsigned long, int);
	int (*p_smx )(unsigned long, int);
	unsigned long xbase = (unsigned long)(void *)&xom_vmfunc & PAGE_MASK;
	unsigned long xend  = ((unsigned long)vfd_xom_end + PAGE_SIZE - 1) & PAGE_MASK;
	unsigned long npg   = (xend - xbase) >> PAGE_SHIFT;

	if (vfd_kln_resolve())
		return -ENOENT;
	p_smrw = (void *)vfd_kln_fn("set_memory_rw");
	p_smro = (void *)vfd_kln_fn("set_memory_ro");
	p_smx  = (void *)vfd_kln_fn("set_memory_x");
	if (!p_smrw || !p_smro || !p_smx) {
		pr_err("vmexit: set_memory_* resolve failed (rw=%d ro=%d x=%d)\n",
		       !!p_smrw, !!p_smro, !!p_smx);
		return -ENOSYS;
	}
	p_smrw(xbase, npg);
	xom_bind_fbody((void *)xbase, xbase);   /* base==orig -> in-place seal */
	p_smro(xbase, npg);
	p_smx(xbase, npg);
	return 0;
}

static int __init vmexit_init(void)
{
	int r = vmexit_bind_fbodies_inplace();   /* seal BEFORE vmlog_init arms the hooks */

	if (r)
		return r;
	return vmlog_init();                      /* VMEXIT_CONTROL init: parse_mode + register (bound) */
}

module_init(vmexit_init);
module_exit(vmlog_exit);   /* VMEXIT_CONTROL exit: plain unregister, crash-free */
