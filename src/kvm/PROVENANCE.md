# What is in this tree

`kvmsrc/` is stock Linux 6.6.0 KVM with VMLog's changes on top. It also
carries IntroVirt's KVM-side logic, and a few small build shims. Each part is
named below by the identifiers it uses.

## VMLog

The subject of the paper. Most of it is tagged `vmlog` in some casing (`VMLOG`,
`VMLog`, `vmlog_`). The rest is the EPT[1] crossing machinery around it, which
goes by `logger_trampoline`, `vacuum_*`, `eptp_list`, `wp_*`, `ept0_*`,
`BOUNCE_*` / `BPT_*` and the `[KVM-VAC-*]` messages.

`src/kvm/kvmsrc/vmx/vmlog_abi.h` is the host-side copy of the ABI and
`src/guest/vmlog/include/vmlog_abi.h` the guest-side copy. The constants they
share (GPAs, page and ring layout, VMCALL numbers) must be changed together, or
guest and host disagree on where things are. The record format lives only in the
guest copy, since the host carries 40-byte chunks without parsing them.

## IntroVirt support

The paper compares VMLog with IntroVirt, a virtual-machine-introspection
system, on the same KVM, so IntroVirt's KVM-side logic is merged into this tree.
It is taken from kvm-introvirt as received and neither reviewed nor corrected,
so the comparator stays the one the paper cites. It is the code named
`introspection`, `mem_access`, `mem_event`, `syscall_hook`, `vmcall_hook`,
`kvm_deliver_*_event`, the ioctls from `KVM_ATTACH_VM` to
`KVM_VCPU_INJECT_SYSENTER` and the `0xFACE` hypercall, with the hooks and
structures those need. It stays idle unless an IntroVirt client attaches.

## Build shims

The source is Linux 6.6.0, but it is built as a module against the headers of
whatever 6.6.x the host runs, and later 6.6 releases changed a few internal
interfaces KVM uses. These small changes, unrelated to VMLog, bridge the gap:

- `asm_volatile_goto` in `svm/svm_ops.h` and `vmx/vmx_ops.h`: later 6.6.x
  dropped the macro, so it is defined again here.
- the `HAVE_SHRINKER_ALLOC` blocks in `mmu/mmu.c`: the memory-shrinker API was
  reworked (`shrinker_alloc()`), and a stable series may carry the rework, so
  the Makefile looks for it in the headers and the code uses whichever form is
  there.
- `TRACE_INCLUDE_PATH` in `trace.h`: lets the trace header be found when KVM
  is built outside the kernel tree.
- the `-I $(src)` and `-isystem` lines in `kvmsrc/Makefile`: the first puts
  this tree's patched headers ahead of the stock copies in the headers package,
  the second adds the compiler's own include directory. (The `logger_trampoline`
  and `vmlog_staging_buffer` lines in the same file belong to VMLog, not to the
  shims.)

The comments next to each change, and the list at the top of `src/kvm/Makefile`,
give the details.
