# What is in this tree

`kvmsrc/` is stock Linux 6.6.0 KVM with two sets of changes on top. They came
from different places and are worth telling apart. Naming is what separates
them, so this note gives the naming rather than a file list — a list would go
stale the first time either side grows a file.

## 1. kvm-introvirt

The KVM-side support for IntroVirt, one of the systems the paper's Figure 4
compares against. It was merged into the KVM the paper measured, so it stays
here and the KVM is the same one. This artifact does not run IntroVirt; the
code is idle unless an IntroVirt tool attaches to a virtual machine.

It is everything named `introspection`, `mem_access`, `mem_event`,
`pause_count`, `KVM_ATTACH_VM`, `KVM_SET_MEM_ACCESS`, `KVM_TRANSLATE_DTB`,
`set_pte_perms`, `set_cr_monitor`, `update_syscall_intercept`, and the `0xFACE`
hypercall — together with the `kvm_x86_ops` entries and the `hdr_override`
structures and ioctl numbers those need.

It is carried as received, not reviewed or corrected.

## 2. VMLog

The subject of the paper. All of it is tagged `VMLOG` or `vmlog_`.

`vmx/vmlog_abi.h` is the host-side copy of the record format;
`src/guest/vmlog/include/vmlog_abi.h` is the guest-side copy. The record
layout constants in the two must be changed together — the guest builds chunks
against its copy and the host parses them against its own, so a change to one
alone decodes as valid records with wrong fields.
