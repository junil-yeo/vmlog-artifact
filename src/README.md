# Source

What each part is and which files hold it, by where it runs.

## Guest side

**`guest/vmlog/` — VMLog**, the guest module that records events. It hooks 86 system calls and 13 kernel functions beneath them,
so an attacker in the kernel cannot avoid it by skipping system calls. It copies
its recorder out of the module into memory of its own, so unloading the module
does not remove it, and `cleanup/` holds the module that does.
`src/vmlog.c` is the recorder, the hooks and the crossing stub in one module.
`src/xom_pcrel.py` is a build step that lists the code the module relocates.
`cleanup/clean_vmlog.c` takes an armed VMLog down after its module is gone.
`include/vmlog_abi.h` is the guest-side ABI and the record format the parser
decodes.

**`guest/vmlog-e/` — VMLog-E**, the same design with the recorder written in
eBPF. It keeps VMLog's protected view and host side unchanged, and runs on many
kernel versions without rebuilding. Only the step into the protected view is
handed off, since eBPF programs may not execute `vmfunc` themselves and a small
kernel module executes it on their behalf. In exchange it protects less. Its
eBPF code stays readable, and it sees only the system-call boundary.
`src/bpf/` is the eBPF recorder. `src/kmod/` is the crossing module
(`vmlog_e_main.c` the kfunc the eBPF program calls, `vmlog_e_crossing.c` the
crossing stub, byte for byte VMLog's, `vmlog_e_protect.c` the request for host
protection). `src/loader/` loads and attaches the eBPF program. Host protection
of VMLog-E is opt-in (`vmlog_e_loader --protect`), and `load-vmloge.sh` runs
without it, as the paper's measurements did.

**`guest/vmexit/` — VMExit**, a dummy for performance comparison: VMLog with
its VMFUNC replaced by a VM exit. `src/vmexit.c` builds VMLog's own `vmlog.c`
with that one change, so each record is built exactly as VMLog builds it and
the difference between the two is the cost of the crossing.

The comparison favours VMExit. The host drops each record at the exit, and
VMExit runs with none of VMLog's protection (no protected view, execute-only
code, write-protected hooks or page-table guard). Its numbers are a lower bound
for any VM-exit design.

**`guest/*.sh`** arm and disarm the three in the guest (`guest/README.md`).

**`sclat/`** — `sclat.c` times one system call in a loop, `sclat_exectgt.c` is
its exec target, and `run-sclat.sh` runs all twelve in the guest.

## Host side

**`kvm/` — the patched KVM** (`kvm.ko`, `kvm-intel.ko`, Linux 6.6) on the
host. It builds the protected view, makes the recorder execute-only,
write-protects the hook sites and the page tables in front of them so the guest
cannot unhook VMLog, and holds the ingress rings and staging buffers.
`kvmsrc/` is Linux 6.6.0 KVM with VMLog's changes (`PROVENANCE.md` tells them
apart). `Makefile` builds it against the running kernel.

**`host/flusher/` — the flusher**, the host module with the copy and
write threads, with `load_flusher` and `unload_flusher`. The copy thread's
interval is the one setting that depends on the machine.

**`host/parser/` — the parser**, `vmlog_parser`, which turns the flusher's log
files back into readable records.

**`host/load-guest.sh`** loads the host side and boots the guest
(`host/README.md`).

## Building

**Host side.** `src/host/load-guest.sh` builds `kvm/`, `host/flusher/` and
`sclat/` for the running kernel into `build/<kernel>/`. By hand: `make -C
src/kvm`, then `make -C src/host/flusher`. Both need the running kernel's
headers and the compiler that kernel was built with.

**Parser.** `make -C src/host/parser` (needs `libzstd-dev`). Run it on the
flusher's log files, which `load-guest.sh` puts in `/var/tmp/vmlog/`:

```bash
src/host/parser/vmlog_parser -summary /var/tmp/vmlog/vm0_s1.log   # or -all, -sample, -meta
```

It reads one file as a stream, in the same memory whatever the file's size,
and checks each vCPU's sequence numbers for lost, repeated or misplaced
records. `-all` prints the records in file order, each vCPU's in time order.
For one time order across vCPUs, pipe it through `sort -s -k3,3g`.

**Guest side.** The modules in `prebuilt/guest/` are built for the guest
disk's kernel (6.9.12-060912-generic). For another guest kernel, build them on
the guest with that kernel's headers and the compiler it was built with:

```bash
make -C src/guest/vmlog            # src/vmlog.ko, cleanup/clean_vmlog.ko
make -C src/guest/vmexit           # src/vmexit.ko (needs src/guest/vmlog beside it)
make -C src/guest/vmlog-e/src      # also needs clang, llvm, libbpf-dev and pahole (dwarves)
```

and put the results where `prebuilt/guest/` has them before running
`load-guest.sh`. VMLog's guest modules are written for Linux 6.9.

## The ABI between guest and host

`kvm/kvmsrc/vmx/vmlog_abi.h` (host) and `guest/vmlog/include/vmlog_abi.h`
(guest) share the constants that place things in memory: GPAs, page and ring
layout, VMCALL numbers. Change them together, or guest and host disagree on
where things are. The record format lives only in the guest copy, since the
host carries 40-byte chunks without parsing them.
