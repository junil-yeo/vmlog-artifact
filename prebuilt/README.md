# Prebuilt guest modules

Built from `src/` for the guest disk's kernel, Linux `6.9.12-060912-generic`
(Ubuntu mainline, which is built with gcc-14). A kernel module loads only on
the kernel build it was made for, so these work on that guest kernel alone.
For another, build them on the guest (`src/README.md`).

| File | From | |
|---|---|---|
| `guest/vmlog/vmlog.ko` | `src/guest/vmlog/src/` | VMLog |
| `guest/vmlog/clean_vmlog.ko` | `src/guest/vmlog/cleanup/` | takes an armed VMLog down |
| `guest/vmlog-e/vmlog_e.ko` | `src/guest/vmlog-e/src/kmod/` | VMLog-E's crossing module |
| `guest/vmlog-e/vmlog_e.bpf.o` | `src/guest/vmlog-e/src/bpf/` | VMLog-E's eBPF recorder |
| `guest/vmlog-e/vmlog_e_loader` | `src/guest/vmlog-e/src/loader/` | loads and attaches it (links libbpf) |
| `guest/vmexit/vmexit.ko` | `src/guest/vmexit/src/` | VMExit, the performance-comparison dummy |

The host-side modules (`kvm.ko`, `kvm-intel.ko`, `vmlog_flusher.ko`) are not
here: the host may run any 6.6.x, so `src/host/load-guest.sh` builds them for
the running kernel.
