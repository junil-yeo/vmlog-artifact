# VMLog

This repository is the source code of VMLog, the system presented in the
paper below, with scripts to load it on a host and arm it in a guest.

## Publication

**VMLog: Exit-Free Hypervisor-Enforced Protection for Audit Logging under a
Compromised Kernel.** Junil Yeo and Kyu Hyung Lee, University of Georgia. NDSS
2027.

```bibtex
@inproceedings{yeo2027vmlog,
  title     = {{VMLog}: Exit-Free Hypervisor-Enforced Protection for Audit Logging under a Compromised Kernel},
  author    = {Yeo, Junil and Lee, Kyu Hyung},
  booktitle = {Network and Distributed System Security Symposium (NDSS)},
  year      = {2027}
}
```

## What VMLog is

VMLog is a hypervisor-enforced architecture for secure and efficient audit
logging. It protects both the mechanism that records events and the records it
produces from an attacker who controls the kernel, by keeping them outside the
kernel's reach. Hypervisor-based isolation usually costs a VM exit per event,
which audit workloads cannot sustain. VMLog avoids it by building on Intel
VMFUNC to move each record into a protected execution context without a VM
exit.

## How it works

VMLog has three parts. A module in the guest kernel records events, a patched
KVM on the host holds a protected place for records to go, and a host thread
moves them to disk.

1. **Recording in the guest.** When a monitored kernel function is called,
   ftrace sends it to a VMLog trampoline. The trampoline, the code that builds
   the record and the code that hands it over all sit in one execute-only
   region, so the guest can run them but can neither read nor change them.
   Building the record calls no kernel function outside that region, and the
   record crosses over in CPU registers alone, so the recording path touches the
   kernel as little as possible.
2. **Crossing without a VM exit.** The record leaves the guest through Intel
   VMFUNC, which switches the guest's memory view in a few instructions and
   never hands control to the hypervisor. The switch lands in a protected view
   that maps only the recording path and a per-vCPU ingress ring, so the guest
   cannot use it to reach anything else, and a record cannot be read or changed
   once it is in the ring. A second VMFUNC returns, and the function carries on.
3. **Draining on the host.** The guest cannot signal the host without a VM
   exit, so a host copy thread visits every vCPU's ring on a fixed interval and
   moves the records to a staging buffer, and a write thread puts them in a log
   file. The guest never waits on disk. If a ring fills between two visits, that
   vCPU waits for the next one instead of dropping a record, which is why the
   interval is set for each machine.

## Repository layout

```
src/
  guest/vmlog/      VMLog, the guest module
  guest/vmlog-e/    VMLog-E, the same design with an eBPF recorder
  guest/vmexit/     VMExit, a performance-comparison dummy: VMLog with VMFUNC
                    replaced by a VM exit
  guest/*.sh        arm and disarm them in the guest
  kvm/              the patched KVM
  host/flusher/     the flusher
  host/parser/      decodes the flusher's log files
  host/load-guest.sh  loads the host side and boots the guest
  sclat/            a benchmark that times twelve system calls
prebuilt/guest/     the guest modules, built for the guest disk's kernel
```

`src/README.md` describes each part and how to build it. `src/host/`,
`src/guest/` and `prebuilt/` have READMEs of their own.

## Requirements

| Host | Requirement |
|---|---|
| CPU | Intel, Haswell or later (VMFUNC, execute-only EPT) |
| Machine | bare metal, VT-x on, Secure Boot off |
| Kernel | Linux 6.6.x with its headers, 6.6.120 recommended (the paper's) |
| Tools | compiler, `make`, QEMU, `ssh` (installed by `load-guest.sh` if missing) |
| KVM | no other virtual machine while VMLog's KVM is loaded |

| Guest | Requirement |
|---|---|
| Kernel | Linux 6.9.x, 6.9.12 recommended (the paper's) |
| Modules | `prebuilt/guest/` for 6.9.12, rebuilt from `src/` for other 6.9.x |
| Access | an account with `sudo`, reached by `ssh` with a key |

A guest disk that meets these (Ubuntu 24.04, Linux 6.9.12, account `vmlog`,
key `guest_key`) is in the `v1.0` release.

## Quick start

**Host**

```bash
mkdir -p guest-disk && cd guest-disk
curl -fL --remote-name-all https://github.com/junil-yeo/vmlog-ndss2027/releases/download/v1.0/{guest.qcow2,guest_key,guest_key.pub,SHA256SUMS}
sha256sum -c SHA256SUMS && cd ..
sudo src/host/load-guest.sh
ssh -i guest-disk/guest_key -p 2222 vmlog@127.0.0.1
```

**Guest**

```bash
sudo ~/vmlog/load-vmlog.sh
```

## Measuring VMLog, VMLog-E and VMExit

`run-sclat.sh` times twelve system calls in the guest under whatever is armed.

```bash
~/vmlog/run-sclat.sh [rep N]
```

The times vary with the hardware. The paper's measurements used an Intel Core
i5-7200U (2 cores, 4 threads) with 8 GB of memory.

## Reproducing the paper's comparison with eAudit

The artifact for the paper's per-event comparison of VMLog with eAudit
(Figure 4) is archived at https://doi.org/10.5281/zenodo.25105092, with its
own instructions.

## License

GPL-2.0 (`LICENSE`), including the modules built from this source in
`prebuilt/`. `src/kvm/` is Linux's KVM with changes on top, under the kernel's
own GPL-2.0.
