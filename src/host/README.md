# Host side

`load-guest.sh` puts VMLog's host side in place and boots the guest. Run it as
root from anywhere in the repository:

```bash
sudo src/host/load-guest.sh [options]
sudo src/host/load-guest.sh stop
```

| Option | Default | |
|---|---|---|
| `--disk FILE` | `guest-disk/guest.qcow2` | the guest disk |
| `--key FILE` | `guest-disk/guest_key` | the ssh key for the guest's account |
| `--user NAME` | `vmlog` | the guest's account |
| `--ssh-port N` | `2222` | host port forwarded to the guest's ssh |
| `--poll-us N` | `3500` | the flusher's copy-poll interval, in microseconds |
| `--persist` | off | write to the disk itself. By default the guest runs on a throwaway overlay and the disk is left as it was |

## What it does

1. **check** — an Intel CPU with VMFUNC and execute-only EPT, no kernel
   lockdown (Secure Boot off), the guest disk and key. A host kernel other
   than 6.6.x gets a warning.
2. **build materials** — the running kernel's headers, the compiler that
   kernel was built with (named in its configuration), `make`, a static C
   library, QEMU and `ssh`. Missing ones are installed with `apt-get`. On a
   host without `apt-get` it lists what is missing and stops. Headers that the
   package sources do not carry (a mainline kernel's, for one) have to be
   installed by hand.
3. **build** — `src/kvm`, `src/host/flusher` and `src/sclat` for the running
   kernel, into `build/<kernel>/`. Later runs rebuild only what changed.
4. **kvm** — unloads the stock KVM and loads VMLog's, with APICv, EPT A/D bits
   and nested virtualization off.
5. **flusher** — loads the flusher, which writes the guest's records to
   `/var/tmp/vmlog/vm0_s<N>.log`.
6. **guest** — boots the disk with QEMU (4 vCPUs, 3 GB, ssh on
   `127.0.0.1:<port>`).
7. **deploy** — copies the guest side into the guest's `~/vmlog`: the scripts
   from `src/guest/` and `src/sclat/run-sclat.sh`, the modules from
   `prebuilt/guest/`, and the sclat binaries built before. It ends by
   printing the `ssh` command.

`stop` powers the guest off, unloads the flusher and loads the stock KVM
again. VMLog's KVM otherwise stays loaded until `stop` or a reboot.

## When it stops

| Message | Cause | What to do |
|---|---|---|
| `could not unload the stock KVM` | Another virtual machine, or some process, holds `/dev/kvm`. The script lists them. | Shut it down and run again. |
| `VMLog's kvm.ko / kvm-intel.ko did not load` | The modules do not fit the running kernel, or the kernel refuses unsigned modules. The stock KVM is loaded again. | Check that the host runs Linux 6.6.x and that Secure Boot is off. `dmesg` has the kernel's reason. |
| `VMLog's KVM did not build` | Usually a kernel that is not 6.6.x, or headers that do not match it. | `build/<kernel>/build.log` has the compiler output. |
| `kernel lockdown is on` | Secure Boot is on. | Turn it off in the firmware. |
| `no headers for the running kernel` | The headers are not installed and not in the package sources. | Install the headers package that came with the kernel. |
| `no guest disk` | `guest-disk/` is empty. | Download the guest disk from the `v1.0` release, or pass `--disk` and `--key`. |
| `a guest from an earlier run is still up` | | `sudo src/host/load-guest.sh stop` |

## The copy-poll interval

The guest cannot tell the host that a ring has records, so the flusher's copy
thread looks every `--poll-us` microseconds. If a vCPU's ring fills before the
next look, that vCPU waits rather than dropping records, so too long an
interval shows up as stalls under heavy load, and too short a one costs host
CPU. The stall counters are in `vmlog_parser -meta`. 3500 us is a safe start.
The paper's measurements tuned it per machine.
