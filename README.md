# VMLog — artifact for NDSS 2027 artifact evaluation

Artifact for the paper **VMLog: Exit-Free Hypervisor-Enforced Protection for
Audit Logging under a Compromised Kernel** (NDSS 2027).

During the evaluation, the artifact is accessed through this repository. After
the AEC approves the artifact, the approved version will be archived on Zenodo
under the reserved DOI 10.5281/zenodo.25105092, which will then replace this
repository's URL.

## What this artifact reproduces

This artifact reproduces the paper's per-event benchmark (Figure 4), which
measures the cost VMLog and eAudit each add to twelve system calls in the same
guest on the same host.

The artifact is a scaled-down form of the paper's evaluation. It runs the
per-event benchmark alone, compares VMLog with eAudit alone, and measures one
pass per collector instead of the paper's ten. The per-call cost is what the
system-call-intensive and real-world benchmarks rest on, since they pay it once
per call. Of the systems the paper compares VMLog against, eAudit is the
fastest (Figure 4), so it is the strongest single comparison. One pass gave a
stable result on every host we tried.

## Relation to the figures in the paper

In the submitted paper, Figure 4 gives VMLog's geometric mean over the twelve
calls as 1.5× the unmonitored call and eAudit's as 2.3×. After the rebuttal
these become 1.66× and 2.31× in the final version, and the artifact reproduces
the final figures. Over the ten passes behind the final figures, VMLog's
geometric mean varied by under 1% and eAudit's by up to 11%. VMLog stays well
below eAudit, so the paper's claim holds. Two changes were made during the
rebuttal, and every performance figure of the final version is measured after
them.

1. **VMLog now carries the protection added during the rebuttal.** It is the
   protection that Table IV of the submitted version grades as "Closed under
   HLAT or a nested kernel" for the guest page-table remap scenario (S2). We
   implemented it as working logic, and the VMLog in this artifact runs with
   it.
2. **The benchmark now times each call in the form programs use.**
   - The earlier benchmark timed `close`, `unlink` and `ptrace` in their
     shortest form, a call the kernel rejects at once, which isolates the entry
     and exit a collector intercepts. The revised benchmark closes a real
     descriptor, removes a file made for the purpose and reads a stopped
     child's memory, with the setup outside the timed window.
   - The `execve` window used to include 13 other system calls that the target
     program's C library makes at startup. The target now has no C library, so
     the window holds `execve` alone.
   - The loop runs pinned to one vCPU, so that the scheduler moving it does not
     enter the timing.

The first change adds cost to VMLog alone and the second applies to every
collector alike, so the revised measurement is the more conservative one.
The benchmark this artifact runs uses the same measurement logic as the one
behind Figure 4 of the final version.

## Requirements

### Hardware

An Intel Core or Xeon machine of the Haswell generation (2013) or later (the
artifact uses VT-x, VMFUNC and execute-only EPT). The paper's CPU has no APIC
virtualization (APICv), so the harness turns it off on hosts that have it, to
measure the same way. AMD is not supported, and the setup script checks the
CPU. It runs on bare metal rather than in a virtual machine, with VT-x on and
Secure Boot off in the firmware. The guest takes 4 vCPUs and 3 GB of memory.
About 5 GB of free disk plus a few GB under `/var/tmp` during a run, and
network access once.

### Software

Ubuntu 24.04 (or another Debian-based distribution) running the Linux 6.6.120
host kernel, and Docker. The setup script installs both. The final version's
measurements use the same 6.6.120 kernel (the submitted version lists 6.6.0),
which Ubuntu publishes as ready-made packages, so no evaluator has to build a
kernel. The image holds everything else, namely QEMU, the guest (Ubuntu 24.04,
Linux 6.9.12 with page-table isolation on), VMLog's KVM and guest modules, and
eAudit.

## What the authors checked

Besides the paper's host (i5-7200U), we ran the artifact on two more hosts.
VMLog stayed lower on every host and in every run we made. The size of each
collector's cost depends on the machine, as the paper notes for eAudit's
published figures (Appendix G), so the ratio between the two differs from host
to host.

- **Host 1**, the paper's host, Intel Core i5-7200U (2.5–3.1 GHz,
  2 cores, 4 threads, 8 GB). VMLog 1.71×, eAudit 2.34× (eAudit/VMLog 1.37).
- **Host 2**, Intel Core i9-10900K (3.7–5.3 GHz, 10 cores, 20 threads,
  16 GB). VMLog 2.05×, eAudit 2.31× (eAudit/VMLog 1.13).
- **Host 3**, Intel Xeon E5-2697 v3 (2.6–3.6 GHz, 14 cores, 28 threads,
  188 GB). VMLog 1.77×, eAudit 1.95× (eAudit/VMLog 1.10).

## Overview

1. `sudo ./host-setup.sh` prepares the host. It installs the 6.6.120 kernel
   and Docker, and fetches the evaluation image.
2. Turn Secure Boot off, and reboot into the 6.6.120 kernel.
3. `sudo ./run.sh` runs the evaluation and prints the result.

Everything except step 2 is automated. On the paper's host (i5-7200U) the whole
reproduction takes under 30 minutes.

## Step by step

### 1. Prepare the host

```bash
git clone https://github.com/junil-yeo/vmlog-artifact.git && cd vmlog-artifact
sudo ./host-setup.sh
```

`host-setup.sh`:

- checks the CPU;
- installs the Linux 6.6.120 host kernel, checked against
  `host-kernel/CHECKSUMS`;
- installs Docker if it is missing;
- downloads the evaluation image (`vmlog-ae.tar.gz`, about 1 GB, from this
  repository's release `image`), checks it against its checksum, and loads it
  into Docker;
- creates `/var/tmp/vmlog-ae`;
- makes the GRUB menu visible.

It ends with a list of what is left. Installing the kernel can take several
minutes if the host has DKMS modules (nvidia, VirtualBox, ...). They are not
built for 6.6.120 and stay available under the host's usual kernel.

### 2. Secure Boot off, reboot into 6.6.120

1. **Turn Secure Boot off** in the firmware setup (usually F2, F10, F12 or Del
   at power-on, under "Boot" or "Security"). The 6.6.120 kernel and the KVM
   modules the container loads are not signed, so with Secure Boot on the
   kernel does not boot and the modules do not load.
2. **Reboot into 6.6.120:** in the GRUB menu pick *Advanced options for
   Ubuntu* → *Ubuntu, with Linux 6.6.120-0606120-generic*.

Then run `sudo ./host-setup.sh` again. It ends with "This host is ready."

### 3. Run

```bash
sudo ./run.sh            # one pass per collector
sudo ./run.sh rep N      # N passes per collector
```

`sudo ./run.sh rep N` measures N passes per collector. If the result does not
reproduce on your host, run `sudo ./run.sh rep 10`, the paper's ten passes.

The run prints its progress and ends with the result, which it also saves as
`results/<date-time>/summary.txt` together with what each collector adds to
each call. On the paper's host (i5-7200U) it ends with:

```
slowdown, geometric mean over the 12 calls:  VMLog 1.71x   eAudit 2.34x
result: PASS (VMLog lower than eAudit)
```

Absolute times depend on the machine. The result is **PASS** when VMLog's
geometric mean is lower than eAudit's.

`sudo ./run.sh` starts the container, which then works in six steps.

1. **check** — checks the CPU, the host kernel and that the kernel is not locked
   down.
2. **kvm** — loads VMLog's KVM in place of the stock modules, with APICv, EPT
   accessed/dirty bits and nested virtualization off (a reboot restores the
   stock modules).
3. **guest** — boots the guest.
4. **tune** — tunes how often the host collects VMLog's records, so that VMLog is
   never measured stalled on a full buffer.
5. **sclat** — runs `sclat` on one vCPU, with a pass without a collector, the
   passes under VMLog, the passes under eAudit, and a pass without a collector,
   letting the guest go idle between phases.
6. **report** — writes `results/<date-time>/summary.txt`.

### Measurement details

`sclat` runs on vCPU 1 in every phase, all phases share one guest, and the
unmonitored figure is the mean of the passes before and after the collectors.
Each timed window holds one call, which succeeds. The setup a call needs, such
as the descriptor `close` releases or the file `unlink` removes, is done
outside the window. What each call times:

| call | timed |
|---|---|
| `read`, `write` | 1 byte from `/dev/zero`, to `/dev/null` |
| `close` | a `/dev/null` descriptor opened just before |
| `unlink` | a file created just before |
| `openat` | an existing file |
| `sendto`, `connect` | a UDP socket on loopback that the process listens on |
| `setuid` | to the current uid |
| `kill` | `SIGWINCH` to itself (ignored) |
| `ptrace` | `PTRACE_PEEKDATA` on a stopped child |
| `fork` | until `fork` returns in the parent |
| `execve` | until the first instruction of the new image (no C library) |

### What a run changes on the host

- **KVM.** The container replaces the host's KVM modules (`kvm`, `kvm_intel`)
  with VMLog's. It refuses if another virtual machine is using KVM. They stay
  loaded after the run. **A reboot restores the stock modules.**
- **Logs.** VMLog's records are written by the host kernel under
  `/var/tmp/vmlog-ae` during a run and deleted after.
- Nothing else on the host is changed. The guest runs inside the container.

### If something does not work

Every release file can be fetched without a GitHub login:
`curl -fLO https://github.com/junil-yeo/vmlog-artifact/releases/download/<release>/<file>`.

- **The kernel packages do not download** (the Ubuntu mainline archive does
  not keep every build). Download them from this repository's release
  `host-kernel-6.6.120` into `host-kernel/` and run `host-setup.sh` again. It
  uses the packages it finds there.
- **The host is not Debian-based.** Install Linux 6.6.120 by hand
  (`host-kernel/README.md`), then run `host-setup.sh`.
- **The image does not download.** Download `vmlog-ae.tar.gz` and
  `vmlog-ae.tar.gz.sha256` from this repository's release `image` into the
  repository's top directory and run `host-setup.sh` again. It uses the files
  it finds there.
- **"the host's KVM is in use".** Stop other virtual machines on the host (or reboot),
  then run again.
- **Build the image yourself.** Everything in it is built from this
  repository:

  ```bash
  B=https://github.com/junil-yeo/vmlog-artifact/releases/download
  K=6.6.120-0606120_6.6.120-0606120.202601111443
  (cd host-kernel && curl -fLO $B/host-kernel-6.6.120/linux-headers-${K}_all.deb \
                  && curl -fLO $B/host-kernel-6.6.120/linux-headers-${K/_/-generic_}_amd64.deb)
  mkdir -p guest/out && (cd guest/out && for f in guest.qcow2 guest.qcow2.sha256 ae_key ae_key.pub; do
    curl -fLO $B/guest/$f; done)          # or: guest/build-guest.sh (~10 min)
  sudo docker build -f docker/Dockerfile -t vmlog-ae .
  sudo ./run.sh
  ```

  The Dockerfile builds VMLog's KVM and the flusher against the 6.6.120
  headers, and the benchmark. The host needs neither the headers nor a compiler.
  `guest/build-guest.sh` documents exactly what is in the guest disk.
  The release `guest` includes the guest's ssh key (`ae_key`) on purpose. It
  opens only this throwaway guest, which listens on 127.0.0.1 inside the
  container.
- **Rebuild VMLog's guest modules.** `prebuilt/guest/` holds `vmlog.ko` and
  `clean_vmlog.ko`, built from `src/guest/vmlog/` for the guest kernel. They
  build only against that kernel and its compiler, so rebuild them on Ubuntu
  24.04 running Linux 6.9.12 with its headers (the guest disk is one) and
  `gcc-14`, the compiler that kernel was built with. The default `gcc-13`
  fails. Under `/build/vmlog`, the path compiled into the shipped modules:

  ```bash
  sudo apt-get install -y gcc-14
  sudo mkdir -p /build && sudo chown "$USER" /build && cp -r src/guest/vmlog /build/vmlog
  cd /build/vmlog && make && strip --strip-debug src/vmlog.ko cleanup/clean_vmlog.ko
  ```

  This rebuilds `vmlog.ko` byte for byte as shipped.

## Layout

```
host-setup.sh        prepares the host (step 1)
run.sh               runs the evaluation (step 3)
host-kernel/         the Linux 6.6.120 host kernel: checksums and how to install it
docker/              Dockerfile, and run.sh, the steps of a run inside the container
guest/               build-guest.sh: how the guest disk is built
src/kvm/             VMLog's KVM (kvm.ko, kvm-intel.ko; Linux 6.6 with VMLog's changes)
src/flusher/         the host module that collects records from the guest
src/guest/vmlog/     VMLog's guest module and its teardown module (source)
prebuilt/guest/      the same two modules, built for the guest kernel
src/sclat/           the benchmark: times one call per row; sclat_exectgt is execve's target (no libc)
src/tune/            the load the tuning step drives
third_party/eaudit/  eAudit (baseline build), the system compared against
```

## License

VMLog (`src/`, `prebuilt/`, scripts) is GPL-2.0 (`LICENSE`). eAudit, in
`third_party/eaudit/`, is distributed under its own license (GPL-3.0,
`third_party/eaudit/LICENSE`) and is unmodified.
