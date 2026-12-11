# The evaluation container: loads VMLog's KVM and flusher into the host kernel,
# boots the measurement guest and runs the per-system-call benchmark (sclat)
# for VMLog and eAudit.
#
# The host kernel is fixed (Linux 6.6.120-0606120-generic, host-kernel/), so the
# KVM and flusher modules are built here, once, against that kernel's headers,
# and the host needs no headers or compiler.
#
# Build (from the repository root, with the 6.6.120 packages in host-kernel/;
# see host-kernel/README.md):
#   docker build -f docker/Dockerfile -t vmlog-ae .
# Run: see README.md.

# ---- build: the modules, the benchmark, and the tuning load -------------------
FROM ubuntu:24.04 AS build
# gcc-13 is the compiler the host kernel was built with; kbuild asks for it by
# name.  libelf1 is what the headers' prebuilt objtool links against.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      gcc-13 gcc make libc6-dev libelf1 \
 && rm -rf /var/lib/apt/lists/*
COPY host-kernel/CHECKSUMS host-kernel/linux-headers-*.deb /tmp/hk/
RUN cd /tmp/hk && awk 'length($1) == 64' CHECKSUMS | sha256sum -c --ignore-missing \
 && [ "$(ls linux-headers-*.deb | wc -l)" = 2 ] \
 && for d in linux-headers-*.deb; do dpkg-deb -x "$d" /tmp/hk/root; done
# (unpacked aside, not over /: the packages' lib/ would replace the /lib symlink)
ENV KREL=6.6.120-0606120-generic KH=/tmp/hk/root/usr/src/linux-headers-6.6.120-0606120-generic
COPY src/kvm     /b/kvm
COPY src/flusher /b/flusher
COPY src/tune    /b/tune
COPY src/sclat   /b/sclat
RUN make -C /b/kvm KVER=$KREL KDIR=$KH \
 && make -C /b/flusher KDIR=$KH \
 && gcc -O2 -pthread -o /b/tune/workload_generator /b/tune/workload_generator.c \
 && gcc -O2 -static -o /b/sclat/sclat /b/sclat/sclat.c \
 && gcc -O2 -static -nostdlib -fno-stack-protector -fno-pie -no-pie \
        -o /b/sclat/sclat_exectgt /b/sclat/sclat_exectgt.c

# ---- run ---------------------------------------------------------------------
FROM ubuntu:24.04
# kmod for insmod/rmmod/modprobe, qemu for the guest, ssh to drive it.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      kmod qemu-system-x86 qemu-utils openssh-client \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /ae
COPY --from=build /b/kvm/kvmsrc/kvm.ko /b/kvm/kvmsrc/kvm-intel.ko kvm/
COPY --from=build /b/flusher/vmlog_flusher.ko /b/flusher/load_flusher /b/flusher/unload_flusher flusher/
COPY --from=build /b/tune/workload_generator tune/
# The benchmark goes into the guest at run time, so what runs is always what
# src/sclat says (the copy baked into the guest disk is not used).
COPY --from=build /b/sclat/sclat /b/sclat/sclat_exectgt sclat/
COPY guest/out/guest.qcow2 guest/out/ae_key guest/
COPY docker/run.sh run.sh
RUN chmod 600 guest/ae_key && chmod +x run.sh flusher/load_flusher flusher/unload_flusher
ENTRYPOINT ["/ae/run.sh"]
