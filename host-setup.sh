#!/bin/bash
# host-setup.sh -- prepare this host for the evaluation container: everything
# that can be done from a script.  Run it once, with sudo:
#
#   sudo ./host-setup.sh
#
# It checks the CPU, installs the Linux 6.6.120 host kernel, installs Docker if
# it is missing, fetches and loads the evaluation image, creates the log
# directory the container uses, and makes sure the GRUB menu is shown.  What it
# cannot do -- switching Secure Boot off and picking 6.6.120 at the next boot --
# it prints at the end.  Running it again is harmless.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
KDIR="$HERE/host-kernel"
KREL=6.6.120-0606120-generic
MAINLINE=https://kernel.ubuntu.com/mainline/v6.6.120/amd64
LOGDIR=/var/tmp/vmlog-ae
IMAGE_URL=https://github.com/junil-yeo/vmlog-artifact/releases/download/image

say()  { printf '\n== %s\n' "$*"; }
ok()   { printf '   ok    %s\n' "$*"; }
todo() { printf '   TODO  %s\n' "$*"; TODO=1; }
die()  { printf '!! %s\n' "$*" >&2; exit 1; }
TODO=0
[[ $(id -u) == 0 ]] || die "run with sudo"

say "CPU"
grep -qw vmx /proc/cpuinfo || die "no Intel VMX on this CPU (AMD is not supported; check that VT-x is on in the firmware)"
modprobe msr
msr_byte() { dd if=/dev/cpu/0/msr bs=8 count=1 skip="$(( $1 ))" iflag=skip_bytes status=none | od -An -t u1 | awk -v b="$2" '{print $(b + 1)}'; }
(( ($(msr_byte 0x48b 5) >> 5) & 1 )) || die "this CPU has no VMFUNC (IA32_VMX_PROCBASED_CTLS2 bit 45)"
(( $(msr_byte 0x48c 0) & 1 ))        || die "this CPU has no execute-only EPT (IA32_VMX_EPT_VPID_CAP bit 0)"
ok "$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//'): VMX, VMFUNC, execute-only EPT"

say "host kernel $KREL"
command -v dpkg >/dev/null || die "this script installs .deb packages; on a non-Debian host install Linux 6.6.120 by hand (host-kernel/README.md)"
if dpkg -s "linux-image-unsigned-$KREL" "linux-modules-$KREL" >/dev/null 2>&1; then
  ok "already installed"
else
  cd "$KDIR"
  ls linux-*.deb >/dev/null 2>&1 || {
    for f in $(curl -fsSL $MAINLINE/ | grep -oE 'linux-(image-unsigned|modules)-6\.6\.120[^"]*\.deb' | sort -u); do
      curl -fsSL -O "$MAINLINE/$f"
    done; }
  # CHECKSUMS is the archive's own file: SHA-1 and SHA-256 lines; check the latter
  awk 'length($1) == 64' CHECKSUMS | sha256sum -c --ignore-missing --quiet \
    || die "a kernel package does not match its checksum"
  ls linux-modules-*.deb linux-image-unsigned-*.deb >/dev/null || die "kernel packages missing in $KDIR"
  echo "   installing; if this host has DKMS modules (nvidia, virtualbox, ...) this can take minutes"
  dpkg -i linux-modules-*.deb linux-image-unsigned-*.deb
  ok "installed (packages checked against CHECKSUMS)"
fi

say "Docker"
if command -v docker >/dev/null; then
  ok "$(docker --version)"
else
  command -v apt-get >/dev/null || die "install Docker (https://docs.docker.com/engine/install/) and run this again"
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io >/dev/null
  systemctl enable --now docker >/dev/null 2>&1 || true
  ok "installed docker.io"
fi

say "evaluation image"
cd "$HERE"
for f in vmlog-ae.tar.gz.sha256 vmlog-ae.tar.gz; do
  [[ -f $f ]] || { echo "   downloading $f"; curl -fL# -o "$f.part" "$IMAGE_URL/$f" && mv "$f.part" "$f"; } \
    || die "cannot download $IMAGE_URL/$f"
done
sha256sum -c --quiet vmlog-ae.tar.gz.sha256 || die "vmlog-ae.tar.gz does not match its checksum (delete it and run this again)"
docker load -q -i vmlog-ae.tar.gz >/dev/null || die "docker could not load vmlog-ae.tar.gz"
ok "vmlog-ae loaded (checked against vmlog-ae.tar.gz.sha256)"

say "log directory"
mkdir -p "$LOGDIR"
ok "$LOGDIR (VMLog's host-side logs land here during a run, and are deleted after)"

say "next boot"
if [[ "$(uname -r)" == "$KREL" ]]; then
  ok "already running $KREL"
else
  if grep -qE '^GRUB_TIMEOUT_STYLE=hidden|^GRUB_TIMEOUT=0' /etc/default/grub 2>/dev/null; then
    sed -i -e 's/^GRUB_TIMEOUT_STYLE=.*/GRUB_TIMEOUT_STYLE=menu/' -e 's/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=10/' /etc/default/grub
    update-grub >/dev/null 2>&1
    ok "GRUB menu made visible (10 s)"
  fi
  todo "reboot, and in the GRUB menu pick: Advanced options for Ubuntu > Ubuntu, with Linux $KREL"
fi

say "Secure Boot"
sb=unknown
command -v mokutil >/dev/null && sb=$(mokutil --sb-state 2>/dev/null | grep -oiE 'enabled|disabled' | head -1 | tr A-Z a-z)
if [[ "$sb" == disabled ]]; then
  ok "off"
else
  todo "turn Secure Boot off in the firmware setup (state now: $sb); the 6.6.120 kernel and the modules the container builds are unsigned"
fi

say "result"
if [[ $TODO == 1 ]]; then
  echo "   Do the TODO items above, then run this again; it ends with \"This host is ready.\""
else
  echo "   This host is ready.  Next: sudo ./run.sh"
fi
