#!/bin/bash
# build-guest.sh -- build the guest disk image the evaluation container boots.
#
# Reviewers do not need to run this: the container image ships the disk it
# produces.  It is here so the disk can be inspected and rebuilt.
#
# The guest holds exactly what the per-system-call benchmark (sclat) needs to
# measure VMLog against eAudit:
#   Ubuntu 24.04 cloud image (pinned release, checksum verified)
#   one user, "ae" (uid 1000), logging in with this image's own ssh key only
#   Linux 6.9.12 mainline (image, modules, headers) booted with pti=on
#   VMLog's guest modules          prebuilt/guest/vmlog.ko, clean_vmlog.ko
#   eAudit, baseline build         third_party/eaudit (ecapd, eauditd.py,
#                                  eauditk.[ch], ecapd.so, eauditd.so)
#   BCC (python3-bpfcc) and time   eAudit's runtime
#   sclat, sclat_exectgt           compiled here from src/sclat, kept in ~/sclat
#                                  for the smoke test below only; a run uses the
#                                  static build from the image (docker/Dockerfile)
#                                  and copies it to /tmp (/tmp/sclat_exectgt and
#                                  /tmp/sclat_target are in the source)
#
# Needs on the build host: x86-64 Linux with KVM usable by this user,
# qemu-system-x86, qemu-utils, cloud-image-utils, curl, gcc (13, as on Ubuntu
# 24.04), ssh.  Network access for the downloads below.
#
#   guest/build-guest.sh            -> guest/out/guest.qcow2, ae_key, ae_key.pub
#   CLOUD_IMG=/path/img guest/build-guest.sh   reuse a downloaded base image
set -euo pipefail
AE="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$AE/guest/out"
WORK="$OUT/work"
PORT="${BUILD_SSH_PORT:-2223}"

CLOUD_REL=release-20261017
CLOUD_URL=https://cloud-images.ubuntu.com/releases/noble/$CLOUD_REL/ubuntu-24.04-server-cloudimg-amd64.img
CLOUD_SHA=04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94
GK=https://kernel.ubuntu.com/mainline/v6.9.12/amd64
GK_REL=6.9.12-060912-generic

say() { printf '\n== %s\n' "$*"; }
die() { printf '!! %s\n' "$*" >&2; exit 1; }

mkdir -p "$WORK"
cd "$WORK"

say "inputs"
for f in "$AE/prebuilt/guest/vmlog.ko" "$AE/prebuilt/guest/clean_vmlog.ko" \
         "$AE/third_party/eaudit/ecapd" "$AE/third_party/eaudit/eauditd.py" \
         "$AE/third_party/eaudit/eauditk.c" "$AE/third_party/eaudit/eauditk.h" \
         "$AE/third_party/eaudit/ecapd.so" "$AE/third_party/eaudit/eauditd.so" \
         "$AE/third_party/eaudit/LICENSE" \
         "$AE/src/sclat/sclat.c" "$AE/src/sclat/sclat_exectgt.c"; do
  [[ -f "$f" ]] || die "missing $f"
done
[[ -w /dev/kvm ]] || die "/dev/kvm is not usable by $(id -un)"

say "sclat, for the smoke test (a run uses the image's static build)"
gcc -O2 -o sclat "$AE/src/sclat/sclat.c"
gcc -O2 -static -nostdlib -fno-stack-protector -fno-pie -no-pie -o sclat_exectgt "$AE/src/sclat/sclat_exectgt.c"

say "this image's ssh key"
rm -f "$OUT/ae_key" "$OUT/ae_key.pub"
ssh-keygen -q -t ed25519 -N '' -C ae-guest -f "$OUT/ae_key"
SSH=(ssh -i "$OUT/ae_key" -o BatchMode=yes -o IdentitiesOnly=yes
     -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
     -p "$PORT" ae@127.0.0.1)
SCP=(scp -q -i "$OUT/ae_key" -o BatchMode=yes -o IdentitiesOnly=yes
     -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -P "$PORT")

say "base image $CLOUD_REL"
BASE="${CLOUD_IMG:-$WORK/base.img}"
[[ -f "$BASE" ]] || curl -fsSL -o "$BASE" "$CLOUD_URL"
echo "$CLOUD_SHA  $BASE" | sha256sum -c --quiet || die "base image checksum mismatch"
rm -f disk.qcow2
qemu-img convert -O qcow2 "$BASE" disk.qcow2
qemu-img resize -q disk.qcow2 20G

say "cloud-init seed"
cat > user-data <<EOF
#cloud-config
users:
  - name: ae
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: [ "$(cat "$OUT/ae_key.pub")" ]
ssh_pwauth: false
EOF
printf 'instance-id: vmlog-ae\nlocal-hostname: vmlog-guest\n' > meta-data
cloud-localds seed.iso user-data meta-data

boot() {   # the guest shape the measurements use: 4 vCPUs (2 cores x 2 threads), 3 GB
  qemu-system-x86_64 -enable-kvm -machine q35,accel=kvm \
    -cpu host,host-phys-bits=on,+invpcid -smp 4,sockets=1,cores=2,threads=2 -m 3G \
    -drive file=disk.qcow2,if=virtio,format=qcow2,discard=unmap "$@" \
    -netdev user,id=n,hostfwd=tcp:127.0.0.1:$PORT-:22 -device virtio-net-pci,netdev=n \
    -display none -daemonize -pidfile qemu.pid
}
wait_ssh() { for _ in $(seq 1 120); do "${SSH[@]}" true 2>/dev/null && return 0; sleep 5; done; die "guest unreachable"; }
wait_down() { for _ in $(seq 1 60); do kill -0 "$(cat qemu.pid 2>/dev/null)" 2>/dev/null || return 0; sleep 2; done; die "guest did not power off"; }

say "first boot"
boot -drive file=seed.iso,if=virtio,format=raw,readonly=on
wait_ssh
"${SSH[@]}" 'cloud-init status --wait >/dev/null; id -u' | grep -qx 1000 || die "guest user is not uid 1000"

say "packages: python3-bpfcc, time"
"${SSH[@]}" 'sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends python3-bpfcc time >/dev/null'

say "kernel $GK_REL with pti=on"
"${SSH[@]}" "set -e; d=\$(mktemp -d); cd \$d
  curl -fsSL -O $GK/CHECKSUMS
  for f in \$(curl -fsSL $GK/ | grep -oE 'linux-(headers|image-unsigned|modules)-6\.9\.12[^\"]*\.deb' | sort -u); do curl -fsSL -O $GK/\$f; done
  sha256sum -c --ignore-missing --quiet CHECKSUMS
  sudo dpkg -i linux-*.deb >/dev/null
  cd /; rm -rf \$d
  echo 'GRUB_CMDLINE_LINUX_DEFAULT=\"\$GRUB_CMDLINE_LINUX_DEFAULT pti=on\"' | sudo tee /etc/default/grub.d/99-vmlog-pti.cfg >/dev/null
  sudo update-grub >/dev/null 2>&1"
"${SSH[@]}" 'sudo systemctl poweroff' || true
wait_down

say "second boot: kernel and PTI"
boot
wait_ssh
[[ "$("${SSH[@]}" 'uname -r')" == "$GK_REL" ]] || die "guest did not boot $GK_REL"
"${SSH[@]}" 'grep -qw pti /proc/cpuinfo' || die "page-table isolation is off"

say "VMLog, eAudit, sclat"
"${SSH[@]}" 'mkdir -p ~/vmlog ~/eaudit ~/sclat'
"${SCP[@]}" "$AE/prebuilt/guest/vmlog.ko" "$AE/prebuilt/guest/clean_vmlog.ko" ae@127.0.0.1:vmlog/
"${SCP[@]}" "$AE"/third_party/eaudit/{ecapd,eauditd.py,eauditk.c,eauditk.h,ecapd.so,eauditd.so,LICENSE} ae@127.0.0.1:eaudit/
"${SCP[@]}" sclat sclat_exectgt ae@127.0.0.1:sclat/
"${SSH[@]}" 'chmod +x ~/eaudit/ecapd ~/eaudit/eauditd.py ~/sclat/sclat ~/sclat/sclat_exectgt
'

say "smoke test: sclat runs, eAudit starts and stops"
"${SSH[@]}" 'cp ~/sclat/sclat ~/sclat/sclat_exectgt /tmp/ && printf "sclat\n" > /tmp/sclat_target
  /tmp/sclat read 1000 100 >/dev/null && /tmp/sclat execve 100 100 >/dev/null
  rm -f /tmp/sclat /tmp/sclat_exectgt /tmp/sclat_target' || die "sclat does not run"
"${SSH[@]}" 'set -e; rm -rf /tmp/eaudit-cap; mkdir -p /tmp/eaudit-cap; cd ~/eaudit
  sudo nohup ./ecapd -m eaudit_diagnostic: -s -v2 -b 1.6 -r 16 -w 8 -C -- -C gzipfast:/tmp/eaudit-cap/cap.gz >/tmp/ecapd.log 2>&1 </dev/null &
  for i in $(seq 1 120); do test -f /tmp/eaudit-cap/cap.gz && break; sleep 1; done
  test -f /tmp/eaudit-cap/cap.gz
  sudo pkill -TERM -f "eauditd[.]py"; sleep 3
  ! pgrep -f "eauditd[.]py" >/dev/null
  sudo rm -rf /tmp/eaudit-cap /tmp/ecapd.log' || die "eAudit did not start and stop"

say "clean up: caches, logs, history; cloud-init off for later boots"
"${SSH[@]}" 'sudo apt-get clean; sudo rm -rf /var/lib/apt/lists/*
  sudo touch /etc/cloud/cloud-init.disabled
  sudo journalctl --rotate >/dev/null 2>&1; sudo journalctl --vacuum-time=1s >/dev/null 2>&1
  sudo find /var/log -type f -exec truncate -s 0 {} +
  rm -f ~/.bash_history; sudo rm -f /root/.bash_history
  sudo fstrim -a >/dev/null 2>&1 || true
  sudo systemctl poweroff' || true
wait_down

say "compress"
qemu-img convert -O qcow2 -c disk.qcow2 "$OUT/guest.qcow2"
(cd "$OUT" && sha256sum guest.qcow2 > guest.qcow2.sha256)
rm -rf "$WORK"
ls -la "$OUT"
