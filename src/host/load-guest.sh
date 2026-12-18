#!/bin/bash
# load-guest.sh -- put VMLog's host side in place and boot the guest.
#
#   sudo src/host/load-guest.sh [options]    check, build, swap KVM, load the
#                                            flusher, boot the guest, copy the
#                                            guest side in
#   sudo src/host/load-guest.sh stop         power the guest off, unload the
#                                            flusher, put the stock KVM back
#
# Options
#   --disk FILE      guest disk            (default: guest-disk/guest.qcow2)
#   --key FILE       its ssh private key   (default: guest-disk/guest_key)
#   --user NAME      guest account         (default: vmlog)
#   --ssh-port N     host port for the guest's ssh (default: 2222)
#   --poll-us N      the flusher's copy-poll interval in microseconds (default: 3500)
#   --persist        write changes to the disk itself; by default the guest
#                    runs on a throwaway overlay and the disk stays as it was
#
# See src/host/README.md.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DISK="$ROOT/guest-disk/guest.qcow2"
KEY="$ROOT/guest-disk/guest_key"
GUSER=vmlog
PORT=2222
POLL_US=3500
PERSIST=0
ACTION=start

# Geometry shared by kvm-intel and the flusher; the two must agree.
RING_KB=1024 STAGING_MB=32 THRESHOLD_PCT=80
BOUNCE_LO=0x1000000000 BOUNCE_HI=0x4000000000
LOGDIR=/var/tmp/vmlog                   # where the flusher writes the guest's records
STATE=/run/vmlog-guest                  # qemu pid file, overlay disk
GUEST_KREL=6.9.12-060912-generic        # the kernel prebuilt/guest is built for

say()  { printf '\n== %s\n' "$*"; }
ok()   { printf '   ok    %s\n' "$*"; }
warn() { printf '   warn  %s\n' "$*"; }
die()  { printf '\n!! %s\n' "$*" >&2; exit 1; }

while (( $# )); do
  case "$1" in
    stop)       ACTION=stop ;;
    --disk)     DISK="$(realpath -m "${2:?}")"; shift ;;
    --key)      KEY="$(realpath -m "${2:?}")"; shift ;;
    --user)     GUSER="${2:?}"; shift ;;
    --ssh-port) PORT="${2:?}"; shift ;;
    --poll-us)  POLL_US="${2:?}"; shift ;;
    --persist)  PERSIST=1 ;;
    -h|--help)  sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *)          die "unknown argument: $1 (see --help)" ;;
  esac
  shift
done
[[ $EUID == 0 ]] || die "run as root: sudo $0"
[[ "$POLL_US" =~ ^[1-9][0-9]*$ ]] || die "--poll-us takes a positive number of microseconds"

KREL=$(uname -r)
BUILD="$ROOT/build/$KREL"
FL="$BUILD/src/host/flusher"
KVMKO="$BUILD/src/kvm/kvmsrc"
SSH=(ssh -i "$KEY" -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=5
     -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
     -p "$PORT" "$GUSER@127.0.0.1")
SCP=(scp -q -r -i "$KEY" -o BatchMode=yes -o IdentitiesOnly=yes
     -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -P "$PORT")
g() { "${SSH[@]}" "$@"; }
qemu_alive() { kill -0 "$(cat $STATE/qemu.pid 2>/dev/null)" 2>/dev/null; }
# Build as the user who called sudo, so build/ does not end up owned by root.
as_user() { if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then sudo -u "$SUDO_USER" "$@"; else "$@"; fi; }

stock_kvm_back() {
  lsmod | grep -q '^kvm_intel ' && { rmmod kvm_intel 2>/dev/null && rmmod kvm 2>/dev/null || return 1; }
  modprobe kvm_intel
}

# --------------------------------------------------------------------- stop ---
if [[ $ACTION == stop ]]; then
  say "stop"
  if qemu_alive; then
    g 'sudo systemctl poweroff' >/dev/null 2>&1
    for _ in $(seq 1 60); do qemu_alive || break; sleep 1; done
    qemu_alive && kill "$(cat $STATE/qemu.pid)"
    for _ in $(seq 1 10); do qemu_alive || break; sleep 1; done
    qemu_alive && die "the guest (pid $(cat $STATE/qemu.pid)) did not stop"
    ok "guest powered off"
  else
    ok "no guest running"
  fi
  rm -rf "$STATE"
  if lsmod | grep -q '^vmlog_flusher '; then
    rmmod vmlog_flusher || die "the flusher did not unload"
    ok "flusher unloaded (records stay in $LOGDIR)"
  fi
  if [[ -e /sys/module/kvm_intel/parameters/staging_mb ]]; then
    stock_kvm_back || die "VMLog's KVM is still in use; shut down the other virtual machine and run stop again"
    ok "stock KVM loaded again"
  else
    ok "stock KVM already loaded"
  fi
  exit 0
fi

# ------------------------------------------------------------------ 1 check ---
say "1 check: this host"
grep -qw vmx /proc/cpuinfo || die "no Intel VMX on this CPU (VMLog needs Intel VT-x; AMD is not supported)"
modprobe msr 2>/dev/null
msr_byte() {   # <msr> <byte>
  dd if=/dev/cpu/0/msr bs=8 count=1 skip="$(( $1 ))" iflag=skip_bytes status=none 2>/dev/null \
    | od -An -t u1 | awk -v b="$2" '{print $(b + 1)}'; }
p2=$(msr_byte 0x48b 5); ept=$(msr_byte 0x48c 0)
[[ -n "$p2" && -n "$ept" ]] || die "cannot read the VMX capability MSRs (is VT-x on in the firmware?)"
(( (p2 >> 5) & 1 )) || die "this CPU has no VMFUNC"
(( ept & 1 ))       || die "this CPU has no execute-only EPT"
ok "$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//'): VMFUNC, execute-only EPT"
[[ "$KREL" == 6.6.* ]] && ok "host kernel $KREL" \
  || warn "host kernel $KREL is not 6.6.x; VMLog's KVM is written for Linux 6.6 and may not build"
if [[ -r /sys/kernel/security/lockdown ]] && ! grep -q '\[none\]' /sys/kernel/security/lockdown; then
  die "kernel lockdown is on (usually Secure Boot); the unsigned KVM modules will not load. Turn Secure Boot off."
fi
ok "no kernel lockdown"
qemu_alive && die "a guest from an earlier run is still up (pid $(cat $STATE/qemu.pid)); run: sudo $0 stop"
[[ -f "$DISK" ]] || die "no guest disk at $DISK
   download guest.qcow2 and guest_key from the repository's \`v1.0\` release into
   $ROOT/guest-disk/, or pass --disk and --key"
[[ -f "$KEY" ]] || die "no ssh key at $KEY (pass --key)"
chmod 600 "$KEY"
ok "guest disk $DISK"

# ------------------------------------------------------- 2 build materials ---
say "2 build materials"
HDR=/lib/modules/$KREL/build
need_pkgs=()
# The compiler the running kernel was built with: kbuild calls it by name.
CCNAME=""
if [[ -r $HDR/include/config/auto.conf ]]; then
  CCNAME=$(sed -n 's/^CONFIG_CC_VERSION_TEXT="\{0,1\}\([^ "]*\).*/\1/p' $HDR/include/config/auto.conf)
fi
have_apt=0; command -v apt-get >/dev/null && have_apt=1
if [[ ! -d $HDR ]]; then
  if (( have_apt )) && apt-cache show "linux-headers-$KREL" >/dev/null 2>&1; then
    need_pkgs+=("linux-headers-$KREL")
  else
    die "no headers for the running kernel ($HDR is missing), and they are not in this host's package sources.
   Install the headers package that came with this kernel; for an Ubuntu mainline kernel
   it is linux-headers-<version>_all.deb and linux-headers-<version>-generic_*.deb
   from https://kernel.ubuntu.com/mainline/v<version>/amd64/."
  fi
fi
missing=()
chk() { command -v "$1" >/dev/null || { missing+=("$1"); need_pkgs+=("$2"); }; }
chk make make
[[ -n "$CCNAME" ]] && chk "$CCNAME" "${CCNAME##*-linux-gnu-}"
chk gcc gcc
chk qemu-system-x86_64 qemu-system-x86
chk qemu-img qemu-utils
chk ssh openssh-client
chk insmod kmod
[[ -f /usr/lib/x86_64-linux-gnu/libc.a || -f /usr/lib64/libc.a || -f /usr/lib/libc.a ]] \
  || { missing+=("libc.a"); need_pkgs+=(libc6-dev); }
if (( ${#need_pkgs[@]} )); then
  (( have_apt )) || die "missing: ${missing[*]}; install them with this host's package manager and run again"
  printf '   installing: %s\n' "${need_pkgs[*]}"
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${need_pkgs[@]}" >/dev/null \
    || { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${need_pkgs[@]}" >/dev/null; } \
    || die "apt-get could not install: ${need_pkgs[*]}"
fi
[[ -d $HDR ]] || die "the headers for $KREL are still missing"
ok "headers $HDR, compiler ${CCNAME:-gcc}, make, qemu, ssh"

# ------------------------------------------------------------------ 3 build ---
say "3 build: VMLog's KVM, the flusher and sclat for $KREL"
as_user mkdir -p "$BUILD/src/host" "$BUILD/sclat"
as_user cp -a --update "$ROOT/src/kvm" "$BUILD/src/"
as_user cp -a --update "$ROOT/src/host/flusher" "$BUILD/src/host/"
as_user make -s -C "$BUILD/src/kvm" >"$BUILD/build.log" 2>&1 \
  || { tail -20 "$BUILD/build.log" | sed 's/^/   /'; die "VMLog's KVM did not build against $KREL (full log: $BUILD/build.log)
   It builds on Linux 6.6.x with that kernel's headers and the compiler it was built with."; }
as_user make -s -C "$FL" >>"$BUILD/build.log" 2>&1 \
  || { tail -20 "$BUILD/build.log" | sed 's/^/   /'; die "the flusher did not build (full log: $BUILD/build.log)"; }
as_user gcc -O2 -static -o "$BUILD/sclat/sclat" "$ROOT/src/sclat/sclat.c" \
  && as_user gcc -O2 -static -nostdlib -fno-stack-protector -fno-pie -no-pie \
       -o "$BUILD/sclat/sclat_exectgt" "$ROOT/src/sclat/sclat_exectgt.c" \
  || die "sclat did not build"
ok "$BUILD"

# -------------------------------------------------------------------- 4 kvm ---
say "4 kvm: replace the stock KVM with VMLog's"
current=1
for m in kvm kvm_intel; do
  [[ "$(cat /sys/module/$m/srcversion 2>/dev/null)" == "$(modinfo -F srcversion "$KVMKO/${m/_/-}.ko")" ]] || current=0
done
[[ "$(cat /sys/module/kvm_intel/parameters/enable_apicv 2>/dev/null)" == N ]] || current=0
if (( current )); then
  ok "VMLog's KVM is already loaded"
else
  if lsmod | grep -q '^kvm_intel '; then
    if ! { rmmod kvm_intel 2>/dev/null && rmmod kvm 2>/dev/null; }; then
      echo "   KVM is in use. Processes holding /dev/kvm:" >&2
      for d in /proc/[0-9]*; do
        ls -l "$d/fd" 2>/dev/null | grep -q '/dev/kvm$' \
          && printf '     %s %s (user %s)\n' "${d#/proc/}" "$(tr '\0' ' ' <"$d/cmdline" | cut -c1-80)" "$(stat -c %U "$d")" >&2
      done
      die "could not unload the stock KVM: another virtual machine (or a process holding /dev/kvm) is using it.
   Shut it down and run again."
    fi
  fi
  modprobe irqbypass 2>/dev/null
  if ! insmod "$KVMKO/kvm.ko" 2>/dev/null; then
    dmesg | tail -5 | sed 's/^/   dmesg: /' >&2
    modprobe kvm_intel 2>/dev/null
    die "VMLog's kvm.ko did not load. Check that the host runs Linux 6.6.x and that Secure Boot is off.
   The stock KVM has been loaded again."
  fi
  if ! insmod "$KVMKO/kvm-intel.ko" vmlog_bounce_lo=$BOUNCE_LO vmlog_bounce_hi=$BOUNCE_HI \
         staging_mb=$STAGING_MB enable_apicv=0 2>/dev/null; then
    dmesg | tail -5 | sed 's/^/   dmesg: /' >&2
    rmmod kvm 2>/dev/null; modprobe kvm_intel 2>/dev/null
    die "VMLog's kvm-intel.ko did not load. Check that the host runs Linux 6.6.x and that Secure Boot is off.
   The stock KVM has been loaded again."
  fi
  ok "loaded"
fi
P=/sys/module/kvm_intel/parameters
[[ $(cat $P/ingress_ring_size_kb) == $RING_KB && $(cat $P/staging_mb) == $STAGING_MB ]] \
  || die "kvm-intel's ring geometry is not ${RING_KB} KB / ${STAGING_MB} MB; run stop, then run again"
[[ $(cat $P/eptad) == N && $(cat $P/nested) == N && $(cat $P/enable_apicv) == N ]] \
  || die "kvm-intel has EPT A/D bits, nested or APICv on; run stop, then run again"
ok "kvm-intel: APICv off, EPT A/D bits off, nested off"

# ---------------------------------------------------------------- 5 flusher ---
say "5 flusher: copy-poll ${POLL_US} us, records to $LOGDIR"
mountpoint -q /sys/kernel/debug || mount -t debugfs none /sys/kernel/debug
mkdir -p "$LOGDIR"
lsmod | grep -q '^vmlog_flusher ' && rmmod vmlog_flusher
"$FL/load_flusher" $RING_KB "$POLL_US" $STAGING_MB $THRESHOLD_PCT "$LOGDIR" >/dev/null \
  || die "the flusher did not load (dmesg)"
ok "loaded"

# ------------------------------------------------------------------ 6 guest ---
say "6 guest: boot"
mkdir -p $STATE
if (( PERSIST )); then
  RUNDISK="$DISK"
else
  RUNDISK=$STATE/overlay.qcow2
  qemu-img create -q -f qcow2 -b "$DISK" -F qcow2 "$RUNDISK" || die "cannot create the overlay disk"
fi
qemu-system-x86_64 -enable-kvm -machine q35,accel=kvm \
  -cpu host,host-phys-bits=on,+invpcid -smp 4,sockets=1,cores=2,threads=2 -m 3G \
  -drive file="$RUNDISK",if=virtio,format=qcow2,discard=unmap \
  -netdev user,id=n,hostfwd=tcp:127.0.0.1:$PORT-:22 -device virtio-net-pci,netdev=n \
  -action panic=pause -display none -daemonize -pidfile $STATE/qemu.pid \
  || die "qemu did not start (is port $PORT free?)"
for _ in $(seq 1 120); do
  g true 2>/dev/null && break
  qemu_alive || die "qemu exited while the guest was booting"
  sleep 5
done
g true 2>/dev/null || die "the guest did not come up on ssh port $PORT"
GK=$(g uname -r)
if [[ "$GK" == "$GUEST_KREL" ]]; then
  ok "guest up: Linux $GK"
else
  warn "guest runs Linux $GK; the modules in prebuilt/guest are for $GUEST_KREL and will not load (src/README.md)"
fi

# ----------------------------------------------------------------- 7 deploy ---
say "7 deploy: the guest side to ~/vmlog"
g 'rm -rf ~/vmlog && mkdir -p ~/vmlog/sclat' \
  && "${SCP[@]}" "$ROOT/prebuilt/guest/vmlog" "$ROOT/prebuilt/guest/vmlog-e" "$ROOT/prebuilt/guest/vmexit" \
       "$ROOT"/src/guest/*.sh "$ROOT/src/sclat/run-sclat.sh" "$GUSER@127.0.0.1:vmlog/" \
  && "${SCP[@]}" "$BUILD/sclat/sclat" "$BUILD/sclat/sclat_exectgt" "$GUSER@127.0.0.1:vmlog/sclat/" \
  && g 'chmod +x ~/vmlog/*.sh ~/vmlog/sclat/* ~/vmlog/vmlog-e/vmlog_e_loader' \
  || die "could not copy the guest side in"
ok "$(g 'cd ~/vmlog && ls -d *.sh */ | tr "\n" " "')"

cat <<EOF

The guest is up.  Log in with
   ssh -i $KEY -p $PORT $GUSER@127.0.0.1
and arm VMLog with
   sudo ~/vmlog/load-vmlog.sh
Its records land in $LOGDIR on this host.  When done: sudo $0 stop
EOF
