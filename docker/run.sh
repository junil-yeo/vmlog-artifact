#!/bin/bash
# run.sh -- the evaluation, end to end (the container's entrypoint).
#
#   run.sh            one pass per collector
#   run.sh rep N      N passes per collector
#
# Steps
#   1 check   Intel VMX with VMFUNC and execute-only EPT, the host kernel the
#             modules were built for, no kernel lockdown, /dev/kvm
#   2 kvm     load VMLog's KVM into the host kernel (a host reboot restores the
#             stock one)
#   3 guest   boot the shipped guest (Linux 6.9.12, pti=on); steps 4-5 run in it
#   4 tune    find the flusher's copy-poll interval for this host
#   5 sclat   unmonitored (1 pass), VMLog (N), eAudit (N), unmonitored (1 pass)
#   6 report  /results/summary.txt; PASS when the geometric
#             mean slowdown over the twelve calls is lower under VMLog
set -u
REPS=1
if (( $# )); then
  [[ $# == 2 && "$1" == rep && "$2" =~ ^[1-9][0-9]*$ ]] && REPS=$2 \
    || { echo "usage: run.sh [rep N]   (N passes per collector; default 1)"; exit 2; }
fi
# One unmonitored pass before the collectors and one after: drift over the run
# shows as a difference between the two instead of hiding in a collector's figure.
HALF=1 BASE=2

AE=/ae
RES=/results
LOGDIR=/var/tmp/vmlog-ae            # a host path: the flusher writes from the host kernel
RING_KB=1024 STAGING_MB=32 THRESHOLD_PCT=80
BOUNCE_LO=0x1000000000 BOUNCE_HI=0x4000000000
SCLAT_ITERS=1000000 SCLAT_MS=3000
# sclat runs on one vCPU in every phase.  Left free, fork and execve place the
# child on whichever vCPU is idle, and what that costs depends on whether a
# collector keeps the other vCPUs busy -- the phases would not measure the same.
SCLAT_CPU=1
CALLS="read write close unlink openat sendto connect setuid ptrace kill fork execve"
SETTLE_CELL=45 SETTLE_BUSY_PCT=3 SETTLE_QUIET_S=2
PORT=2222
KREL_BUILT=6.6.120-0606120-generic  # the kernel kvm/ and flusher/ were built for
KVMSRC=$AE/kvm
FL=$AE/flusher

mkdir -p "$RES"
T0=$(date +%s)
say()  { printf '\n== [%s +%ds] %s\n' "$(date +%T)" "$(( $(date +%s) - T0 ))" "$*"; }
ok()   { printf '   ok    %s\n' "$*"; }
log()  { printf '   %s\n' "$*"; }
die()  { printf '!! %s\n' "$*"; exit 1; }

SSH=(ssh -i $AE/guest/ae_key -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=5
     -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -p $PORT ae@127.0.0.1)
SCP=(scp -q -i $AE/guest/ae_key -o BatchMode=yes -o IdentitiesOnly=yes
     -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -P $PORT)
g() { "${SSH[@]}" "$@"; }

# ------------------------------------------------------------------ 1 check ---
say "1 check: this host"
[[ -c /dev/kvm && -w /dev/kvm ]] || die "/dev/kvm is not available (run with --privileged --device /dev/kvm)"
grep -qw vmx /proc/cpuinfo || die "no Intel VMX on this CPU (AMD is not supported)"
modprobe msr 2>/dev/null
# The container's /dev was filled when it started, before msr was loaded.
[[ -e /dev/cpu/0/msr ]] || { mkdir -p /dev/cpu/0 && mknod /dev/cpu/0/msr c 202 0; }
msr_byte() {   # <msr> <byte>; the msr device reads only whole 8-byte registers
  dd if=/dev/cpu/0/msr bs=8 count=1 skip="$(( $1 ))" iflag=skip_bytes status=none 2>/dev/null \
    | od -An -t u1 | awk -v b="$2" '{print $(b + 1)}'; }
p2=$(msr_byte 0x48b 5); ept=$(msr_byte 0x48c 0)
[[ -n "$p2" && -n "$ept" ]] || die "cannot read the VMX capability MSRs"
(( (p2 >> 5) & 1 )) || die "this CPU has no VMFUNC (IA32_VMX_PROCBASED_CTLS2 bit 45)"
(( ept & 1 )) || die "this CPU has no execute-only EPT (IA32_VMX_EPT_VPID_CAP bit 0)"
ok "$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//'): VMFUNC, execute-only EPT"
KREL=$(uname -r)
[[ "$KREL" == "$KREL_BUILT" ]] || die "host kernel is $KREL; boot $KREL_BUILT (README, \"Prepare the host\")"
ok "host kernel $KREL"
if [[ -r /sys/kernel/security/lockdown ]]; then
  grep -q '\[none\]' /sys/kernel/security/lockdown || die "kernel lockdown is on (Secure Boot?); unsigned modules will not load"
fi
ok "no kernel lockdown"
[[ -d $LOGDIR && -w $LOGDIR ]] || die "$LOGDIR is not mounted (-v $LOGDIR:$LOGDIR)"

# -------------------------------------------------------------------- 2 kvm ---
say "2 kvm: load VMLog's KVM"
current=1
for m in kvm kvm_intel; do
  [[ "$(cat /sys/module/$m/srcversion 2>/dev/null)" == "$(modinfo -F srcversion $KVMSRC/${m/_/-}.ko)" ]] || current=0
done
# The paper's measurements ran without APIC virtualization (its reference host
# has none), so it is off here on every host (README, "Measurement details").
[[ "$(cat /sys/module/kvm_intel/parameters/enable_apicv 2>/dev/null)" == N ]] || current=0
if [[ $current == 1 && -e /sys/module/kvm_intel/parameters/staging_mb ]]; then
  ok "already loaded"
else
  if lsmod | grep -q '^kvm_intel '; then
    rmmod kvm_intel 2>/dev/null && rmmod kvm 2>/dev/null \
      || die "the host's KVM is in use; shut down any other virtual machine and run again"
  fi
  modprobe irqbypass 2>/dev/null
  insmod $KVMSRC/kvm.ko || die "kvm.ko did not load (dmesg)"
  insmod $KVMSRC/kvm-intel.ko vmlog_bounce_lo=$BOUNCE_LO vmlog_bounce_hi=$BOUNCE_HI staging_mb=$STAGING_MB enable_apicv=0 \
    || { rmmod kvm; die "kvm-intel.ko did not load (dmesg)"; }
  ok "loaded into the host kernel"
fi
P=/sys/module/kvm_intel/parameters
[[ $(cat $P/ingress_ring_size_kb) == $RING_KB && $(cat $P/staging_mb) == $STAGING_MB ]] || die "kvm-intel geometry is not ${RING_KB}KB/${STAGING_MB}MB"
[[ $(cat $P/eptad) == N && $(cat $P/nested) == N ]] || die "kvm-intel has eptad or nested on"
[[ $(cat $P/enable_apicv) == N ]] || die "kvm-intel has APICv on"
ok "kvm-intel: APICv off, EPT A/D bits off, nested off"
mountpoint -q /sys/kernel/debug || mount -t debugfs none /sys/kernel/debug
lsmod | grep -q '^vmlog_flusher ' && $FL/unload_flusher >/dev/null

# ------------------------------------------------------------------ 3 guest ---
qemu_alive() { kill -0 "$(cat /tmp/qemu.pid 2>/dev/null)" 2>/dev/null; }
boot_guest() {
  local i
  rm -f /tmp/disk.qcow2 /tmp/qemu.pid
  qemu-img create -q -f qcow2 -b $AE/guest/guest.qcow2 -F qcow2 /tmp/disk.qcow2 || die "cannot create the guest disk"
  qemu-system-x86_64 -enable-kvm -machine q35,accel=kvm \
    -cpu host,host-phys-bits=on,+invpcid -smp 4,sockets=1,cores=2,threads=2 -m 3G \
    -drive file=/tmp/disk.qcow2,if=virtio,format=qcow2,discard=unmap \
    -netdev user,id=n,hostfwd=tcp:127.0.0.1:$PORT-:22 -device virtio-net-pci,netdev=n \
    -action panic=pause -display none -daemonize -pidfile /tmp/qemu.pid || die "qemu did not start"
  for i in $(seq 1 120); do
    g true 2>/dev/null && break
    qemu_alive || die "qemu exited while booting"
    sleep 5
  done
  g true || die "the guest did not come up"
  [[ "$(g uname -r)" == 6.9.12-060912-generic ]] && g 'grep -qw pti /proc/cpuinfo' || die "unexpected guest kernel"
  # The benchmark and the tuning load come from this image, not the guest disk.
  "${SCP[@]}" $AE/sclat/sclat $AE/sclat/sclat_exectgt ae@127.0.0.1:/tmp/ \
    && "${SCP[@]}" $AE/tune/workload_generator ae@127.0.0.1:/tmp/vmlog_tune_load \
    && g 'printf "sclat\n" > /tmp/sclat_target' \
    && g "taskset -c $SCLAT_CPU /tmp/sclat read 1000 100 >/dev/null" || die "cannot stage sclat"
}
stop_guest() {
  local i
  qemu_alive || return 0
  g 'sudo systemctl poweroff' >/dev/null 2>&1
  for i in $(seq 1 60); do qemu_alive || break; sleep 1; done
  qemu_alive && kill "$(cat /tmp/qemu.pid)"
  for i in $(seq 1 10); do qemu_alive || break; sleep 1; done
  rm -f /tmp/qemu.pid
}

VMLOG_ARMED=0
cleanup() {
  [[ $VMLOG_ARMED == 1 ]] && disarm_vmlog >/dev/null 2>&1
  g 'sudo pkill -TERM -f "eauditd[.]py"' >/dev/null 2>&1
  stop_guest
  lsmod | grep -q '^vmlog_flusher ' && $FL/unload_flusher >/dev/null 2>&1
  rm -f $LOGDIR/vm*_s*.log
}
trap cleanup EXIT

say "3 guest: boot"
boot_guest
ok "guest up: Linux 6.9.12, page-table isolation on; sclat staged"

# --------------------------------------------------------------- collectors ---
arm_vmlog() { # <copy_poll_us>
  rm -f $LOGDIR/vm*_s*.log
  $FL/load_flusher $RING_KB "$1" $STAGING_MB $THRESHOLD_PCT $LOGDIR >/dev/null || return 1
  g 'sudo insmod ~/vmlog/vmlog.ko direct_hook=1 self_protect=1 hook_mode=all' || return 1
  VMLOG_ARMED=1
  ARMED=$(g 'sudo dmesg | grep -oE "direct_hook armed [0-9]+/[0-9]+" | tail -1')
  [[ -n "$ARMED" ]]
}
disarm_vmlog() {
  # clean_vmlog unhooks the recorder; its "hooks off" line is the only proof.
  local mark="ae-teardown-$RANDOM$RANDOM" i
  g "echo $mark | sudo tee /dev/kmsg >/dev/null; sudo rmmod vmlog 2>/dev/null; sudo insmod ~/vmlog/clean_vmlog.ko"
  sleep 4
  g 'sudo rmmod clean_vmlog'
  for i in $(seq 1 20); do [[ "$(g "lsmod | grep -Ec '^(vmlog|clean_vmlog) '")" == 0 ]] && break; sleep 1; done
  g "sudo dmesg | sed -n '/$mark/,\$p' | grep -q 'hooks off + protection released'" || return 1
  VMLOG_ARMED=0
  $FL/unload_flusher >/dev/null
  rm -f $LOGDIR/vm*_s*.log
}
EA="-m eaudit_diagnostic: -s -v2 -b 1.6 -r 16 -w 8 -C -- -C gzipfast:/tmp/eaudit-cap/cap.gz"
arm_eaudit() {
  g "rm -rf /tmp/eaudit-cap && mkdir -p /tmp/eaudit-cap && sudo rm -f /tmp/ecapd.log
     cd ~/eaudit && (sudo nohup ./ecapd $EA >/tmp/ecapd.log 2>&1 </dev/null &)" || return 1
  local i
  for i in $(seq 1 120); do
    g 'grep -qiE "error|failed|cannot|abort|Traceback" /tmp/ecapd.log' && { g 'tail -20 /tmp/ecapd.log'; return 1; }
    if g 'test -f /tmp/eaudit-cap/cap.gz'; then
      sleep 3; g 'pgrep -f "eauditd[.]py" >/dev/null' && return 0; return 1
    fi
    sleep 1
  done
  return 1
}
disarm_eaudit() {
  local i
  g 'sudo pkill -TERM -f "eauditd[.]py"'
  for i in $(seq 1 30); do g 'pgrep -f "eauditd[.]py" >/dev/null' || break; sleep 1; done
  g 'pgrep -f "eauditd[.]py" >/dev/null' && return 1
  g 'sudo rm -rf /tmp/eaudit-cap'
}
clean() {
  [[ "$(g "lsmod | grep -Ec '^(vmlog|clean_vmlog) '")" == 0 ]] \
  && ! g 'pgrep -f "eauditd[.]py" >/dev/null' && ! lsmod | grep -q '^vmlog_flusher '
}
settle() { # <seconds at most>: until the guest is quiet
  local w
  w=$(g "bash -s -- $1 $SETTLE_BUSY_PCT $SETTLE_QUIET_S" <<'EOS'

cap=$1; pct=$2; need=$3
snap() { awk '/^cpu /{printf "%d %d\n", $2+$3+$4+$6+$7+$8+$9, $5}' /proc/stat; }
read -r b0 i0 < <(snap); t=0; q=0
while (( t < cap )); do
  sleep 1; t=$((t+1)); read -r b1 i1 < <(snap)
  wb=$(awk '/^Writeback:/{print $2}' /proc/meminfo); db=$((b1-b0)); tot=$((db+i1-i0))
  if (( tot > 0 && db*100 <= pct*tot && wb == 0 )); then q=$((q+1)); else q=0; fi
  b0=$b1; i0=$i1; (( q >= need )) && break
done
(( q >= need )) && echo "quiet after ${t}s" || echo "not quiet after ${cap}s (going on)"
EOS
)
  log "settle: $w"
}

# ------------------------------------------------------------------- 4 tune ---
# The flusher looks for the guest's records every copy_poll_us; too rarely and
# the ingress ring fills and the guest stalls, which would be charged to VMLog.
# The interval is a property of the host, so it is searched for here: double
# until a stall, binary-search to within W, scan upward in steps of U at a
# longer probe, verify the result for 60 s (falling back to the search's floor
# if it does not hold).  The load is a failing unlink() of a 4096-byte path on
# two vCPUs, the heaviest record stream the pipeline sees.
ring_full() { local s=0 f v; for f in /sys/kernel/debug/kvm/vmlog_per_vcpu_data_page_*; do
  v=$(od -An -t u8 -j 16 -N 8 "$f" 2>/dev/null | tr -d ' '); s=$(( s + ${v:-0} )); done; echo $s; }
staging_full() { cat /sys/module/vmlog_flusher/parameters/staging_full_count 2>/dev/null || echo 0; }
FAIL=0 RATE=0
probe() { # <copy_poll_us> <seconds>
  local r0 s0 r1 s1 out
  echo "$1" > /sys/module/vmlog_flusher/parameters/copy_poll_us
  sleep 2; r0=$(ring_full); s0=$(staging_full)
  out=$(g "sudo /tmp/vmlog_tune_load -t $2 -c 2 -p 4096" 2>&1)
  sleep 1; r1=$(ring_full); s1=$(staging_full)
  RATE=$(echo "$out" | awk -F': *' '/rate_syscalls_per_sec/{printf "%d", $2}')
  FAIL=0; (( r1 > r0 || s1 > s0 )) && FAIL=1
  printf '   %-10s %-6s %s\n' "$1" "$2s" "$([[ $FAIL == 0 ]] && echo clear || echo stalled)"
}
tune() {
  local W=6400 U=640 CAP=5000000 lo hi cur mid cand blo T TF slots
  arm_vmlog 100 >/dev/null || die "could not arm VMLog for tuning"
  printf '   %-10s %-6s %s\n' "poll(us)" "probe" "verdict"
  # The warm-up asks only whether this host can keep up at all.  A long fsync
  # on the host disk (tens of ms, now and then) can fill staging during a
  # single 1-second probe, so it gets three tries before the run gives up.
  local k
  for k in 1 2 3; do probe 10 1; [[ $FAIL == 0 ]] && break; done
  [[ $FAIL == 1 ]] && die "the pipeline stalls even at 10 us (3 tries)"
  slots=$(( RING_KB * 1024 / 48 ))
  T=1; (( RATE > 0 )) && T=$(( (2 * slots + RATE - 1) / RATE )); (( T < 1 )) && T=1
  TF=10; (( T > TF )) && TF=$T
  cur=20000; (( RATE > 0 )) && cur=$(( slots * 1000000 / RATE / 2 )); (( cur <= 10 )) && cur=11
  lo=10; hi=-1
  while (( cur <= CAP )); do
    probe $cur $T; (( FAIL )) && { hi=$cur; break; }; lo=$cur; cur=$(( cur * 2 ))
  done
  if (( hi < 0 )); then POLL=$lo; disarm_vmlog || die "VMLog did not disarm"; return; fi
  while (( hi - lo > W )); do mid=$(( (lo + hi) / 2 )); probe $mid $T; (( FAIL )) && hi=$mid || lo=$mid; done
  blo=$lo; cand=-1; cur=$lo
  while (( cur <= hi )); do probe $cur $TF; (( FAIL )) && break; cand=$cur; cur=$(( cur + U )); done
  if (( cand < 0 )); then
    cur=$(( lo - U ))
    while (( cur >= 10 )); do probe $cur $TF; (( FAIL )) || { cand=$cur; break; }; cur=$(( cur - U )); done
  fi
  (( cand > 0 )) || die "no copy-poll interval held for ${TF}s"
  probe $cand 60; POLL=$cand
  if (( FAIL && blo >= 10 && blo < cand )); then probe $blo 60; (( FAIL )) || POLL=$blo; fi
  (( FAIL )) && log "note: ${POLL}us did not hold for 60 s; VMLog's figures may include stalls"
  disarm_vmlog || die "VMLog did not disarm after tuning"
}

say "4 tune: the flusher's copy-poll interval for this host"
tune
ok "copy_poll_us=$POLL"
settle $SETTLE_CELL

# ------------------------------------------------------------------ 5 sclat ---
say "5 sclat: unmonitored (1), VMLog ($REPS), eAudit ($REPS), unmonitored (1)"
RAW=/tmp/sclat.csv
echo "call,phase,rep,us" > "$RAW"
pass() { # <phase> <rep>
  local c v
  for c in $CALLS; do
    v=$(g "taskset -c $SCLAT_CPU /tmp/sclat $c $SCLAT_ITERS $SCLAT_MS" | awk '{print $1}')
    [[ -n "$v" ]] || return 1
    echo "$c,$1,$2,$v" >> "$RAW"
  done
}
phase() { # <baseline|vmlog|eaudit> <first pass> <last pass>
  local i
  clean || die "the guest or host carries a collector before the $1 phase"
  case $1 in
    vmlog)  arm_vmlog $POLL || die "could not arm VMLog"; ok "VMLog: $ARMED" ;;
    eaudit) arm_eaudit || die "could not start eAudit"; ok "eAudit: capturing" ;;
  esac
  for i in $(seq $2 $3); do pass $1 $i || die "$1 pass $i failed"; log "$1 pass $i"; done
  case $1 in
    vmlog)  disarm_vmlog || die "VMLog did not disarm" ;;
    eaudit) disarm_eaudit || die "eAudit did not stop" ;;
  esac
  settle $SETTLE_CELL
}
phase baseline 1 $HALF
phase vmlog 1 $REPS
phase eaudit 1 $REPS
phase baseline $(( HALF + 1 )) $BASE

# ----------------------------------------------------------------- 6 report ---
say "6 report"
{
  echo "VMLog vs eAudit, sclat ($REPS pass(es) per collector, $BASE unmonitored)"
  echo "host: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//'), kernel $KREL; copy_poll_us=$POLL; APICv off"
  echo
  awk -F, -v calls="$CALLS" 'NR>1 { k = $1","$2; s[k]+=$4; n[k]++ }
    END {
      printf "%-8s %14s %14s %14s\n", "call", "unmonitored", "VMLog", "eAudit"
      printf "%-8s %14s %14s %14s\n", "", "(us)", "(+us)", "(+us)"
      k = split(calls, c, " "); lv = le = 0
      for (i = 1; i <= k; i++) {
        b = s[c[i]",baseline"] / n[c[i]",baseline"]
        v = s[c[i]",vmlog"] / n[c[i]",vmlog"] - b
        e = s[c[i]",eaudit"] / n[c[i]",eaudit"] - b
        printf "%-8s %14.4f %+14.4f %+14.4f\n", c[i], b, v, e
        lv += log((b + v) / b); le += log((b + e) / b)
      }
      gv = exp(lv / k); ge = exp(le / k)
      printf "\nslowdown, geometric mean over the %d calls:  VMLog %.2fx   eAudit %.2fx\n", k, gv, ge
      printf "result: %s (VMLog %s eAudit)\n", (gv < ge ? "PASS" : "FAIL"), (gv < ge ? "lower than" : "not lower than")
    }' "$RAW"
} | tee "$RES/summary.txt"
