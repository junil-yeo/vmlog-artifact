#!/bin/bash
# load-vmloge.sh -- arm VMLog-E (the eBPF recorder) in this guest.
#
#   sudo ~/vmlog/load-vmloge.sh
#
# Loads vmlog_e.ko, which crosses into the protected view on the eBPF
# program's behalf, then starts the loader in the background.  The loader owns
# the eBPF attachment: stopping it detaches VMLog-E (unload.sh does that).
set -u
. "$(dirname "$0")/common.sh"
need_root; refuse_if_armed
D="$HERE/vmlog-e"
insmod "$D/vmlog_e.ko" || { dmesg | tail -5; die "vmlog_e.ko did not load"; }
cd "$D" || die "no $D"
# A plain background command, so nothing here keeps the caller's terminal open.
setsid nohup ./vmlog_e_loader vmlog_e.bpf.o >/tmp/vmlog_e_loader.log 2>&1 </dev/null &
for _ in $(seq 1 30); do
  ref=$(lsmod | awk '$1=="vmlog_e"{print $3}')
  [[ "${ref:-0}" -ge 1 ]] && break
  pgrep -x vmlog_e_loader >/dev/null || break
  sleep 1
done
[[ "${ref:-0}" -ge 1 ]] || { tail -20 /tmp/vmlog_e_loader.log; die "the eBPF recorder did not attach"; }
ok "VMLog-E armed: loader pid $(pgrep -x vmlog_e_loader), log /tmp/vmlog_e_loader.log"
