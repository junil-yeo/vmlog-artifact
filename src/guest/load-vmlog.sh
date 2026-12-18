#!/bin/bash
# load-vmlog.sh -- arm VMLog in this guest.
#
#   sudo ~/vmlog/load-vmlog.sh                 arm, then unload the module: the
#                                              recorder keeps running without it
#   sudo ~/vmlog/load-vmlog.sh --keep-module   arm and leave vmlog.ko loaded
#
# Hooks all 99 functions (86 system calls, 13 kernel functions) with the
# recorder on execute-only memory and the hook sites write-protected.
set -u
. "$(dirname "$0")/common.sh"
need_root; refuse_if_armed
KEEP=0; [[ "${1:-}" == --keep-module ]] && KEEP=1
mark="vmlog-arm-$RANDOM$RANDOM"; echo "$mark" > /dev/kmsg
insmod "$HERE/vmlog/vmlog.ko" direct_hook=1 self_protect=1 hook_mode=all \
  || { dmesg | tail -5; die "vmlog.ko did not load"; }
line=$(dmesg | sed -n "/$mark/,\$p" | grep -oE 'direct_hook armed [0-9]+/[0-9]+' | tail -1)
[[ -n "$line" ]] || die "vmlog.ko loaded but did not report its hooks armed (dmesg)"
n=$(direct_hooks)
if (( KEEP )); then
  ok "VMLog armed: ${line#direct_hook armed } hooks; vmlog.ko stays loaded"
else
  rmmod vmlog || die "could not unload vmlog.ko"
  [[ "$(direct_hooks)" == "$n" ]] || die "hooks changed when the module was unloaded ($n -> $(direct_hooks))"
  ok "VMLog armed: ${line#direct_hook armed } hooks; vmlog.ko unloaded, the hooks keep recording"
fi
