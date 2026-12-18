#!/bin/bash
# load-vmexit.sh -- arm VMExit in this guest: a performance-comparison dummy,
# VMLog with VMFUNC replaced by a VM exit.
#
#   sudo ~/vmlog/load-vmexit.sh
#
# The same recorder and the same 99 hooks as VMLog, but each record leaves the
# guest through a VM exit instead of VMFUNC, and the host discards it.
set -u
. "$(dirname "$0")/common.sh"
need_root; refuse_if_armed
mark="vmexit-arm-$RANDOM$RANDOM"; echo "$mark" > /dev/kmsg
insmod "$HERE/vmexit/vmexit.ko" direct_hook=1 self_protect=0 hook_mode=all \
  || { dmesg | tail -5; die "vmexit.ko did not load"; }
line=$(dmesg | sed -n "/$mark/,\$p" | grep -oE 'direct_hook armed [0-9]+/[0-9]+' | tail -1)
[[ -n "$line" ]] || die "vmexit.ko loaded but did not report its hooks armed (dmesg)"
ok "VMExit armed: ${line#direct_hook armed } hooks"
