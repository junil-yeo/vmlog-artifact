#!/bin/bash
# unload.sh -- disarm whatever is armed in this guest.
#
#   sudo ~/vmlog/unload.sh
set -u
. "$(dirname "$0")/common.sh"
need_root
case "$(armed)" in
  vmlog-e)
    pkill -INT -x vmlog_e_loader
    for _ in $(seq 1 20); do pgrep -x vmlog_e_loader >/dev/null || break; sleep 1; done
    pkill -KILL -x vmlog_e_loader 2>/dev/null
    rm -rf /sys/fs/bpf/vmlog_e
    sleep 1
    rmmod vmlog_e || die "vmlog_e.ko did not unload"
    ok "VMLog-E disarmed" ;;
  vmexit)
    rmmod vmexit || die "vmexit.ko did not unload"
    ok "VMExit disarmed" ;;
  vmlog)
    # The recorder outlives its module; clean_vmlog finds it and takes it down.
    mark="vmlog-unload-$RANDOM$RANDOM"; echo "$mark" > /dev/kmsg
    has_mod vmlog && { rmmod vmlog || die "vmlog.ko did not unload"; }
    insmod "$HERE/vmlog/clean_vmlog.ko" || { dmesg | tail -5; die "clean_vmlog.ko did not load"; }
    sleep 2
    rmmod clean_vmlog || die "clean_vmlog.ko did not unload"
    dmesg | sed -n "/$mark/,\$p" | grep -q 'hooks off + protection released' \
      || { dmesg | sed -n "/$mark/,\$p" | grep clean_vmlog | tail -5; die "clean_vmlog did not report the hooks off"; }
    ok "VMLog disarmed" ;;
  *) ok "nothing is armed" ;;
esac
n=$(direct_hooks)
[[ "$n" == 0 ]] || die "$n ftrace direct hooks are still in place"
