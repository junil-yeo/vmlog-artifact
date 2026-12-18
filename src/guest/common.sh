# Shared by the guest scripts: what is armed right now.
# VMLog runs without its module once armed, so lsmod cannot see it; its hooks
# are visible as ftrace direct calls in enabled_functions.  BPF trampolines
# (fentry programs, which the guest kernel itself may load) are direct calls
# too, and are left out.
TR=/sys/kernel/tracing
[[ -r $TR/enabled_functions ]] || TR=/sys/kernel/debug/tracing
direct_hooks() { grep 'direct-->' $TR/enabled_functions 2>/dev/null | grep -vc 'bpf_trampoline' || true; }
has_mod()      { lsmod | grep -q "^$1 "; }
armed() {
  if pgrep -x vmlog_e_loader >/dev/null || has_mod vmlog_e; then echo vmlog-e
  elif has_mod vmexit; then echo vmexit
  elif has_mod vmlog || [[ "$(direct_hooks)" -gt 0 ]]; then echo vmlog
  fi
}
die() { printf '!! %s\n' "$*" >&2; exit 1; }
ok()  { printf 'ok   %s\n' "$*"; }
need_root() { [[ $EUID == 0 ]] || die "run as root: sudo $0"; }
refuse_if_armed() { local a; a=$(armed); [[ -z "$a" ]] || die "$a is armed; run sudo ~/vmlog/unload.sh first"; }
HERE="$(cd "$(dirname "$0")" && pwd)"
