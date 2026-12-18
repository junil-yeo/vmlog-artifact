#!/bin/bash
# run-sclat.sh -- time twelve system calls in this guest.
#
#   ~/vmlog/run-sclat.sh [rep N]      N passes (default 1)
#
# Each call runs in a loop of up to a million iterations, capped at three
# seconds, pinned to vCPU 1, and the time per call is reported in microseconds.
# It measures whatever is running: arm or disarm a recorder before it as you
# need (a baseline is simply a run with nothing armed).
set -u
REPS=1
if (( $# )); then
  [[ $# == 2 && "$1" == rep && "$2" =~ ^[1-9][0-9]*$ ]] && REPS=$2 \
    || { echo "usage: $0 [rep N]"; exit 2; }
fi
HERE="$(cd "$(dirname "$0")" && pwd)"
CALLS="read write close unlink openat sendto connect setuid ptrace kill fork execve"
ITERS=1000000 MAXMS=3000 CPU=1
cp "$HERE/sclat/sclat" "$HERE/sclat/sclat_exectgt" /tmp/ || exit 1
printf 'sclat\n' > /tmp/sclat_target
OUT=~/sclat-results/$(date +%Y%m%d-%H%M%S).txt
mkdir -p ~/sclat-results
. "$HERE/common.sh" 2>/dev/null
state=$(armed 2>/dev/null)
# VMLog without its module shows only in enabled_functions, which needs root.
[[ -z "$state" ]] && { [[ -r "$TR/enabled_functions" ]] && state=nothing || state="(not checked; run with sudo to tell)"; }
{
  printf '# sclat, %d pass(es); armed: %s; guest kernel %s\n' "$REPS" "$state" "$(uname -r)"
  printf '%-8s' call; for r in $(seq 1 "$REPS"); do printf '%12s' "pass$r"; done
  (( REPS > 1 )) && printf '%12s' mean
  printf '   (us per call)\n'
} | tee "$OUT"
for c in $CALLS; do
  vals=()
  for r in $(seq 1 "$REPS"); do
    v=$(taskset -c $CPU /tmp/sclat "$c" $ITERS $MAXMS | awk '{print $1}')
    [[ "$v" =~ ^[0-9.]+$ ]] || v=nan
    vals+=("$v")
  done
  {
    printf '%-8s' "$c"; for v in "${vals[@]}"; do printf '%12s' "$v"; done
    (( REPS > 1 )) && printf '%12s' "$(printf '%s\n' "${vals[@]}" | awk '{s+=$1} END{printf "%.4f", s/NR}')"
    printf '\n'
  } | tee -a "$OUT"
done
rm -f /tmp/sclat /tmp/sclat_exectgt /tmp/sclat_target
echo "saved: $OUT"
