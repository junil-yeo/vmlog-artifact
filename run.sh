#!/bin/bash
# run.sh -- run the evaluation:  sudo ./run.sh [rep N]
# Starts the evaluation container (docker/run.sh inside it does the work) and
# leaves the results in results/<date-time>/.  N is the number of passes per
# collector (default 1).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
[[ $(id -u) == 0 ]] || { echo "run with sudo" >&2; exit 1; }
OUT="$HERE/results/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT" /var/tmp/vmlog-ae
docker run --rm --privileged --device /dev/kvm \
  -v /lib/modules:/lib/modules:ro \
  -v /var/tmp/vmlog-ae:/var/tmp/vmlog-ae \
  -v "$OUT:/results" \
  vmlog-ae "$@"
echo "results: $OUT"
