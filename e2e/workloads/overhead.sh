#!/bin/sh
# A/B overhead on real hardware or in the VM. Needs root, `culprit` and
# `loads` in PATH. Interleaves runs so drift hits both sides equally.
set -eu
: "${PRICES:?set PRICES to a price sheet}" "${ROUNDS:=8}" "${WARM:=0}"
err=$(mktemp)
loads sink & sink=$!
trap 'kill $sink 2>/dev/null; rm -f "$err"' EXIT
sleep 1
bench() { echo "$1 $(loads cpu-bench) $(loads net-bench 3 127.0.0.1)"; }
i=0
while [ $i -lt "$ROUNDS" ]; do
  i=$((i + 1))
  bench off
  culprit report --prices "$PRICES" --seconds $((9 + WARM)) --out /tmp/overhead >/dev/null 2>"$err" & agent=$!
  until grep -q watching "$err"; do sleep 0.2; done
  [ "$WARM" = 0 ] || loads net-bench "$WARM" 127.0.0.1 >/dev/null # let the governor react
  bench on
  wait $agent
done | awk '
  { n[$1]++; cpu[$1] += $2; net[$1] += $3 }
  END {
    printf "cpu loop:   %+.1f%% time with agent\n", (cpu["on"]/n["on"]) / (cpu["off"]/n["off"]) * 100 - 100
    printf "1 KiB sends: %+.1f%% throughput with agent (%.0f/s without)\n", (net["on"]/n["on"]) / (net["off"]/n["off"]) * 100 - 100, net["off"]/n["off"]
  }'
