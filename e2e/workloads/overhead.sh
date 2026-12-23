#!/bin/sh
# What the agent costs its neighbours: runs a CPU loop and a flood of small
# sends with and without it, back to back, and compares each pair. Needs root,
# `culprit` and `loads` in PATH. The median and the range are printed because a
# laptop or a shared runner drifts more than the agent costs.
set -eu
: "${PRICES:?set PRICES to a price sheet}" "${ROUNDS:=8}" "${WARM:=0}"
err=$(mktemp); pairs=$(mktemp)
loads sink & sink=$!
trap 'kill $sink 2>/dev/null; rm -f "$err" "$pairs"' EXIT
sleep 1
i=0
while [ $i -lt "$ROUNDS" ]; do
  i=$((i + 1))
  cpu=$(loads cpu-bench 3); net=$(loads net-bench 3 127.0.0.1)
  culprit report --prices "$PRICES" --seconds $((9 + WARM)) --out /tmp/overhead >/dev/null 2>"$err" & agent=$!
  until grep -q watching "$err"; do kill -0 $agent || { cat "$err"; exit 1; }; sleep 0.2; done
  [ "$WARM" = 0 ] || loads net-bench "$WARM" 127.0.0.1 >/dev/null # let the governor react
  echo "$cpu $(loads cpu-bench 3) $net $(loads net-bench 3 127.0.0.1)" >> "$pairs"
  wait $agent
done
show() { # name, column without the agent
  awk -v c="$2" '{ printf "%.2f\n", ($(c + 1) / $c - 1) * 100 }' "$pairs" | sort -n |
    awk -v n="$1" '{ v[NR] = $1 } END { m = NR % 2 ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2
      printf "%-12s %+.1f%% speed with the agent (median of %d pairs, %+.1f to %+.1f)\n", n, m, NR, v[1], v[NR] }'
}
show "CPU loop:" 1; show "1 KiB sends:" 3
awk '{ s += $3 } END { printf "sends without the agent: %.0f/s\n", s / NR }' "$pairs"
