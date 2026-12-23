#!/bin/sh
# What the agent costs its neighbours. Three loads run with and without it, back
# to back, and each pair is compared: a CPU loop, 10,000 small requests a second,
# and a flood of 1 KiB sends as fast as one core can. The median and the range are
# printed, because a laptop or a shared runner drifts more than the agent costs.
# Needs root, a price sheet in PRICES, and `culprit` and `loads` in PATH.
set -eu
: "${PRICES:?set PRICES to a price sheet}" "${ROUNDS:=8}" "${WARM:=0}"
dir=$(mktemp -d)
loads sink & sink=$!
loads rpc-server & rpc=$!
trap 'kill $sink $rpc 2>/dev/null || true; rm -rf "$dir"' EXIT
sleep 1
bench() { echo "$(loads cpu-bench 3) $(loads rpc-bench 3 127.0.0.1 10000) $(loads net-bench 3 127.0.0.1)"; }
i=0
while [ $i -lt "$ROUNDS" ]; do
  i=$((i + 1))
  bench >> "$dir/without"
  CULPRIT_MEMORY=1 culprit report --prices "$PRICES" --seconds $((12 + WARM)) --out "$dir" >/dev/null 2>"$dir/log" & agent=$!
  until grep -q watching "$dir/log"; do kill -0 $agent || { cat "$dir/log"; exit 1; }; sleep 0.2; done
  [ "$WARM" = 0 ] || loads net-bench "$WARM" 127.0.0.1 >/dev/null # let the governor react
  bench >> "$dir/with"
  wait $agent
  grep "peak memory" "$dir/log" >> "$dir/memory"
done
show() { # name, column, unit
  paste -d' ' "$dir/without" "$dir/with" | awk -v c="$2" '{ printf "%.2f %s\n", ($(c + 4) / $c - 1) * 100, $c }' | sort -n |
    awk -v name="$1" -v unit="$3" '{ v[NR] = $1; sum += $2 } END { m = NR % 2 ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2
      printf "%-34s %+6.1f%%   (%+.1f to %+.1f in %d pairs; %.0f %s without the agent)\n", name, m, v[1], v[NR], NR, sum / NR, unit }'
}
show "CPU loop, speed" 1 "rounds/s"
show "10,000 requests/s, median latency" 2 "us"
show "10,000 requests/s, 99th percentile" 3 "us"
show "1 KiB send flood, speed" 4 "sends/s"
sort -k3 -n "$dir/memory" | tail -1
