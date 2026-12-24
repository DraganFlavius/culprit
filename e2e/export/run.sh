#!/bin/bash
# The real agent exports to a real ClickHouse and a real OpenTelemetry collector.
# Both are down at first; the collector wants a password and has a certificate of
# a company of its own. Needs Docker, root through sudo, target/release/culprit.
set -euo pipefail
cd "$(dirname "$0")/../.."
here=$PWD/e2e/export
out=$PWD/target/export
sudo rm -rf "$out"
mkdir -p "$out/otel" "$out/tls"
chmod 777 "$out/otel"
cc -O2 -pthread -o "$out/loads" e2e/workloads/loads.c -lm

clickhouse=clickhouse/clickhouse-server:25.8
collector=otel/opentelemetry-collector-contrib:0.140.0
for image in $clickhouse $collector; do
  docker pull -q "$image" || { sleep 20; docker pull -q "$image"; }
done
cleanup() {
  sudo pkill -f "$out/" || true
  docker rm -f culprit-clickhouse culprit-collector >/dev/null 2>&1 || true
}
trap cleanup EXIT

( cd "$out/tls"
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Shop Internal CA" -keyout ca.key -out ca.pem
  openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout server.key -out server.csr
  printf 'subjectAltName=DNS:localhost\n' > san
  openssl x509 -req -days 2 -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -extfile san -out server.pem
  chmod 644 server.key ) 2>/dev/null

cat > "$out/prices.toml" <<TOML
[node]
label = "test machine"
cluster = "test"
hourly_usd = 0.2
memory_usd_per_gib_hour = 0.001
[internet]
tx_usd_per_gb = 0.09
rx_usd_per_gb = 0.0
[agent]
budget_percent = 100.0
window_seconds = 10
learn_windows = 2
confirm_windows = 1
[clickhouse]
url = "http://localhost:8123"
table = "culprit.windows"
functions_table = "culprit.functions"
[otlp]
url = "https://localhost:4318"
ca = """
$(cat "$out/tls/ca.pem")
"""
TOML

work=/sys/fs/cgroup/shop/image-resizer
sudo mkdir -p $work
in_work() { sudo sh -c "echo \$\$ > $work/cgroup.procs; exec \"\$@\"" sh "$@" & }
in_work "$out/loads" resizer 100
sleep 1
sudo env CLICKHOUSE_PASSWORD=secret OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer%20secret" \
  "$PWD/target/release/culprit" daemon --prices "$out/prices.toml" --state "$out/state" \
  > "$out/agent.log" 2> "$out/agent.err" &
sleep 24

docker run -d --name culprit-clickhouse -p 8123:8123 -e CLICKHOUSE_PASSWORD=secret \
  -v "$PWD/deploy/clickhouse.sql:/docker-entrypoint-initdb.d/culprit.sql:ro" $clickhouse >/dev/null
docker run -d --name culprit-collector -p 4318:4318 -p 9464:9464 -v "$here/collector.yaml:/etc/otelcol-contrib/config.yaml:ro" \
  -v "$out/otel:/out" -v "$out/tls:/tls:ro" $collector >/dev/null
sleep 12
in_work "$out/loads" cpu-bench 45 >/dev/null
sleep 42
sudo pkill -TERM -f "culprit[ ]daemon"
sleep 12
curl -sf http://localhost:9464/metrics > "$out/prometheus.txt" || docker logs culprit-collector 2>&1 | tail -20
sql() { docker exec culprit-clickhouse clickhouse-client --password secret -q "$1 FORMAT JSONEachRow"; }
sql "SELECT toUnixTimestamp(time) AS time, workload, namespace, seconds, cpu_usd, memory_usd, idle_usd, net_usd, verdict FROM culprit.windows ORDER BY time" > "$out/windows.jsonl"
sql "SELECT workload, sum(cpu_usd) AS cpu_usd FROM culprit.functions GROUP BY workload" > "$out/functions.jsonl"
sql "SELECT sum(total_usd) AS usd FROM culprit.daily" > "$out/daily.jsonl"
docker logs culprit-collector > "$out/collector.log" 2>&1
sudo find "$out/state" -name '*.gz' > "$out/left.txt"
python3 "$here/check.py" "$out"
