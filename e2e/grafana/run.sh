#!/bin/bash
# The dashboard and the alerts, on a real Grafana and a real Prometheus with nine days of
# a made-up shop. Leaves target/grafana/dashboard.png. Needs Docker and python3.
# KEEP=yes leaves both running: http://localhost:3000/d/culprit
set -euo pipefail
cd "$(dirname "$0")/../.."
out=$PWD/target/grafana
prometheus=prom/prometheus:v3.17.0 grafana=grafana/grafana:13.4.1 renderer=grafana/grafana-image-renderer:v5.12.15
rm -rf "$out"; mkdir -p "$out/data" "$out/provisioning/datasources" "$out/provisioning/dashboards" "$out/provisioning/plugins" "$out/provisioning/alerting"; chmod -R 777 "$out"
cleanup() { [ "${KEEP:-}" = yes ] || docker rm -f culprit-prometheus culprit-grafana culprit-renderer >/dev/null 2>&1 || true; docker network rm culprit-grafana >/dev/null 2>&1 || true; }
trap cleanup EXIT
within() { local end=$((SECONDS + $1)); shift; until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || { echo "gave up: $*"; return 1; }; sleep 2; done; }

promtool() { docker run --rm -u 0 -v "$PWD:/w" -w /w --entrypoint promtool $prometheus "$@"; }
promtool test rules e2e/grafana/alerts.test.yaml
python3 e2e/grafana/demo.py > "$out/demo.om"
promtool tsdb create-blocks-from openmetrics target/grafana/demo.om target/grafana/data >/dev/null
printf 'global: { evaluation_interval: 15s }\nrule_files: [/alerts.yaml]\n' > "$out/prometheus.yml"
cat > "$out/provisioning/datasources/prometheus.yaml" <<C
apiVersion: 1
datasources: [{ name: Prometheus, type: prometheus, uid: prometheus, url: "http://culprit-prometheus:9090", isDefault: true }]
C
cat > "$out/provisioning/dashboards/culprit.yaml" <<C
apiVersion: 1
providers: [{ name: culprit, type: file, options: { path: /dashboards } }]
C
docker network create culprit-grafana >/dev/null
docker run -d --name culprit-prometheus --network culprit-grafana -u 0 -p 9090:9090 -v "$out/data:/prometheus" -v "$out/prometheus.yml:/etc/prometheus/prometheus.yml:ro" \
  -v "$PWD/deploy/prometheus/alerts.yaml:/alerts.yaml:ro" $prometheus --config.file=/etc/prometheus/prometheus.yml --storage.tsdb.path=/prometheus --storage.tsdb.retention.time=30d >/dev/null
docker run -d --name culprit-renderer --network culprit-grafana -e AUTH_TOKEN=demo $renderer >/dev/null
docker run -d --name culprit-grafana --network culprit-grafana -p 3000:3000 -v "$out/provisioning:/etc/grafana/provisioning:ro" -v "$PWD/deploy/grafana:/dashboards:ro" \
  -e GF_AUTH_ANONYMOUS_ENABLED=true -e GF_AUTH_ANONYMOUS_ORG_ROLE=Admin -e GF_ANALYTICS_REPORTING_ENABLED=false -e GF_ANALYTICS_CHECK_FOR_UPDATES=false \
  -e GF_RENDERING_SERVER_URL=http://culprit-renderer:8081/render -e GF_RENDERING_CALLBACK_URL=http://culprit-grafana:3000/ -e GF_RENDERING_RENDERER_TOKEN=demo $grafana >/dev/null
within 60 curl -sf http://localhost:9090/-/ready
within 90 curl -sf http://localhost:3000/api/dashboards/uid/culprit
python3 e2e/grafana/queries.py http://localhost:9090
if docker logs culprit-grafana 2>&1 | grep -iE "level=error.*(dashboard|provision)"; then echo "FAIL Grafana does not like the dashboard"; exit 1; fi
sleep 20 # one round of alerts
curl -s http://localhost:9090/api/v1/alerts | python3 -c '
import json, sys
found = {a["labels"]["alertname"]: a["annotations"]["summary"] for a in json.load(sys.stdin)["data"]["alerts"]}
print("ok   alerts:", found)
assert "CulpritSuspiciousProcess" in found'
curl -sf -m 120 -o "$out/dashboard.png" "http://localhost:3000/render/d/culprit?orgId=1&from=now-6h&to=now&width=1500&height=1790&kiosk&theme=${THEME:-light}&timeout=100" || { docker logs culprit-renderer 2>&1 | tail -20; exit 1; }
file "$out/dashboard.png" | grep -q PNG && echo "ok   $(du -k "$out/dashboard.png" | cut -f1) KiB: target/grafana/dashboard.png"
echo passed
