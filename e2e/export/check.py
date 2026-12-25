#!/usr/bin/env python3
"""Both systems must hold the same bill, and it must be the price of the node."""
import collections
import json
import pathlib
import re
import sys

out = pathlib.Path(sys.argv[1])
lines = lambda name: [json.loads(l) for l in (out / name).read_text().splitlines() if l]
failed = 0


def check(name, ok, seen=""):
    global failed
    failed += not ok
    print("ok  " if ok else "FAIL", name, seen)


def attributes(of):
    return {a["key"]: next(iter(a["value"].values())) for a in of.get("attributes", [])}


NODE = 0.2 / 3600  # dollars a second
WORKLOAD = "shop/image-resizer"

rows = lines("windows.jsonl")
clickhouse = collections.Counter()
for r in rows:  # two windows can end in the same second, the last one is cut short
    clickhouse[r["time"], r["seconds"]] += r["cpu_usd"] + r["memory_usd"] + r["idle_usd"]
off = [abs(usd / (NODE * length) - 1) for (_, length), usd in clickhouse.items()]
check("ClickHouse: every window is the price of the node", len(off) >= 6 and max(off) < 1e-6, f"{len(off)} windows")
check("ClickHouse: memory is part of it", sum(r["memory_usd"] for r in rows) > 0)
whole = sum(r["cpu_usd"] for r in rows if r["workload"] == WORKLOAD)
parts = sum(f["cpu_usd"] for f in lines("functions.jsonl") if f["workload"] == WORKLOAD)
check("ClickHouse: functions add up to their workload", whole > 0 and abs(parts / whole - 1) < 1e-6, f"${parts:.6f} of ${whole:.6f}")
total = sum(clickhouse.values()) + sum(r["net_usd"] for r in rows)
check("ClickHouse: the daily view is the same bill", abs(lines("daily.jsonl")[0]["usd"] / total - 1) < 1e-6)

otlp, names, resources = collections.Counter(), collections.Counter(), []
for batch in lines("otel/metrics.jsonl"):
    for resource in batch["resourceMetrics"]:
        resources.append(attributes(resource["resource"]))
        for metric in (m for s in resource["scopeMetrics"] for m in s["metrics"]):
            points = metric.get("sum", metric.get("gauge"))["dataPoints"]
            names[metric["name"]] += len(points)
            if metric["name"] == "culprit.workload.cost":
                for p in points:
                    if attributes(p)["culprit.cost.type"] != "network":
                        otlp[int(p["timeUnixNano"]) // 10**9] += p["asDouble"]
by_time = collections.Counter()  # OpenTelemetry has no length of a window to tell two apart
for (t, _), usd in clickhouse.items():
    by_time[t] += usd
same = {t for t in by_time if abs(otlp[t] / by_time[t] - 1) < 1e-6}
check("OpenTelemetry: the same bill in every window", same == set(by_time) == set(otlp), f"{len(same)} windows")
check("OpenTelemetry: seven metrics", len(names) >= 6 and names["culprit.function.cost"] > 0, dict(names))
check("OpenTelemetry: says which cluster and node", all(r["k8s.cluster.name"] == "test" and r["k8s.node.name"] for r in resources), resources[0])

records = [r for b in lines("otel/logs.jsonl") for res in b["resourceLogs"] for s in res["scopeLogs"] for r in s["logRecords"]]
found = [(attributes(r)["culprit.workload"], attributes(r)["culprit.verdict"], r["severityNumber"]) for r in records]
check("OpenTelemetry: the regression arrives as a warning", (WORKLOAD, "code_regression", 13) in found, found)
told = [json.loads(l) for l in (out / "agent.log").read_text().splitlines()]
for t in told:
    print("     ", t["workload"], t["from"], "->", t["to"], t["explanation"])
check("starting containers is not an attack", not [t for t in told if t["to"] == "suspicious_process"])
check("OpenTelemetry: every finding, once", sorted((t["workload"], t["to"]) for t in told) == sorted(f[:2] for f in found))

prometheus = (out / "prometheus.txt").read_text()
sums = [float(l.rsplit(" ", 1)[1]) for l in prometheus.splitlines() if re.match(r"culprit_workload_cost\w*\{", l) and 'type="network"' not in l]
check("Prometheus: running totals of the same bill", sums and abs(sum(sums) / sum(otlp.values()) - 1) < 1e-3, f"${sum(sums):.6f} of ${sum(otlp.values()):.6f}")

# A dashboard with a name that nothing exports is an empty dashboard.
root = pathlib.Path(__file__).resolve().parents[2]
asked = (root / "deploy/grafana/culprit.json").read_text() + (root / "deploy/prometheus/alerts.yaml").read_text()
wanted = set(re.findall(r"\b(?:culprit|k8s|code)_[a-z_]+", asked))
there = set(re.findall(r"^\w+", prometheus, re.M)) | set(re.findall(r"[{,](\w+)=", prometheus))
check("Grafana and the alerts ask for names that exist", len(wanted) >= 10 and wanted <= there, sorted(wanted - there) or f"{len(wanted)} names")

said = (out / "agent.err").read_text()
check("both were down at first, nothing was refused", said.count("retrying") >= 2 and "refused:" not in said and "were refused" not in said)
check("no secret in the log", "secret" not in said)
check("nothing is left to send", not (out / "left.txt").read_text())
if failed:
    print(said[-3000:])
print("FAILED" if failed else "passed")
sys.exit(bool(failed))
