#!/usr/bin/env python3
"""Nine days of a made-up shop, as the collector would show it to Prometheus. For the
picture in the README and to try the dashboard without a cluster."""
import math
import random
import time

random.seed(7)
STEP, DAYS, MONTH = 300, 9, 730 * 3600
end = int(time.time()) // STEP * STEP + 1800  # so that "now" stays covered for a while
NODES = [f"ip-10-0-{i * 32}-{17 + i}" for i in range(4)]
ZONES = ["eu-central-1a", "eu-central-1b", "eu-central-1a", "eu-central-1b"]
NODE_PRICE = 118.0  # dollars a month
# name, cpu, memory, traffic by class (dollars a month, over all nodes), functions with their share
SHOP = [
    ("shop/checkout/api", 31, 6, {"cross-az": 4}, [("checkout::auth::verify_token", .22), ("checkout::cart::price_items", .5), ("serde_json::de::from_slice", .1)]),
    ("shop/search/api", 44, 18, {"cross-az": 9}, [("search::index::rank", .55), ("search::query::parse", .15), ("[kernel]", .1)]),
    ("shop/reports/worker", 6, 4, {"cross-az": 21, "internet": 12}, [("export_batch", .3), ("render_pdf", .5)]),
    ("shop/web/nginx", 9, 2, {"internet": 26}, [("ngx_http_gzip_body_filter", .5), ("[kernel]", .3)]),
    ("payments/ledger/api", 17, 9, {"cross-az": 3}, [("com.shop.ledger.Journal.append", .4), ("com.shop.ledger.Hash.next", .2)]),
    ("data/kafka/broker", 26, 34, {"cross-az": 38}, [("kafka.log.UnifiedLog.append", .3), ("sun.nio.ch.FileChannelImpl.transferTo", .2)]),
    ("data/postgres/postgres", 21, 41, {"cross-az": 6}, [("ExecInterpExpr", .2), ("heap_getnextslot", .2)]),
    ("kube-system/coredns/coredns", 2, 1, {}, [("[go runtime]", .4)]),
    ("observability/otel/collector", 5, 3, {"cross-az": 2}, [("[go runtime]", .3)]),
]
totals = {}


def add(metric, labels, value):
    key = (metric, tuple(sorted(labels.items())))
    totals[key] = totals.get(key, 0) + value
    return key


out = {}
for t in range(end - DAYS * 86400, end + 1, STEP):
    day = 1 + 0.35 * math.sin((t % 86400) / 86400 * 2 * math.pi - 2)
    left = end - t
    for n, node in enumerate(NODES):
        base = {"k8s_cluster_name": "shop-prod", "k8s_node_name": node, "cloud_availability_zone": ZONES[n]}
        used = 0
        for name, cpu, memory, traffic, functions in SHOP:
            ns, _, container = name.split("/")
            of = {**base, "culprit_workload": name, "k8s_namespace_name": ns, "k8s_container_name": container}
            regression = name == "shop/checkout/api" and left < 2.2 * 3600
            route = name == "shop/reports/worker" and left < 30 * 3600
            wobble = random.uniform(.93, 1.07) * day / len(NODES)
            now = cpu * wobble * (2.1 if regression else 1)
            for kind, usd in (("cpu", now), ("memory", memory / len(NODES))):
                used += usd
                key = add("culprit_workload_cost", {**of, "culprit_cost_type": kind}, usd / MONTH * STEP)
                out.setdefault(key, []).append((t, totals[key]))
            for cls, usd in traffic.items():
                usd *= wobble * (2.6 if route and cls == "cross-az" else 1)
                key = add("culprit_workload_cost", {**of, "culprit_cost_type": "network", "culprit_traffic_class": cls}, usd / MONTH * STEP)
                out.setdefault(key, []).append((t, totals[key]))
            for f, share in functions:
                spent = cpu * wobble * share + (cpu * wobble * 1.1 if regression and "verify_token" in f else 0)
                key = add("culprit_function_cost", {**of, "culprit_cost_type": "cpu", "code_function_name": f}, spent / MONTH * STEP)
                out.setdefault(key, []).append((t, totals[key]))
            risk = 25 if name.startswith("observability") else 0
            if name == "shop/web/nginx" and n == 1 and left < 1.1 * 3600:
                risk = 100
            out.setdefault(("culprit_workload_risk_score_ratio", tuple(sorted(of.items()))), []).append((t, risk))
        idle = {**base, "culprit_workload": "(small workloads)", "culprit_cost_type": "idle"}
        key = add("culprit_workload_cost", idle, max(NODE_PRICE - used, 0) / MONTH * STEP)
        out.setdefault(key, []).append((t, totals[key]))
        out.setdefault(("culprit_agent_overhead_percent", tuple(sorted(base.items()))), []).append((t, round(random.uniform(.05, .16), 3)))

for metric in sorted({m for m, _ in out}):
    counter = metric.endswith("_cost")
    print(f"# TYPE {metric} {'counter' if counter else 'gauge'}")
    for (m, labels), points in out.items():
        if m == metric:
            text = ",".join(f'{k}="{v}"' for k, v in labels)
            for t, v in points:
                print(f"{metric}{'_total' if counter else ''}{{{text}}} {v:.9g} {t}")
print("# EOF")
