#!/usr/bin/env python3
"""Compares what each program is known to do with what the agent reported."""
import json
import pathlib
import re
import sys

out = pathlib.Path(sys.argv[1])
containers = dict(line.split() for line in (out / "containers").read_text().splitlines())
workloads = {}
for report in out.glob("*/report.json"):
    for w in json.loads(report.read_text())["workloads"]:
        for name, container in containers.items():
            if container in w["name"] or container[:12] in w["name"]:
                workloads[name] = w

# Name and place of the function that must own each cost.
WANT = {
    "go": (r"main\.verifyToken", r"main\.\(\*cart\)\.priceItems", r"main\.sendInvoices", r"shop\.go:\d+"),
    "java": (r"Shop\.verifyToken", r"Shop\$Cart\.priceItems", r"Shop\.sendInvoices", r"Shop\.java:\d+"),
    # V8 does not say what it inlined: the function that was compiled counts.
    "node": (r"verifyToken \(src/shop\.js\)|\(anonymous src/shop\.js:60\)",
             r"Cart\.priceItems \(src/shop\.js\)|priceItems \(src/shop\.js\)|\(anonymous src/shop\.js:61\)",
             r"sendInvoices \(src/shop\.js\)|round \(src/shop\.js\)", r"src/shop\.js:\d+"),
    "python": (r"verify_token \(src/shop\.py\)", r"Cart\.price_items \(src/shop\.py\)",
               r"send_invoices \(src/shop\.py\)", r"src/shop\.py"),
    "dotnet": (r"Demo\.Shop\.VerifyToken", r"Demo\.Cart\.PriceItems", r"Demo\.Shop\.SendInvoices", None),
}
failed = 0


def check(name, ok, seen):
    global failed
    failed += not ok
    print("ok  " if ok else "FAIL", name, seen)


for name in containers:
    w = workloads.get(name)
    if not w:
        check(f"{name}: in the report", False, "")
        continue
    token, price, send, place = WANT[name.split("-")[0]]
    cpu = sum(f["usd_month"] for f in w["functions"]) or 1
    net = sum(f["net_usd_month"] for f in w["functions"]) or 1

    def share(pattern, field, total):
        found = [f for f in w["functions"] if re.fullmatch(pattern, f["name"])]
        return sum(f[field] for f in found) / total, found

    a, found = share(token, "usd_month", cpu)
    b, _ = share(price, "usd_month", cpu)
    c, _ = share(send, "net_usd_month", net)
    where = [f["location"] for f in found]
    # 60 ms against 20 ms, and little else.
    check(f"{name}: three quarters of the CPU", 0.66 <= a <= 0.80, f"{a:.1%} {where}")
    check(f"{name}: one quarter of the CPU", 0.18 <= b <= 0.29, f"{b:.1%}")
    check(f"{name}: the network bill", c >= 0.95, f"{c:.1%}")
    if place:
        check(f"{name}: file and line", all(re.fullmatch(place, x or "") for x in where), where)
    if failed:
        for f in w["functions"][:8]:
            print(f"       cpu {f['usd_month'] / cpu:6.1%}  net {f['net_usd_month'] / net:6.1%}  {f['name']}  {f['location'] or ''}")
print("FAILED" if failed else "passed", f"({len(containers)} programs)")
sys.exit(bool(failed))
