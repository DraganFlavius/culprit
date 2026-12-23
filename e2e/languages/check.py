#!/usr/bin/env python3
"""Compares what each program is known to do with what the agent reported."""
import json
import pathlib
import platform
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
             r"(Cart\.)?priceItems \(src/shop\.js\)|\(anonymous src/shop\.js:61\)",
             r"sendInvoices \(src/shop\.js\)|round \(src/shop\.js\)", r"src/shop\.js:\d+"),
    "python": (r"verify_token \(src/shop\.py\)", r"Cart\.price_items \(src/shop\.py\)",
               r"send_invoices \(src/shop\.py\)", r"src/shop\.py"),
    "dotnet": (r"Demo\.Shop\.VerifyToken", r"Demo\.Cart\.PriceItems", r"Demo\.Shop\.SendInvoices", None),
}
# Without any setting a JVM does not say which inlined method a tight loop is
# from, and the compiled method around it counts; nor can its traffic be split.
BARE = (r"Shop\.(verifyToken|spend)", WANT["java"][1], None, WANT["java"][3])
# The C library on these uses the frame pointer for something else, so the stack
# ends there. docs/languages.md says so.
STACK_ENDS_IN_LIBC = {("java-8", "aarch64"), ("java-21-musl", "x86_64"), ("dotnet-8", "x86_64")}
failed = 0


def check(name, ok, seen):
    global failed
    failed += not ok
    print("ok  " if ok else "FAIL", name, seen)
    return ok


for name in containers:
    w = workloads.get(name)
    if not w:
        check(f"{name}: in the report", False, "")
        continue
    token, price, send, place = BARE if name.endswith("-bare") else WANT[name.split("-")[0]]
    cpu = sum(f["usd_month"] for f in w["functions"]) or 1
    net = sum(f["net_usd_month"] for f in w["functions"]) or 1

    def share(pattern, field, total):
        found = [f for f in w["functions"] if re.fullmatch(pattern, f["name"])]
        return sum(f[field] for f in found) / total, [f["location"] for f in found if f[field] / total > 0.01]

    a, places = share(token, "usd_month", cpu)
    b, more = share(price, "usd_month", cpu)
    # 60 ms against 20 ms, and little else: start-up of a neighbour, the kernel.
    good = check(f"{name}: the two loops are the cost", a + b >= 0.85, f"{a + b:.1%}")
    good &= check(f"{name}: three to one", 0.71 <= a / ((a + b) or 1) <= 0.79, f"{a:.1%} and {b:.1%}")
    if place:
        good &= check(f"{name}: file and line", all(re.fullmatch(place, x or "") for x in places + more), places + more)
    if send:
        c, _ = share(send, "net_usd_month", net)
        if (name, platform.machine()) in STACK_ENDS_IN_LIBC:
            print("info", f"{name}: the network bill, not expected to be split here: {c:.1%}")
        else:
            good &= check(f"{name}: the network bill", c >= 0.95, f"{c:.1%}")
    if not good:
        for f in w["functions"][:8]:
            print(f"       cpu {f['usd_month'] / cpu:6.1%}  net {f['net_usd_month'] / net:6.1%}  {f['name']}  {f['location'] or ''}")
print("FAILED" if failed else "passed", f"({len(containers)} programs)")
sys.exit(bool(failed))
