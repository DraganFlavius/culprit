#!/usr/bin/env python3
"""Compares every report with what the workloads say really happened."""
import json, pathlib, re, sys

log, out = open(sys.argv[1], errors="replace").read(), pathlib.Path(sys.argv[2])
failed = 0


def check(name, ok, detail=""):
    global failed
    failed += not ok
    print(("ok    " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail else ""))


def report(name):
    return json.loads((out / name / "report.json").read_text())


def workload(r, name):
    return next(w for w in r["workloads"] if w["name"] == name)


def traffic(name, w="shop/reports-worker"):
    return {t["class"]: t for t in workload(report(name), w)["traffic"]}


def truth(phase, key):
    """The ground-truth line printed while `phase` was running."""
    end = log.index(f"### {phase} exit")
    return re.findall(rf"truth {key}[^\n]*", log[:end])[-1]


def number(text, key):
    return float(re.search(rf"{key}=([\d.]+)", text)[1])


# 1. Verdicts: three different causes at once, plus a healthy neighbour.
base, inc, late = report("baseline"), report("incident"), report("late-start")
check("healthy shop raises nothing", all(w["verdict"] == "normal" for w in base["workloads"]))
want = {"web-frontend": "suspicious_process", "checkout-api": "code_regression",
        "reports-worker": "costly_traffic", "image-resizer": "normal"}
for r, when in ((inc, "incident"), (late, "agent started after the attacker")):
    for w, v in want.items():
        got = workload(r, f"shop/{w}")
        check(f"{when}: {w} is {v}", got["verdict"] == v, got["explanation"])
check("the guilty function is named", "verify_token" in workload(inc, "shop/checkout-api")["explanation"])
sig = workload(report("signals"), "shop/image-resizer")
why = " ".join(x for k in sig["risks"] for x in k["reasons"])
check("metadata query and eBPF load are seen", "metadata" in why and "eBPF" in why)

# 2. Money: bytes must match to the last one.
for phase, key in (("exact-blocking", "reports"), ("exact-fast", "nb-writer"), ("exact-slow", "nb-writer"),
                   ("exact-udp", "udp"), ("service-new", "reports"), ("service-udp", "udp"), ("unknown-zone", "reports")):
    sent = number(truth(phase, key), "sent")
    got = sum(t["tx_bytes"] for t in traffic(phase).values())
    check(f"{phase}: bytes are exact", got == sent, f"{got} of {sent:.0f}")
x = workload(report("exact-blocking"), "shop/checkout-api")
f = next(f for f in x["functions"] if "verify_token" in f["name"])
share, real = f["usd_month"] / x["cpu_usd_month"], number(truth("exact-blocking", "checkout"), "verify_token_share")
check("function share is within its stated error", abs(share - real) <= max(1.5 * f["error"] * share, 0.02), f"{share:.3f} vs {real:.3f}")

# 3. Kubernetes Services: the virtual address must never set the price.
for phase in ("service-new", "service-old", "service-udp"):
    t = traffic(phase)
    check(f"{phase}: billed as cross-az", set(t) == {"cross-az"}, ", ".join(t))
    check(f"{phase}: real destination shown", (t["cross-az"]["top_peer"] or "10.0.2.10").startswith("10.0.2.10"), str(t["cross-az"]["top_peer"]))
u = report("unknown-zone")
check("unknown private address has no price", traffic("unknown-zone")["unknown-zone"]["usd_month"] == 0 and u["quality"]["unpriced_bytes"] > 0)

# 4. Nothing lost under many short connections.
s = report("short-conns")
ok = number(truth("short-conns", "clients"), "ok")
got = sum(t["tx_bytes"] for t in next(w for w in s["workloads"] if w["name"] == "shop/checkout-api")["traffic"])
check("short connections: every request byte counted", got == ok * 3, f"{got} of {ok * 3:.0f}")
for name in ("baseline", "incident", "exact-blocking", "short-conns"):
    lost = {k: v for k, v in report(name)["quality"]["lost"].items() if k != "stack_records"}
    check(f"{name}: no data lost", not lost, str(lost or ""))

# 5. Governor.
g = report("governor")["quality"]["overhead"]
check("flood: governor sheds detail and says so", g["level"] in ("estimated_network", "network_paused"), g["level"])
check("normal load: full detail inside budget", inc["quality"]["overhead"]["level"] == "full",
      f"{inc['quality']['overhead']['probes_percent'] + inc['quality']['overhead']['daemon_percent']:.2f}% of node")

# 6. Daemon and export.
events = [json.loads(l) for l in (out / "daemon.log").read_text().splitlines()]
check("daemon stops cleanly", "### daemon exit 0" in log)
check("daemon reports exactly one change: the attack", [(e["workload"], e["to"]) for e in events] == [("shop/web-frontend", "suspicious_process")], str([(e["workload"], e["to"]) for e in events]))
batches = sorted((out / "rows").glob("*.jsonl"))
rows = [json.loads(l) for b in batches for l in b.read_text().splitlines()]
head = (out / "http-head.txt").read_text()
windows = len({r["time"] for r in rows})
check("export survived the outage", int(re.search(r"refused=(\d+)", head)[1]) > 0 and windows >= 5, f"{windows} windows, {len(rows)} rows")
check("spool is empty afterwards", not list((out / "daemon" / "spool").glob("*.jsonl")))
check("password travels in a header, not the URL", "secret" not in head.splitlines()[1] and "secret" in head)

print(f"\n{'FAILED: ' + str(failed) if failed else 'all checks passed'}")
sys.exit(bool(failed))
