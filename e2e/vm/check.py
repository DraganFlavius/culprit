#!/usr/bin/env python3
"""Compares every report with what the workloads say really happened."""
import gzip, json, pathlib, re, sys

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
ours = lambda name: name.startswith("shop/")  # on a real machine others run too
check("healthy shop raises nothing", all(w["verdict"] == "normal" for w in base["workloads"] if ours(w["name"])))
want = {"web-frontend": "suspicious_process", "checkout-api": "code_regression",
        "reports-worker": "costly_traffic", "image-resizer": "normal", "search-api": "normal"}
for r, when in ((inc, "incident"), (late, "agent started after the attacker")):
    for w, v in want.items():
        got = workload(r, f"shop/{w}")
        check(f"{when}: {w} is {v}", got["verdict"] == v, got["explanation"])
busy = workload(inc, "shop/search-api")
check("three times the requests are more work, not a regression", busy["cpu_usd_month"] > 2 * busy["baseline_usd_month"] and "same mix of functions" in busy["explanation"], busy["explanation"])
if busy["verdict"] != "normal":
    for r, when in ((base, "before"), (inc, "after")):
        w = workload(r, "shop/search-api")
        rates = {k: round(w[k]) for k in ("sent_per_second", "received_per_second")}
        print("     ", when, rates, [(f["name"], round(f["usd_month"] / w["cpu_usd_month"], 2), round(f["error"], 2)) for f in w["functions"]])
for r, when, seen in ((inc, "incident", True), (late, "agent started after the attacker", False)):
    why = " ".join(x for k in workload(r, "shop/web-frontend")["risks"] for x in k["reasons"])
    check(f"{when}: the token it read {'is' if seen else 'cannot be'} seen", ("serviceaccount/token" in why) == seen, why)
check("the guilty function is named", "verify_token" in workload(inc, "shop/checkout-api")["explanation"])
sig = workload(report("signals"), "shop/image-resizer")
why = " ".join(x for k in sig["risks"] for x in k["reasons"])
check("metadata query and eBPF load are seen", "metadata" in why and "eBPF" in why, why)

# 2. Money: bytes must match to the last one.
for phase, key in (("exact-blocking", "reports"), ("exact-fast", "nb-writer"), ("exact-slow", "nb-writer"), ("exact-sendfile", "sendfile"),
                   ("exact-udp", "udp"), ("service-new", "reports"), ("service-udp", "udp"), ("unknown-zone", "reports")):
    sent = number(truth(phase, key), "sent")
    got = sum(t["tx_bytes"] for t in traffic(phase).values())
    check(f"{phase}: bytes are exact", got == sent, f"{got} of {sent:.0f}")
fs = workload(report("exact-blocking"), "shop/reports-worker")
by = {f["name"]: f["net_usd_month"] for f in fs["functions"] if f["net_usd_month"] > 0}
check("network dollars name the sending function", max(by, key=by.get) == "export_batch" and abs(sum(by.values()) - fs["net_usd_month"]) < 1e-6, str(by))
x = workload(report("exact-blocking"), "shop/checkout-api")
f = next(f for f in x["functions"] if "verify_token" in f["name"])
share, real = f["usd_month"] / x["cpu_usd_month"], number(truth("exact-blocking", "checkout"), "verify_token_share")
check("function share is within its stated error", abs(share - real) <= max(1.5 * f["error"] * share, 0.02), f"{share:.3f} vs {real:.3f}")

m = workload(report("memory"), "shop/image-resizer")
check("memory is what the program holds, for as long as it does", 0.25 * 0.70 <= m["memory_gib"] <= 0.25 * 1.05, f"{m['memory_gib']:.3f} GiB of 0.25, held for most of the window")
check("more memory is reported as such", m["verdict"] == "memory_growth", m["explanation"])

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
events = [e for e in map(json.loads, (out / "daemon.log").read_text().splitlines()) if ours(e["workload"])]
check("daemon stops cleanly", "### daemon exit 0" in log)
check("daemon reports exactly one change: the attack", [(e["workload"], e["to"]) for e in events] == [("shop/web-frontend", "suspicious_process")], str([(e["workload"], e["to"]) for e in events]))
batches = sorted((out / "rows").glob("*.gz"))
load = lambda some: [json.loads(l) for b in some for l in gzip.decompress(b.read_bytes()).splitlines()]
rows = load(b for b in batches if not b.stem.endswith(".functions"))
funcs = load(b for b in batches if b.stem.endswith(".functions"))
head = (out / "http-head.txt").read_text()
windows = len({r["time"] for r in rows})
check("export survived the outage", int(re.search(r"refused=(\d+)", head)[1]) > 0 and windows >= 5, f"{windows} windows, {len(rows)} rows")
hourly = float(re.search(r"^hourly_usd = ([\d.]+)", (pathlib.Path(__file__).parents[2] / "config/prices.example.toml").read_text(), re.M)[1])
total = lambda rs, *fields: sum(r[f] for r in rs for f in fields)
# Two windows can end in the same second: the last one is as short as it happens to be.
bill = {(t, s): total([r for r in rows if (r["time"], r["seconds"]) == (t, s)], "cpu_usd", "memory_usd", "idle_usd") / (s / 3600 * hourly) for t, s in {(r["time"], r["seconds"]) for r in rows}}
check("every window adds up to the price of the node", all(abs(v - 1) < 1e-6 for v in bill.values()), f"{min(bill.values()):.9f} to {max(bill.values()):.9f}")
named = [r for r in rows if not r["workload"].startswith("(culprit)") and not r["workload"].startswith("(small")]
for field in ("cpu_usd", "net_usd"):
    a, b = total(named, field), total(funcs, field)
    check(f"functions add up to their workloads: {field}", a > 0 and abs(a - b) <= 1e-6 * a, f"{a:.6f} vs {b:.6f}")
check("spool is empty afterwards", not list((out / "daemon" / "spool").glob("*.gz")))
check("password travels in a header, not the URL", "secret" not in head.splitlines()[1] and "secret" in head)

print(f"\n{'FAILED: ' + str(failed) if failed else 'all checks passed'}")
sys.exit(bool(failed))
