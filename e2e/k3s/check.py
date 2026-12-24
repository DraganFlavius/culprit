#!/usr/bin/env python3
"""What an operator would see after an incident, an upgrade and a removal."""
import json
import pathlib
import sys

out = pathlib.Path(sys.argv[1])
load = lambda name: json.loads((out / name).read_text())
events = lambda name: [json.loads(l) for l in (out / name).read_text().splitlines() if l.startswith("{")]
failed = 0


def check(name, ok, seen=""):
    global failed
    failed += not ok
    print("ok  " if ok else "FAIL", name, f" [{seen}]" if seen != "" else "")


healthy, incident, upgraded = load("healthy.json"), load("incident.json"), load("upgraded.json")
named = {w["name"]: w for w in incident["workloads"]}
shop = {"shop/checkout/api", "shop/reports/worker", "shop/web/web"}
check("containers have their Kubernetes names", shop <= set(named), sorted(n for n in named if "/" in n)[:12])
check("nothing is accused while the shop is healthy", all(w["verdict"] == "normal" for w in healthy["workloads"]),
      [(w["name"], w["explanation"]) for w in healthy["workloads"] if w["verdict"] != "normal"])

told = events("agent.log")
for t in told:
    print("     ", t["workload"], t["from"], "->", t["to"], t["explanation"])
said = {(t["workload"], t["to"]) for t in told}
check("the attacker is found in its pod", ("shop/web/web", "suspicious_process") in said)
check("the bad release is found", ("shop/checkout/api", "code_regression") in said)
check("and the function named", any("verify_token" in t["explanation"] for t in told if t["workload"] == "shop/checkout/api"))
check("nobody else is accused", said <= {("shop/web/web", "suspicious_process"), ("shop/checkout/api", "code_regression")})

for name, r in (("healthy", healthy), ("incident", incident)):
    parts = sum(w["cpu_usd_month"] + w["memory_usd_month"] for w in r["workloads"])
    parts += r["idle_usd_month"] + r["agent_usd_month"]
    whole = r["node_usd_month"]
    check(f"{name}: workloads, agent and idle are the price of the node", parts <= whole * 1.001 and parts > whole * 0.97, f"${parts:.2f} of ${whole:.2f}")
traffic = {t["class"]: t for t in named["shop/reports/worker"]["traffic"]}
check("traffic to a public address is priced as internet", traffic.get("internet", {}).get("usd_month", 0) > 0)
overhead = incident["quality"]["overhead"]
check("the agent stays below its budget", overhead["probes_percent"] + overhead["daemon_percent"] < 1, overhead)
check("nothing was lost", not incident["quality"]["lost"], incident["quality"]["lost"])

check("the health check answers", "measuring" in (out / "health.txt").read_text(), (out / "health.txt").read_text().strip())
caps = dict(l.split() for l in (out / "caps.txt").read_text().splitlines())
check("the agent has no CAP_SYS_ADMIN", "daemon" in caps and not int(caps["daemon"], 16) >> 21 & 1, caps)
check("the process that reads other people's files has no capability", int(caps.get("read-symbols", "1"), 16) == 0)

again = {(t["workload"], t["to"]) for t in events("upgraded.log")}
check("an upgrade does not report the same findings again", not again & said, again)
now = {w["name"]: w for w in upgraded["workloads"]}
check("an upgrade keeps the baseline and the findings",
      now["shop/checkout/api"]["baseline_usd_month"] is not None and now["shop/checkout/api"]["verdict"] == "code_regression",
      now["shop/checkout/api"]["explanation"])
pods = [p for p in load("pods.json")["items"] if p["status"]["phase"] == "Running"]
check("it did not restart by itself", len(pods) == 1 and pods[0]["status"]["containerStatuses"][0]["restartCount"] == 0)
programs = (out / "programs.txt").read_text()
check("nothing is left in the kernel after removal", " cr_" not in programs, "no bpftool here" if "no bpftool" in programs else f"{programs.count('name ')} programs of others")
print("FAILED" if failed else "passed")
sys.exit(bool(failed))
