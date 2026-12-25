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
shop = {f"shop/{w}" for w in ("cache/cache", "checkout/api", "mailer/worker", "reports/worker", "sessions/worker", "web/web")}
# On a fast machine the cache may cost less than half a cent a month, and is left out.
missing = shop - set(named) - {"shop/cache/cache"}
nameless = [n for n in named if n.startswith(("pod ", "cgroup:"))]
costs = [round(w["usd_month"], 4) for r in (healthy, incident, upgraded) for w in r["workloads"] if w["name"] == "shop/cache/cache"]
check("containers have their Kubernetes names", not missing and not nameless and all(c < 0.5 for c in costs), [*missing, *nameless, "cache, $ a month:", *costs])
check("nothing is accused while the shop is healthy", all(w["verdict"] == "normal" for w in healthy["workloads"]),
      [(w["name"], w["explanation"]) for w in healthy["workloads"] if w["verdict"] != "normal"] or "")

told = events("agent.log")
for t in told:
    print("     ", t["workload"], t["from"], "->", t["to"], t["explanation"])
    print("        ", *(f"{r['exe']}: {r['reasons']}" for r in named.get(t["workload"], {"risks": []})["risks"][:2]))
said = {(t["workload"], t["to"]) for t in told}
# Other services of this machine have their own life: this script runs in one. If it
# runs in somebody's login, that is no release that went wrong.
in_pods = {s for s in said if s[0].split("/")[0] in ("shop", "kube-system", "culprit", "default", "user.slice")}
check("the attacker is found in its pod", ("shop/web/web", "suspicious_process") in said)
why = " ".join(x for r in named["shop/web/web"]["risks"] for x in r["reasons"])
check("with all that it did", "serviceaccount/token" in why and "mining-pool" in why, why)
check("the bad release is found", ("shop/checkout/api", "code_regression") in said)
check("and the function named", any("verify_token" in t["explanation"] for t in told if t["workload"] == "shop/checkout/api"))
check("nobody else is accused", in_pods <= {("shop/web/web", "suspicious_process"), ("shop/checkout/api", "code_regression")})

for name, r in (("healthy", healthy), ("incident", incident)):
    parts = sum(w["cpu_usd_month"] + w["memory_usd_month"] for w in r["workloads"])
    parts += r["idle_usd_month"] + r["agent_usd_month"]
    whole = r["node_usd_month"]
    check(f"{name}: workloads, agent and idle are the price of the node", parts <= whole * 1.001 and parts > whole * 0.97, f"${parts:.2f} of ${whole:.2f}")


def classes(name):
    """Share of the bytes by class, most first."""
    sent = {t["class"]: t["tx_bytes"] for t in named.get(name, {"traffic": []})["traffic"]}
    return {c: round(n / max(sum(sent.values()), 1), 3) for c, n in sorted(sent.items(), key=lambda x: -x[1])}


for name, where, want in (("reports", "directly", "internet"), ("mailer", "through a Service", "internet"), ("sessions", "through a Service", "same-az")):
    seen = classes(f"shop/{name}/worker")
    check(f"traffic {where} is billed where it really goes: {name}", seen.get(want, 0) > 0.99, seen)
print("      address translation:", incident["quality"].get("nat"), "|", incident["quality"].get("kubernetes"))
overhead = incident["quality"]["overhead"]
check("the agent stays below its budget", overhead["probes_percent"] + overhead["daemon_percent"] < 1, overhead)
check("no process is hidden from the agent", incident["quality"]["hidden_processes"] == 0, incident["quality"]["hidden_processes"])
check("nothing was lost", not incident["quality"]["lost"], incident["quality"]["lost"])

check("the health check answers", "measuring" in (out / "health.txt").read_text(), (out / "health.txt").read_text().strip())
caps = dict(l.split() for l in (out / "caps.txt").read_text().splitlines())
check("the agent has no CAP_SYS_ADMIN", "daemon" in caps and not int(caps["daemon"], 16) >> 21 & 1, caps)
check("the process that reads other people's files has no capability", int(caps.get("read-symbols", "1"), 16) == 0)

again = {(t["workload"], t["to"]) for t in events("upgraded.log")}
check("an upgrade does not report the same findings again", not again & said, again)
now = {w["name"]: w for w in upgraded["workloads"]}
api = now.get("shop/checkout/api", {})
check("an upgrade keeps the baseline and the findings", api.get("baseline_usd_month") is not None and api["verdict"] == "code_regression", api.get("explanation"))
pods = [p for p in load("pods.json")["items"] if p["status"]["phase"] == "Running"]
check("it did not restart by itself", len(pods) == 1 and pods[0]["status"]["containerStatuses"][0]["restartCount"] == 0)
programs = (out / "programs.txt").read_text()
check("nothing is left in the kernel after removal", " cr_" not in programs, "no bpftool here" if "no bpftool" in programs else f"{programs.count('name ')} programs of others")
denied = out / "denied.txt"
if denied.exists():
    seen = [l for l in denied.read_text().splitlines() if "culprit" in l]
    check("SELinux enforces, and denied the agent nothing", not seen, "\n".join(seen[:5]))
print("FAILED" if failed else "passed")
sys.exit(bool(failed))
