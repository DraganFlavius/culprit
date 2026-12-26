#!/usr/bin/env python3
"""What the agents of a cluster said about the shop, and about everybody else."""
import json
import os
import pathlib
import sys
import tomllib

out, A, B = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
load = lambda name: json.loads((out / name).read_text())
lines = lambda name: [json.loads(l[l.index("{"):]) for l in (out / name).read_text().splitlines() if '"workload"' in l]
nodes = {n["metadata"]["name"]: n for n in load("nodes.json")["items"]}
sheet = tomllib.loads((out / "prices.toml").read_text())
failed = 0


def check(name, ok, seen=""):
    global failed
    failed += not ok
    print("ok  " if ok else "FAIL", name, f" [{seen}]" if seen != "" else "")


def reports(phase):
    return {p.stem: json.loads(p.read_text()) for p in sorted((out / phase).glob("*.json"))}


healthy, incident, upgraded = reports("healthy"), reports("incident"), reports("upgraded")
zone = lambda n: nodes[n]["metadata"]["labels"].get("topology.kubernetes.io/zone")
linux = {n for n, o in nodes.items() if o["metadata"]["labels"].get("kubernetes.io/os") == "linux"
         and o["metadata"]["labels"].get("eks.amazonaws.com/compute-type") != "fargate"}
check("every Linux node has an agent with a report", set(incident) == linux, sorted(incident))


def price(node):
    labels = nodes[node]["metadata"]["labels"]
    fits = [t for t in sheet["node"].get("type", []) if all(labels.get(k) == v for k, v in t["labels"].items())]
    return (fits or [sheet["node"]])[0]["hourly_usd"] * 730


for name, r in incident.items():
    info, q = nodes[name]["status"]["nodeInfo"], r["quality"]
    print(f"      {name}: {info['osImage']}, Linux {info['kernelVersion']}, {info['containerRuntimeVersion']}, {info['kubeletVersion']}, zone {zone(name)}")
    print(f"        {q['kubernetes']} | {q.get('nat')}")
    cores = int(nodes[name]["status"]["capacity"]["cpu"])
    check("it knows all cores of the node", r["vcpus"] == cores, f"{r['vcpus']} of {cores}")
    check("it uses the price of that kind of node", abs(r["node_usd_month"] / price(name) - 1) < 0.001, f"${r['node_usd_month']:.2f} a month")
    parts = sum(w["cpu_usd_month"] + w["memory_usd_month"] for w in r["workloads"]) + r["idle_usd_month"] + r["agent_usd_month"]
    whole = r["node_usd_month"]
    check("workloads, agent and idle are the price of the node", whole * 0.97 < parts <= whole * 1.001, f"${parts:.2f} of ${whole:.2f}")
    used = q["overhead"]["probes_percent"] + q["overhead"]["daemon_percent"]
    check("the agent stays below its budget", used < 1, f"{used:.2f}% of the node, {q['overhead']['level']}")
    check("no process is hidden from it, nothing was lost", q["hidden_processes"] == 0 and not q["lost"], (q["hidden_processes"], q["lost"]))
    bare = [w["name"] for w in r["workloads"] if w["name"].startswith(("pod ", "cgroup:")) or "kubepods" in w["name"]]
    check("every container has a name", not bare, bare)

# Without the cache: on a fast node it costs less than half a cent a month, and what costs
# so little is not listed. That traffic to it is free is checked at the sender below.
want = {A: {"sessions/worker", "backup/worker", "reports/worker", "checkout/api"}, B: {"archive/store", "web/web"}}
for node, shop in want.items():
    names = {w["name"] for w in incident[node]["workloads"]}
    check(f"the shop is there: {node}", {f"culprit-test/{s}" for s in shop} <= names, sorted(n for n in names if "/" in n))

quiet = [(n, w["name"], w["explanation"]) for n, r in healthy.items() for w in r["workloads"] if w["verdict"] != "normal"]
check("nobody is accused while all is well", not quiet and not lines("learning.log"), quiet or [l["explanation"] for l in lines("learning.log")])
told = lines("agent.log")
for t in told:
    print("     ", t["workload"], t["from"], "->", t["to"], t["explanation"])
said = {(t["workload"], t["to"]) for t in told}
shop = {("culprit-test/web/web", "suspicious_process"), ("culprit-test/checkout/api", "code_regression")}
check("the attacker and the bad release are found", shop <= said)
check("and the function named", any("verify_token" in t["explanation"] for t in told if t["workload"].endswith("/checkout/api")))
risks = [r for w in incident[B]["workloads"] if w["name"] == "culprit-test/web/web" for r in w["risks"]]
why = " ".join(x for r in risks for x in r["reasons"])
check("with all that the attacker did", "serviceaccount/token" in why and "mining-pool" in why, why)
others = {(w, v) for w, v in said - shop if w not in os.environ.get("NOT_THE_CLUSTER", "").split()}
check("nobody else is accused, the cloud's own pods included", not others, others or "")


def traffic(node, workload, way):
    """Bytes a second by class, most first."""
    r = incident[node]
    found = [t for w in r["workloads"] if w["name"] == f"culprit-test/{workload}" for t in w["traffic"]]
    return {t["class"]: round(t[f"{way}_bytes"] / r["seconds"]) for t in sorted(found, key=lambda t: -t[f"{way}_bytes"])}


def mostly(seen, name):
    return bool(seen) and seen.get(name, 0) > 0.98 * sum(seen.values())


far = "cross-az" if zone(A) != zone(B) else "same-az"
sent, got = traffic(A, "backup/worker", "tx"), traffic(B, "archive/store", "rx")
check(f"to the other node, through a Service, is {far}", mostly(sent, far), sent)
check("and its node says the same of the other half", mostly(got, far) and abs(got[far] / sent[far] - 1) < 0.1, got)
check("on the same node, through a Service, is free", mostly(traffic(A, "sessions/worker", "tx"), "same-az"), traffic(A, "sessions/worker", "tx"))
check("to a public address is internet", mostly(traffic(A, "reports/worker", "tx"), "internet"), traffic(A, "reports/worker", "tx"))

again = {(t["workload"], t["to"]) for t in lines("upgraded.log")}
check("an upgrade does not report the same again", not again & said, again)
api = next((w for w in upgraded[A]["workloads"] if w["name"] == "culprit-test/checkout/api"), {})
check("and keeps what was learned", api.get("baseline_usd_month") is not None and api["verdict"] == "code_regression", api.get("explanation"))
states = [s for p in load("pods.json")["items"] for s in p["status"].get("containerStatuses", [])]
check("no agent restarted by itself", len(states) == len(linux) and not any(s["restartCount"] for s in states), [s["restartCount"] for s in states])
print("FAILED" if failed else "passed")
sys.exit(bool(failed))
