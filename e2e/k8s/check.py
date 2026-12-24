#!/usr/bin/env python3
"""Checks what the DaemonSet reported against the cluster's own objects."""
import json, pathlib, sys

log, out = open(sys.argv[1], errors="replace").read(), pathlib.Path(sys.argv[2])
failed = 0


def check(name, ok, detail=""):
    global failed
    failed += not ok
    print(("ok    " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail else ""))


healthy, incident = (json.loads((out / f"{n}.json").read_text()) for n in ("healthy", "incident"))
events = [json.loads(l) for l in (out / "agent.log").read_text().splitlines() if l.startswith("{")]
pods = {f"{p['metadata']['namespace']}/{p['metadata']['name']}" for p in json.loads((out / "pods.json").read_text())["items"]}
H = {w["name"]: w for w in healthy["workloads"]}
I = {w["name"]: w for w in incident["workloads"]}

for w in ("shop/reports/worker", "shop/sessions/worker", "shop/checkout/api", "shop/cache/cache"):
    check(f"{w}: named after its Deployment", w in H, ", ".join(sorted(H)) if w not in H else "")
check("pod names match the API", set().union(*(w["pods"] for n, w in I.items() if n.startswith("shop/"))) <= pods)
check("two checkout replicas are one workload", len(H["shop/checkout/api"]["pods"]) == 2, str(H["shop/checkout/api"]["pods"]))

nat = (out / "nat.txt").read_text()
check("kube-proxy translates the Service", "10.244.9.10:9000" in nat and "10.96.0.50" in nat)
for name, cls, peer in (("shop/reports/worker", "cross-az", "10.244.9.10:9000"), ("shop/sessions/worker", "same-az", "10.244.0.")):
    t = [t for t in H[name]["traffic"] if t["tx_bytes"] > 1 << 20]
    check(f"{name}: ClusterIP billed as {cls}", [x["class"] for x in t] == [cls], str([(x["class"], x["top_peer"]) for x in t]))
    check(f"{name}: real pod behind the Service shown", bool(t) and (t[0]["top_peer"] or "").startswith(peer), t[0]["top_peer"] if t else "")
q = incident["quality"]
held = sum(w["memory_gib"] for w in incident["workloads"]) + incident["idle_memory_gib"] + incident["agent_memory_gib"] + incident["small_memory_gib"]
check("memory of all pods and what is left are the node", H["shop/checkout/api"]["memory_gib"] > 0 and abs(held / incident["memory_gib"] - 1) < 0.01, f"{held:.3f} of {incident['memory_gib']:.3f} GiB")
check("zones learned from node objects", "zone eu-1a" in q["kubernetes"], q["kubernetes"])
t = [t for t in I["shop/audit/worker"]["traffic"] if t["tx_bytes"] > 1 << 20]
check("a node that joined later is placed without a restart", [x["class"] for x in t] == ["cross-az"], str([(x["class"], x["top_peer"]) for x in t]))
check("rows carry the node's zone", incident["zone"] == "eu-1a", incident["zone"])
check("address translation active", q["nat"].startswith("active"), q["nat"])
check("no data lost", not {k for k in q["lost"] if k != "stack_records"}, str(q["lost"]))

check("attacker inside a pod is found", I["shop/web/web"]["verdict"] == "suspicious_process", I["shop/web/web"]["explanation"])
c = I["shop/checkout/api"]
check("bad release is a code regression, across the rollout", c["verdict"] == "code_regression" and "verify_token" in c["explanation"], c["explanation"])
for w in ("shop/reports/worker", "shop/sessions/worker", "shop/cache/cache"):
    check(f"{w}: no false alarm", I[w]["verdict"] == "normal" and not [e for e in events if e["workload"] == w], I[w]["explanation"])
extra = [e for e in events if (e["workload"], e["to"]) not in (("shop/web/web", "suspicious_process"), ("shop/checkout/api", "code_regression"))]
check("nothing else in the cluster was accused", not extra, str([(e["workload"], e["to"], e["explanation"]) for e in extra]))

caps = {l.split()[0]: l for l in (out / "caps").read_text().splitlines()}
held = {who: int(l.split("CapEff:")[1].split()[0], 16) for who, l in caps.items()}
check("runs without CAP_SYS_ADMIN", "daemon" in held and not held["daemon"] >> 21 & 1, f"{held['daemon']:#x}")
check("the process that reads other people's files has no capability", held.get("read-symbols") == 0 and "Seccomp: 2" in " ".join(caps["read-symbols"].split()), caps.get("read-symbols"))
check("agent never restarted", (out / "restarts").read_text() == "0")
o = q["overhead"]
print(f"info  overhead {o['probes_percent']:.2f}% probes + {o['daemon_percent']:.2f}% daemon, level {o['level']}")
print(f"\n{'FAILED: ' + str(failed) if failed else 'all checks passed'}")
sys.exit(bool(failed))
