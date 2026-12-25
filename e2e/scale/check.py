#!/usr/bin/env python3
import json
import os
import pathlib
import sys

out = pathlib.Path(sys.argv[1])
r, pods = json.loads((out / "report.json").read_text()), json.loads((out / "pods.json").read_text())["items"]
peak = int((out / "peak").read_text()) / 2**20
failed = 0


def check(name, ok, seen=""):
    global failed
    failed += not ok
    print("ok  " if ok else "FAIL", name, f" [{seen}]" if seen != "" else "")


q = r["quality"]
check("it knows every node", f"{int(os.environ['NODES']) + 1} nodes" in q["kubernetes"], q["kubernetes"])
sent = {t["class"]: t["tx_bytes"] for w in r["workloads"] if w["name"] == "default/talker/talker" for t in w["traffic"]}
check("a pod far away is in the other zone", bool(sent) and sent.get("cross-az", 0) > 0.98 * sum(sent.values()), sent)
check("the price is that of its label", abs(r["node_usd_month"] - 0.2 * 730) < 0.01, r["node_usd_month"])
check("memory stays far below the limit of 384 MiB", peak < 200, f"peak {peak:.0f} MiB")
used = q["overhead"]["probes_percent"] + q["overhead"]["daemon_percent"]
check("the agent stays below its budget", used < 1, f"{used:.2f}%")
states = [s for p in pods for s in p["status"].get("containerStatuses", [])]
check("it did not restart", len(states) == 1 and states[0]["restartCount"] == 0)
print("FAILED" if failed else "passed")
sys.exit(bool(failed))
