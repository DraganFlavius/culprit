#!/usr/bin/env python3
"""Hours on a restless machine: does the agent grow?

    sudo e2e/soak/run.py AGENT MINUTES

Jobs that all have another name and another program, a proxy that talks to one new
public address after the other, short connections, and a collector that is down all the
time. Windows last 5 seconds instead of 60, so an hour here holds the windows of half a
day. Needs gcc, systemd and root. Nothing leaves the machine."""
import atexit
import csv
import itertools
import json
import pathlib
import shutil
import socket
import statistics
import subprocess
import sys
import threading
import time

agent, minutes = pathlib.Path(sys.argv[1]).resolve(), float(sys.argv[2])
root = pathlib.Path(__file__).resolve().parents[2]
out, jobs = root / "target/soak", pathlib.Path("/run/culprit-soak")
shutil.rmtree(out, ignore_errors=True)
shutil.rmtree(jobs, ignore_errors=True)
out.mkdir(parents=True)
jobs.mkdir()
loads = out / "loads"
subprocess.run(["gcc", "-O2", "-g", "-static", "-o", loads, root / "e2e/workloads/loads.c", "-lm"], check=True)
sheet = (root / "config/prices.example.toml").read_text().split("[agent]")[0].replace("# memory_usd", "memory_usd", 1)
(out / "prices.toml").write_text(sheet + """
[agent]
window_seconds = 5
learn_windows = 3
confirm_windows = 2
[otlp]
url = "http://127.0.0.1:9"   # nobody is there
spool_mib = 4
""")

running, stop = [], threading.Event()


def start(*command, **more):
    p = subprocess.Popen([str(c) for c in command], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **more)
    running.append(p)
    return p


@atexit.register
def end():
    stop.set()
    for p in running:
        p.kill()
    subprocess.run("ip route del local 198.18.0.0/15 dev lo", shell=True, stderr=subprocess.DEVNULL)
    shutil.rmtree(jobs, ignore_errors=True)


# Public addresses as far as the agent knows, and they end on this machine.
subprocess.run("ip route replace local 198.18.0.0/15 dev lo", shell=True, check=True)
forever = str(int(minutes * 60 + 600))
for role in (["sink"], ["resizer", forever], ["server"], ["clients", forever]):
    start(loads, *role)
time.sleep(1)
start(loads, "reports", forever, "127.0.0.1")
tried = done = 0


def proxy():
    global tried
    for n in itertools.count():
        if stop.wait(0.01):
            return
        s = socket.socket()
        s.settimeout(0.2)
        s.connect_ex((f"198.{18 + (n >> 16) % 2}.{n >> 8 & 255}.{n & 255}", 20000 + n % 7))
        s.close()
        tried += 1


def job(n):
    global done
    program = jobs / f"build-{n}"
    shutil.copy(loads, program)  # another file each time, so another program
    subprocess.run(["systemd-run", "-q", "--scope", f"--unit=job-{n}", program, "resizer", "0.6"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    program.unlink()
    done += 1


def factory():
    for n in itertools.count():
        if stop.wait(0.5):
            return
        threading.Thread(target=job, args=(n,), daemon=True).start()


log = open(out / "agent.log", "w")
state = out / "state"
daemon = subprocess.Popen([agent, "daemon", "--prices", out / "prices.toml", "--state", state], stdout=log, stderr=log)
running.append(daemon)
for work in (proxy, factory):
    threading.Thread(target=work, daemon=True).start()


def field(pid, name):
    for line in open(f"/proc/{pid}/status"):
        if line.startswith(name + ":"):
            return int(line.split()[1])


def children(pid):
    return [int(c) for c in pathlib.Path(f"/proc/{pid}/task/{pid}/children").read_text().split()]


rows, begin, step = [], time.time(), max(10, minutes)
with open(out / "samples.csv", "w", newline="") as f:
    table = csv.writer(f)
    table.writerow(["minute", "agent_mib", "helper_mib", "open_files", "threads", "state_mib", "workloads", "overhead_percent", "jobs", "addresses"])
    while time.time() - begin < minutes * 60:
        time.sleep(step)
        if daemon.poll() is not None:
            sys.exit(f"the agent ended with {daemon.returncode}:\n" + (out / "agent.log").read_text()[-3000:])
        helper = children(daemon.pid)
        size = sum(p.stat().st_size for p in state.rglob("*") if p.is_file())
        baseline, report = state / "baseline.json", state / "report.json"
        overhead = json.loads(report.read_text())["quality"]["overhead"] if report.exists() else {}
        row = [round((time.time() - begin) / 60, 1), field(daemon.pid, "VmRSS") / 1024, sum(field(h, "VmRSS") for h in helper) / 1024,
               len(list(pathlib.Path(f"/proc/{daemon.pid}/fd").iterdir())), field(daemon.pid, "Threads"), size / 2**20,
               len(json.loads(baseline.read_text())["workloads"]) if baseline.exists() else 0,
               overhead.get("probes_percent", 0) + overhead.get("daemon_percent", 0), done, tried]
        rows.append(row)
        table.writerow([round(v, 2) for v in row])
        f.flush()

lost = json.loads((state / "report.json").read_text())["quality"]["lost"]
print("minute agent helper files threads state workloads overhead jobs addresses")
for row in rows[:: max(1, len(rows) // 20)]:
    print(" ".join(f"{v:.1f}" for v in row))
# The first half fills what has a limit. After that nothing may grow.
half = rows[len(rows) // 2:]
third = len(half) // 3
failed = 0
for i, name, allowed in ((1, "memory of the agent, MiB", 6), (2, "memory of its helper, MiB", 6), (3, "open files", 20), (4, "threads", 1), (5, "state on disk, MiB", 2)):
    before, after = (statistics.median(r[i] for r in part) for part in (half[:third], half[-third:]))
    ok = after - before <= allowed
    failed += not ok
    print("ok  " if ok else "FAIL", f"{name}: {before:.1f} after half the time, {after:.1f} at the end")
peak = field(daemon.pid, "VmHWM") / 1024
print("ok  " if peak < 200 else "FAIL", f"peak {peak:.0f} MiB with {done} jobs and {tried} addresses")
failed += peak >= 200
daemon.terminate()
code = daemon.wait(30)
print("ok  " if code == 0 else "FAIL", f"it ends when told to: {code}; lost in the last window: {lost or 'nothing'}")
print("FAILED" if failed or code else "passed")
sys.exit(bool(failed or code))
