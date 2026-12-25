#!/usr/bin/env python3
"""Runs every query of deploy/grafana/culprit.json against a Prometheus: each panel must
show something.   queries.py http://localhost:9090 [title that may be empty ...]"""
import json
import pathlib
import sys
import urllib.parse
import urllib.request

server, may_be_empty = sys.argv[1], sys.argv[2:]
dashboard = json.loads((pathlib.Path(__file__).resolve().parents[2] / "deploy/grafana/culprit.json").read_text())
failed = 0
for p in dashboard["panels"]:
    for t in p.get("targets", []):
        q = t["expr"].replace("$cluster", ".*").replace("$namespace", ".*").replace("$window", "15m")
        assert "$" not in q, q
        with urllib.request.urlopen(f"{server}/api/v1/query?" + urllib.parse.urlencode({"query": q})) as r:
            found = json.load(r)["data"]["result"]
        seen = ", ".join(f"{'/'.join(m['metric'].values()) or 'value'} {float(m['value'][1]):.4g}" for m in found[:3])
        ok = bool(found) or p["title"] in may_be_empty
        failed += not ok
        print("ok  " if ok else "FAIL", f"{p['title']}: {len(found)} [{seen}]")
sys.exit(bool(failed))
