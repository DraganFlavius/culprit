#!/usr/bin/env python3
"""Nodes and pods that exist only in the API, as large as real ones, in three zones."""
import concurrent.futures
import http.client
import json
import os
import threading

NODES, PODS = int(os.environ["NODES"]), int(os.environ["PODS"])
local = threading.local()


def send(method, path, body):
    if not hasattr(local, "api"):
        local.api = http.client.HTTPConnection("127.0.0.1", 8901, timeout=60)
    kind = "application/merge-patch+json" if method == "PATCH" else "application/json"
    local.api.request(method, path, json.dumps(body), {"Content-Type": kind})
    answer = local.api.getresponse()
    text = answer.read()
    assert answer.status < 300, (answer.status, text[:300])


def node(i):
    images = [{"names": [f"registry.example.com/team-{k}/service-{k}@sha256:{'ab' * 32}", f"registry.example.com/team-{k}/service-{k}:1.{i % 9}.{k}"],
               "sizeBytes": 123456789} for k in range(50)]
    conditions = [{"type": "Ready", "status": "True", "reason": "KubeletReady", "message": "kubelet is posting ready status"}]
    send("POST", "/api/v1/nodes", {
        "apiVersion": "v1", "kind": "Node",
        "metadata": {"name": f"ip-{i}", "labels": {"kubernetes.io/os": "linux", "topology.kubernetes.io/zone": f"eu-1{'abc'[i % 3]}",
                     "topology.kubernetes.io/region": "eu-1", "node.kubernetes.io/instance-type": "m7i.2xlarge", **{f"example.com/label-{k}": "x" * 20 for k in range(20)}},
                     "annotations": {"example.com/network": "x" * 2000}},
        "status": {"addresses": [{"type": "InternalIP", "address": f"10.{100 + i // 65000}.{i // 250 % 250}.{i % 250}"}, {"type": "Hostname", "address": f"ip-{i}"}],
                   "images": images, "conditions": conditions, "capacity": {"cpu": "8"}}})


def pod(i):
    meta = {"name": f"web-{i}", "namespace": "default", "labels": {"app": "web"}, "annotations": {"example.com/config": "x" * 1000}}
    path = "/api/v1/namespaces/default/pods"
    send("POST", path, {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": {
        "nodeName": f"ip-{i % NODES}", "tolerations": [{"operator": "Exists"}], "automountServiceAccountToken": False, "containers": [{"name": "web", "image": "web:1"}]}})
    ip = f"10.{200 + i // 62500}.{i // 250 % 250}.{i % 250}"
    send("PATCH", f"{path}/web-{i}/status", {"status": {"phase": "Running", "podIP": ip, "podIPs": [{"ip": ip}]}})


with concurrent.futures.ThreadPoolExecutor(32) as pool:
    list(pool.map(node, range(NODES)))
    list(pool.map(pod, range(PODS)))
