#!/usr/bin/env python3
"""deploy/price-sheet.py against a kubectl and an aws that answer from here."""
import json
import os
import pathlib
import subprocess
import sys
import tempfile

root = pathlib.Path(__file__).resolve().parents[2]


def node(name, cloud, **labels):
    keys = {"kind": "node.kubernetes.io/instance-type", "zone": "topology.kubernetes.io/zone", "region": "topology.kubernetes.io/region",
            "eks": "eks.amazonaws.com/capacityType", "karpenter": "karpenter.sh/capacity-type", "compute": "eks.amazonaws.com/compute-type"}
    return {"metadata": {"name": name, "labels": {keys[k]: v for k, v in labels.items()}}, "spec": {"providerID": f"{cloud}/{name}"}}


def product(usd, gib):
    return json.dumps({"product": {"attributes": {"memory": f"{gib} GiB"}},
                       "terms": {"OnDemand": {"t": {"priceDimensions": {"d": {"pricePerUnit": {"USD": str(usd)}}}}}}})


eu = {"region": "eu-central-1"}
AWS = [
    node("i-1", "aws:///eu-central-1a", kind="m7i.large", zone="eu-central-1a", eks="ON_DEMAND", **eu),
    node("i-2", "aws:///eu-central-1b", kind="m7i.large", zone="eu-central-1b", eks="SPOT", **eu),
    node("i-3", "aws:///eu-central-1b", kind="m7i.large", zone="eu-central-1b", karpenter="on-demand", **eu),
    node("i-4", "aws:///eu-central-1a", kind="t3.large", zone="eu-central-1a", **eu),
    node("fargate-1", "aws:///eu-central-1a", kind="", zone="eu-central-1a", compute="fargate", **eu),
]
MACHINES = {"m7i.large": (0.12, 8), "c7i.large": (0.10, 4), "t3.large": (0.096, 8)}
GKE = [node("n-1", "gce://p/z", kind="e2-standard-4", zone="europe-west1-b", region="europe-west1")]


def fake(nodes):
    """Stands in for kubectl and aws."""
    args = sys.argv[2:]
    if args[0] == "kubectl":
        return {"items": nodes}
    if args[1] == "pricing":
        kind = next(a for a in args if "Field=instanceType" in a).split("Value=")[1]
        return {"PriceList": [product(0, 1), product(*MACHINES[kind])]}
    if args[2] == "describe-spot-price-history":
        return {"SpotPriceHistory": [{"SpotPrice": "0.048"}]}
    if args[2] == "describe-instances":
        return {"Reservations": [{"Instances": [{"VpcId": "vpc-1"}]}]}
    if args[2] == "describe-subnets":
        assert "Name=vpc-id,Values=vpc-1" in args, args
        return {"Subnets": [
            {"AvailabilityZone": "eu-central-1a", "CidrBlock": "10.0.0.0/19"},
            {"AvailabilityZone": "eu-central-1b", "CidrBlock": "10.0.32.0/19", "Ipv6CidrBlockAssociationSet": [{"Ipv6CidrBlock": "2a05:d014::/64"}]}]}
    raise SystemExit(f"unexpected: {args}")


def sheet(cloud):
    with tempfile.TemporaryDirectory() as t:
        for tool in ("kubectl", "aws"):
            p = pathlib.Path(t, tool)
            p.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{__file__}" {cloud} {tool} "$@"\n')
            p.chmod(0o755)
        s3 = pathlib.Path(t, "ranges.json")
        ip = lambda net, region, service: {"ip_prefix": net, "region": region, "service": service}
        s3.write_text(json.dumps({"ipv6_prefixes": [], "prefixes": [ip("3.5.136.0/22", "eu-central-1", "S3"),
                      ip("52.219.0.0/20", "us-west-1", "S3"), ip("18.192.0.0/15", "eu-central-1", "EC2")]}))
        env = {**os.environ, "PATH": f"{t}:{os.environ['PATH']}", "IP_RANGES": s3.as_uri()}
        done = subprocess.run([root / "deploy/price-sheet.py"], env=env, capture_output=True, text=True, check=True)
        out = pathlib.Path(t, "prices.toml")
        out.write_text(done.stdout)
        check = subprocess.run([os.environ["CULPRIT"], "check", "--prices", out], capture_output=True, text=True)
        return done.stdout, check


if len(sys.argv) > 1:
    print(json.dumps(fake({"aws": AWS, "gke": GKE}[sys.argv[1]])))
    sys.exit()
text, check = sheet("aws")
print(check.stdout or check.stderr)
want = [
    "$0.048 an hour, of it $0.002 per GiB of memory: nodes with eks.amazonaws.com/capacityType=SPOT and node.kubernetes.io/instance-type=m7i.large and topology.kubernetes.io/zone=eu-central-1b",
    "$0.12 an hour, of it $0.005 per GiB of memory: nodes with node.kubernetes.io/instance-type=m7i.large",
    "$0.096 an hour: nodes with node.kubernetes.io/instance-type=t3.large",
    "any other node is refused",
    "$0 out, $0 in per GB: s3-dynamodb-same-region, 1 ranges",
    "zone eu-central-1b: 10.0.32.0/19, 2a05:d014::/64",
]
missing = [w for w in want if w not in check.stdout.splitlines()]
assert not missing and check.returncode == 0, missing
assert check.stdout.index("SPOT") < check.stdout.index("$0.12 "), "the first that fits counts"
text, check = sheet("gke")
assert "FILL IN" in text and check.returncode == 1 and "hourly_usd" in check.stderr, "an open price must be refused"
print("passed")
