#!/usr/bin/env python3
"""Writes a price sheet for a cluster: its kinds of nodes with their list prices, the
subnets of every zone, and what the cloud does not charge for.

    deploy/price-sheet.py > prices.toml          # the current kubectl context
    deploy/price-sheet.py --context prod > prices.toml

Needs kubectl. On AWS also the AWS CLI, allowed to do pricing:GetProducts and
ec2:Describe{Instances,Subnets,SpotPriceHistory}. It only reads. On other clouds the
prices stay open, and the agent refuses the sheet until you fill them in.

List prices are a start, not your bill: put in what you really pay."""
import argparse
import collections
import json
import os
import subprocess
import sys
import time
import urllib.request

TYPE, ZONE, REGION = "node.kubernetes.io/instance-type", "topology.kubernetes.io/zone", "topology.kubernetes.io/region"
# How providers mark a node that they may take away, for a lower price.
SPOT = {
    "karpenter.sh/capacity-type": "spot",
    "eks.amazonaws.com/capacityType": "SPOT",
    "cloud.google.com/gke-spot": "true",
    "cloud.google.com/gke-preemptible": "true",
    "kubernetes.azure.com/scalesetpriority": "spot",
}
IP_RANGES = os.environ.get("IP_RANGES", "https://ip-ranges.amazonaws.com/ip-ranges.json")


def run(*command):
    done = subprocess.run(command, capture_output=True, text=True)
    if done.returncode:
        sys.exit(f"{' '.join(command[:3])} failed:\n{done.stderr.strip()}")
    return json.loads(done.stdout)


def note(text):
    print(text, file=sys.stderr)


class Aws:
    """What the AWS CLI knows about one region."""

    def __init__(self, region):
        self.region, self.machines = region, {}

    def cli(self, *args):
        return run("aws", *args, "--region", self.region, "--output", "json")

    def machine(self, kind):
        """List price per hour and GiB of memory, or None."""
        if kind not in self.machines:
            want = {"instanceType": kind, "regionCode": self.region, "operatingSystem": "Linux", "tenancy": "Shared",
                    "preInstalledSw": "NA", "capacitystatus": "Used"}
            filters = [f"Type=TERM_MATCH,Field={k},Value={v}" for k, v in want.items()]
            # The price list lives in a few regions only and covers all.
            found = run("aws", "pricing", "get-products", "--service-code", "AmazonEC2", "--filters", *filters,
                        "--region", "us-east-1", "--output", "json")["PriceList"]
            self.machines[kind] = None
            for product in map(json.loads, found):
                for term in product["terms"].get("OnDemand", {}).values():
                    usd = [float(d["pricePerUnit"]["USD"]) for d in term["priceDimensions"].values()]
                    gib = float(product["product"]["attributes"]["memory"].split()[0].replace(",", ""))
                    if max(usd) > 0:
                        self.machines[kind] = max(usd), gib
        return self.machines[kind]

    def spot(self, kind, zone):
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        history = self.cli("ec2", "describe-spot-price-history", "--instance-types", kind, "--availability-zone", zone,
                           "--product-descriptions", "Linux/UNIX", "--start-time", now)["SpotPriceHistory"]
        return float(history[0]["SpotPrice"]) if history else None

    def gib_hour(self, kind):
        """AWS does not say what memory costs. Two sizes with the same cores do."""
        family = kind.split(".")[0]
        if family[0] not in "cmr" or not family[1:2].isdigit():
            return None
        lean, wide = self.machine(f"c{family[1:]}.large"), self.machine(f"m{family[1:]}.large")
        if not lean or not wide or wide[0] <= lean[0]:
            return None
        return (wide[0] - lean[0]) / (wide[1] - lean[1])

    def subnets(self, nodes):
        ids = [n["spec"]["providerID"].rsplit("/", 1)[1] for n in nodes[:1]]
        vpc = self.cli("ec2", "describe-instances", "--instance-ids", *ids)["Reservations"][0]["Instances"][0]["VpcId"]
        zones = collections.defaultdict(list)
        for s in self.cli("ec2", "describe-subnets", "--filters", f"Name=vpc-id,Values={vpc}")["Subnets"]:
            v6 = [a["Ipv6CidrBlock"] for a in s.get("Ipv6CidrBlockAssociationSet", [])]
            zones[s["AvailabilityZone"]] += [s["CidrBlock"], *v6]
        return zones

    def free(self):
        """S3 and DynamoDB in the same region cost no traffic, but look like the internet."""
        with urllib.request.urlopen(IP_RANGES, timeout=30) as answer:
            ranges = json.load(answer)
        ours = [p for p in ranges["prefixes"] + ranges["ipv6_prefixes"]
                if p["region"] == self.region and p["service"] in ("S3", "DYNAMODB")]
        return sorted({p.get("ip_prefix") or p["ipv6_prefix"] for p in ours})


def kinds(nodes):
    """(instance type, zone if spot, labels that tell it apart) -> number of nodes."""
    found = collections.Counter()
    for n in nodes:
        labels = n["metadata"]["labels"]
        spot = [(k, v) for k, v in SPOT.items() if labels.get(k) == v][:1]
        zone = [(ZONE, labels[ZONE])] if spot and ZONE in labels else []
        found[tuple([(TYPE, labels.get(TYPE, "unknown")), *spot, *zone])] += 1
    # Spot first: the general entry would fit those nodes too, and the first counts.
    return sorted(found.items(), key=lambda k: (-len(k[0]), k[0]))


def table(items):
    return "{ " + ", ".join(f"{json.dumps(k)} = {json.dumps(v)}" for k, v in items) + " }"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--context", help="kubectl context, the current one by default")
    parser.add_argument("--cluster", default="", help="name to put on exported rows")
    args = parser.parse_args()
    context = ["--context", args.context] if args.context else []
    nodes = run("kubectl", *context, "get", "nodes", "-o", "json")["items"]
    nodes = [n for n in nodes if n["metadata"]["labels"].get("eks.amazonaws.com/compute-type") != "fargate"]
    if not nodes:
        sys.exit("this cluster has no nodes")
    region = nodes[0]["metadata"]["labels"].get(REGION, "")
    aws = Aws(region) if nodes[0]["spec"].get("providerID", "").startswith("aws://") else None

    print(f"# Written by deploy/price-sheet.py on {time.strftime('%Y-%m-%d', time.gmtime())}. These are list prices: replace\n"
          "# them with what you pay after savings plans, reservations and discounts.\n\n[node]")
    if args.cluster:
        print(f"cluster = {json.dumps(args.cluster)}")
    print("# hourly_usd = 0.10   # for nodes of a kind that is not listed below; without it they are refused\n")
    for kind, count in kinds(nodes):
        labels = dict(kind)
        machine = aws and aws.machine(labels[TYPE])
        usd, gib = (machine[0], aws.gib_hour(labels[TYPE])) if machine else (None, None)
        if usd and len(kind) > 1:
            paid = aws.spot(labels[TYPE], labels[ZONE]) if ZONE in labels else None
            gib = gib and paid and gib * paid / usd  # the discount is on the whole machine
            usd = paid
        print(f"[[node.type]]                  # {count} node{'s' * (count > 1)} today\nlabels = {table(kind)}")
        if usd:
            print(f"hourly_usd = {usd:.6g}")
        else:
            note(f"no price found for {labels[TYPE]}: fill it in")
            print("hourly_usd = 0.0   # FILL IN")
        if gib:
            print(f"memory_usd_per_gib_hour = {gib:.4g}   # what the same cores cost with and without more memory")
        print()

    check = "" if aws else "   # CHECK"
    print(f"[internet]\ntx_usd_per_gb = 0.09{check}\nrx_usd_per_gb = 0.0\n")
    zone_price = 0.01 if aws else 0.0
    free = "169.254.0.0/16", "fd00:ec2::/32", "168.63.129.16/32"
    classes = [("same-az", [], 0.0, 0.0), ("cross-az", [], zone_price, zone_price), ("metadata", free, 0.0, 0.0)]
    if aws:
        classes.append(("s3-dynamodb-same-region", aws.free(), 0.0, 0.0))
    for name, cidrs, tx, rx in classes:
        ranges = "".join(f"\n  {json.dumps(c)}," for c in cidrs) + "\n" * bool(cidrs)
        print(f"[[class]]\nname = {json.dumps(name)}\ncidrs = [{ranges}]\ntx_usd_per_gb = {tx}\nrx_usd_per_gb = {rx}\n")
    print('[kubernetes]\nsame_zone_class = "same-az"\ncross_zone_class = "cross-az"')
    if aws:
        print("\n[kubernetes.zone_cidrs]")
        for zone, subnets in sorted(aws.subnets(nodes).items()):
            print(f"{json.dumps(zone)} = {json.dumps(sorted(subnets))}")
    note("Look through the sheet, then: culprit check --prices prices.toml")


if __name__ == "__main__":
    main()
