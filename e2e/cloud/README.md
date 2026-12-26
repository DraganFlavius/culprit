# On a managed cluster

[`e2e/cluster/run.sh`](../cluster/run.sh) tests culprit on any cluster that `kubectl` points to: it installs the chart, plays an incident on two nodes, upgrades and removes everything again. It asks for `kubectl`, `helm` and `python3`, not for access to a node. CI runs it on two nodes in two zones for every change.

## Amazon EKS

The workflow [`EKS`](../../.github/workflows/eks.yml) creates a cluster, runs the test and deletes the cluster. The cluster has an x86 node with Amazon Linux 2023, one with Bottlerocket and SELinux, and in another zone an ARM node at the spot price.

**Prepare the account once.** Best is an account that is used for nothing else. If you open one for this, choose [*Sign up for AWS (advanced)*](https://docs.aws.amazon.com/accounts/latest/reference/getting-started.html) and the paid plan. The simpler sign-up picks a region by itself and does not offer every service.

1. In the AWS console choose the region Frankfurt (`eu-central-1`), then CloudFormation → *Create stack* → *Upload a template file*: [`aws-account.yaml`](aws-account.yaml).
2. Stack name: `culprit-test`. Enter your address for the budget alarm. Confirm that the stack may create IAM roles.
3. When it is done, copy the output `TestRole`.
4. In the repository: *Settings* → *Secrets and variables* → *Actions* → *Variables* → *New repository variable*, `AWS_TEST_ROLE` with that value. It is a name, not a secret.
5. *Settings* → *Environments* → *New environment* `aws`, and under *Deployment branches and tags* allow `main` only. AWS trusts this environment, and this step says who gets into it.

**Run it:** *Actions* → *EKS* → *Run workflow*. It takes 40 to 50 minutes.

**What it costs.** $0.10 an hour for the control plane and about $0.35 for three nodes and their addresses, so well below one dollar for a run. While no test runs the stack costs nothing. AWS sends a mail when half of the monthly limit (10 dollars) is spent. The nodes need 4 vCPUs on demand and 2 at the spot price; a new account may use 5 of each. A new account gets credits that pay for hundreds of runs, if it is on the paid plan: the free plan does not offer every service.

**What GitHub may do in the account.** There is no key to steal: AWS trusts the token of a run of this repository in the environment `aws`, which only `main` can use. The role manages EKS clusters whose name begins with `culprit-test`, and nothing else. It cannot start machines, change the network or touch IAM.

**If something is left behind:** the last job of the workflow fails and says so. `e2e/cloud/eks.sh down` in the AWS CloudShell deletes it.

## GKE, AKS and others

Create a cluster with two nodes in two zones, build the images where the cluster can pull them, then:

```sh
docker build -t REGISTRY/shop:1 e2e/workloads && docker push REGISTRY/shop:1
deploy/price-sheet.py > prices.toml     # fill in what it could not find
SHOP_IMAGE=REGISTRY/shop:1 PRICES=prices.toml CHART="oci://ghcr.io/draganflavius/charts/culprit --version X.Y.Z" e2e/cluster/run.sh
```

GKE Autopilot does not admit agents that look at the whole node, and is not supported.
