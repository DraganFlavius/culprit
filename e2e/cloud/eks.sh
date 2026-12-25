#!/bin/bash
# The EKS test: a cluster that lives for less than an hour, with the three kinds of
# nodes that real ones have. README.md says how to prepare the account.
#
#   eks.sh up      creates cluster and nodes, writes target/eks/kubeconfig
#   eks.sh test    makes a price sheet with deploy/price-sheet.py and runs e2e/cluster/run.sh
#   eks.sh down    deletes every cluster named culprit-test*, and fails if one is left
#   eks.sh login   in GitHub Actions: exchanges the token of this run for AWS credentials
#
# Needs the AWS CLI and, for test, kubectl, helm and python3.
set -euo pipefail
cd "$(dirname "$0")/../.."
export AWS_REGION=${AWS_REGION:-eu-central-1} AWS_PAGER=""
name=culprit-test-${GITHUB_RUN_ID:-manual}
out=$PWD/target/eks
export KUBECONFIG=$out/kubeconfig
mkdir -p "$out"
say() { echo "[${SECONDS}s] $*"; }
prepared() { # what the stack of aws-account.yaml made
  aws cloudformation describe-stacks --stack-name "${STACK:-culprit-test}" --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text; }
clusters() { aws eks list-clusters --query "clusters[?starts_with(@, 'culprit-test')]" --output text; }
groups() { aws eks list-nodegroups --cluster-name "$1" --query nodegroups --output text; }

case ${1:-} in
login)
  token=$(curl -fsS --retry 3 -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=sts.amazonaws.com" |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["value"])')
  aws sts assume-role-with-web-identity --role-arn "${AWS_TEST_ROLE:?set the repository variable AWS_TEST_ROLE}" --role-session-name "culprit-${GITHUB_RUN_ID}" \
    --web-identity-token "$token" --duration-seconds 7200 --query Credentials --output json |
    python3 -c '
import json, sys
c = json.load(sys.stdin)
for secret in (c["SecretAccessKey"], c["SessionToken"]):
    print(f"::add-mask::{secret}", file=sys.stderr)
for key, name in (("AccessKeyId", "AWS_ACCESS_KEY_ID"), ("SecretAccessKey", "AWS_SECRET_ACCESS_KEY"), ("SessionToken", "AWS_SESSION_TOKEN")):
    print(f"{name}={c[key]}")' >> "$GITHUB_ENV"
  ;;
up)
  a=$(prepared SubnetA) b=$(prepared SubnetB) nodes=$(prepared NodeRole)
  aws eks create-cluster --name "$name" --role-arn "$(prepared ClusterRole)" ${VERSION:+--kubernetes-version "$VERSION"} \
    --resources-vpc-config "subnetIds=$a,$b,endpointPublicAccess=true,endpointPrivateAccess=true" \
    --access-config authenticationMode=API,bootstrapClusterCreatorAdminPermissions=true --upgrade-policy supportType=STANDARD \
    --tags culprit-test=yes --query cluster.version --output text
  aws eks wait cluster-active --name "$name"
  say "control plane"
  group() { # name subnet image capacity instance types...
    aws eks create-nodegroup --cluster-name "$name" --nodegroup-name "$1" --subnets "$2" --ami-type "$3" --capacity-type "$4" --node-role "$nodes" \
      --scaling-config minSize=1,maxSize=1,desiredSize=1 --disk-size 20 --tags culprit-test=yes --instance-types "${@:5}" --query nodegroup.status --output text; }
  group general "$a" AL2023_x86_64_STANDARD ON_DEMAND m7i-flex.large m7i.large
  group bottlerocket "$a" BOTTLEROCKET_x86_64 ON_DEMAND m7i-flex.large m7i.large
  group spot-arm "$b" AL2023_ARM_64_STANDARD SPOT m7g.large m6g.large c7g.large r7g.large t4g.large
  for g in general bottlerocket spot-arm; do aws eks wait nodegroup-active --cluster-name "$name" --nodegroup-name $g; done
  aws eks update-kubeconfig --name "$name" --kubeconfig "$KUBECONFIG" >/dev/null
  kubectl get nodes -L node.kubernetes.io/instance-type,topology.kubernetes.io/zone,eks.amazonaws.com/capacityType -o wide
  say "nodes"
  ;;
test)
  deploy/price-sheet.py --cluster "$name" > "$out/prices.toml"
  cat "$out/prices.toml"
  PRICES=$out/prices.toml e2e/cluster/run.sh
  ;;
down)
  for c in $(clusters); do for g in $(groups "$c"); do aws eks delete-nodegroup --cluster-name "$c" --nodegroup-name "$g" --query nodegroup.status --output text || true; done; done
  for c in $(clusters); do
    for g in $(groups "$c"); do aws eks wait nodegroup-deleted --cluster-name "$c" --nodegroup-name "$g"; done
    aws eks delete-cluster --name "$c" --query cluster.status --output text
    aws eks wait cluster-deleted --name "$c"
    say "$c is gone"
  done
  left=$(clusters)
  [ -z "$left" ] || { echo "still there, and costing money: $left"; exit 1; }
  ;;
*) sed -n '2,12s/^# \{0,1\}//p' "$0"; exit 64 ;;
esac
