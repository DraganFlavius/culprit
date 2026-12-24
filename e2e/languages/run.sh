#!/bin/bash
# Real programs in the official images of each language, watched by the real
# agent on this machine's kernel. Every program does the same three things with
# known shares; check.py compares them with the report.
# Needs Docker, root through sudo, and target/release/culprit.
set -euo pipefail
cd "$(dirname "$0")/../.."
here=$PWD/e2e/languages
out=$PWD/target/languages
rm -rf "$out"
mkdir -p "$out"
cc -O2 -pthread -o "$out/loads" e2e/workloads/loads.c -lm

# What a user must set, and nothing more: see "Languages" in the README. Java
# needs none of this, as java-21-bare shows; it makes inlined loops exact.
java="-XX:+UnlockDiagnosticVMOptions -XX:+DebugNonSafepoints"
node="--perf-basic-prof"

: "${ONLY:=.}"
programs=$(grep -E "$ONLY" <<'LIST'
go-1.18      golang:1.18
go-1.21      golang:1.21
go-1.24      golang:1.24
go-1.27      golang:1.27
java-8       eclipse-temurin:8
java-11      eclipse-temurin:11
java-17      eclipse-temurin:17
java-21      eclipse-temurin:21
java-25      eclipse-temurin:25
java-21-musl eclipse-temurin:21-alpine
java-21-bare eclipse-temurin:21
cpp-12       gcc:12
cpp-hostile  gcc:12
rust         rust:1-slim-bookworm
node-20      node:20-slim
node-22      node:22-slim
node-24      node:24-slim
python-3.12  python:3.12-slim
python-3.13  python:3.13-slim
python-3.14  python:3.14-slim
dotnet-8     mcr.microsoft.com/dotnet/sdk:8.0
dotnet-10    mcr.microsoft.com/dotnet/sdk:10.0
LIST
)

cleanup() {
  [ -z "${sink:-}" ] || kill "$sink" 2>/dev/null || true
  docker ps -aq --filter label=culprit-languages | xargs -r docker rm -f >/dev/null
}
trap cleanup EXIT
"$out/loads" sink &
sink=$!
peer=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}'):9000
subnet=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Subnet}}')
cat > "$out/prices.toml" <<TOML
[node]
label = "test machine"
hourly_usd = 0.2
[internet]
tx_usd_per_gb = 0.09
rx_usd_per_gb = 0.0
[[class]]
name = "bridge"
cidrs = ["$subnet"]
tx_usd_per_gb = 0.01
rx_usd_per_gb = 0.0
[agent]
budget_percent = 100.0
TOML

start() { # name image; the program is built inside the image, then runs there
  local name=$1 image=$2 env=() build run
  case $name in
    go-1.24) build="go build -o /tmp/shop /src/shop.go" run="/tmp/shop $peer" ;;
    go-*) build="go build -ldflags='-s -w' -o /tmp/shop /src/shop.go" run="/tmp/shop $peer" ;;
    java-21-bare) build="javac -d /tmp /src/Shop.java" run="java -cp /tmp Shop $peer" ;;
    java-*)
      env=(-e "JAVA_TOOL_OPTIONS=$java")
      build="javac -d /tmp /src/Shop.java" run="java -cp /tmp Shop $peer" ;;
    # Debug information made to end whoever unpacks it. Its functions still count.
    cpp-hostile)
      build="g++ -O2 -g -gz=zlib -pthread -o /tmp/shop /src/shop.cpp && perl /src/bomb.pl /tmp/shop"
      run="/tmp/shop $peer" ;;
    cpp-*) build="g++ -O2 -fomit-frame-pointer -pthread -o /tmp/shop /src/shop.cpp" run="/tmp/shop $peer" ;;
    rust*) build="rustc -O -C force-frame-pointers=no -o /tmp/shop /src/shop.rs" run="/tmp/shop $peer" ;;
    node-*) env=(-e "NODE_OPTIONS=$node") build=true run="node /src/shop.js $peer" ;;
    python-*) env=(-e PYTHONPERFSUPPORT=1) build=true run="python /src/shop.py $peer" ;;
    dotnet-*)
      env=(-e DOTNET_PerfMapEnabled=3 -e DOTNET_CLI_TELEMETRY_OPTOUT=1)
      build="mkdir /tmp/app && cp /src/Shop.cs /tmp/app && cd /tmp/app &&
        printf '%s' '<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><OutputType>Exe</OutputType><AssemblyName>Shop</AssemblyName><TargetFramework>net${name#dotnet-}.0</TargetFramework></PropertyGroup></Project>' > Shop.csproj &&
        DOTNET_PerfMapEnabled=0 dotnet publish -v q -c Release -o out"
      run="dotnet /tmp/app/out/Shop.dll $peer" ;;
  esac
  docker run -d --label culprit-languages -v "$here:/src:ro" -e GOCACHE=/tmp/go "${env[@]}" \
    --cpus 1 --name "$name" "$image" sh -c "$build && touch /tmp/ready && exec $run" >/dev/null
}

while read -r name image; do
  docker pull -q "$image" >/dev/null || { sleep 20; docker pull -q "$image" >/dev/null; }
done <<<"$programs"

# A few at a time: the machine has few cores, and shares need room to show.
while mapfile -t batch < <(head -n 3 <<<"$programs"); [ -n "${batch[0]}" ]; do
  programs=$(tail -n +4 <<<"$programs")
  names=()
  for line in "${batch[@]}"; do
    read -r name image <<<"$line"
    names+=("$name")
    start "$name" "$image"
  done
  for name in "${names[@]}"; do
    for _ in $(seq 180); do
      docker exec "$name" test -e /tmp/ready 2>/dev/null && break
      [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ] || break
      sleep 1
    done
    docker exec "$name" test -e /tmp/ready || { docker logs "$name"; exit 1; }
    echo "$name $(docker inspect -f '{{.Id}}' "$name")" >> "$out/containers"
  done
  sleep 25 # rarely called methods are compiled late
  sudo target/release/culprit report --prices "$out/prices.toml" --seconds 15 --out "$out/${names[0]}" 2>&1 >/dev/null | tee -a "$out/agent.log"
  for name in "${names[@]}"; do
    docker logs "$name" > "$out/$name.log" 2>&1
    docker rm -f "$name" >/dev/null
  done
done
python3 "$here/check.py" "$out"
