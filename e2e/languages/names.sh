#!/bin/bash
# Compares names read by culprit with those the language itself reports: for all
# functions of a Go binary, and for every place a JVM's compiler described.
# Uses `go` from PATH and each JDK in JDKS, or in the JAVA_HOME_* variables of
# GitHub's runners. Needs root through sudo to read the JVM's memory.
set -euo pipefail
cd "$(dirname "$0")/../.."
here=$PWD/e2e/languages
out=$PWD/target/names
rm -rf "$out"
mkdir -p "$out"
cargo test --locked --no-run --message-format=json 2>/dev/null |
  python3 -c 'import json, sys
for l in sys.stdin:
    m = json.loads(l)
    if m.get("executable") and m["target"]["name"] == "culprit": print(m["executable"])' > "$out/test"
test=$(tail -1 "$out/test")
unset JAVA_TOOL_OPTIONS _JAVA_OPTIONS

if command -v go >/dev/null; then
  go version
  export GOFLAGS=-mod=mod
  go build -o "$out/full" "$here/shop.go"
  go build -ldflags="-s -w" -o "$out/stripped" "$here/shop.go"
  python3 "$here/go-list.py" "$out/full" "$out/stripped" "$out/full" > "$out/go.list"
  CULPRIT_GO_LIST=$out/go.list "$test" --ignored --nocapture agrees_with_the_go_tools
fi

: "${JDKS:=$(env | sed -n 's/^JAVA_HOME_[0-9]*_.*=//p' | sort -Vu)}"
failed=
for jdk in $JDKS; do
  "$jdk/bin/java" -version 2>&1 | head -1
  cc -shared -fPIC -I"$jdk/include" -I"$jdk/include/linux" -o "$out/list.so" "$here/java-list.c"
  "$jdk/bin/javac" -d "$out" "$here/Shop.java"
  # Compile everything on first use: thousands of methods instead of dozens.
  "$jdk/bin/java" -Xcomp -agentpath:"$out/list.so=$out/java.txt" -cp "$out" Shop &
  java=$!
  sleep 20
  python3 "$here/java-list.py" "$out/java.txt" > "$out/java.list"
  sudo CULPRIT_JAVA_PID=$java CULPRIT_JAVA_LIST="$out/java.list" "$test" --ignored --nocapture agrees_with_the_jvm ||
    { failed="$failed $jdk"; readelf -dlW "$(find "$jdk/" -name libjvm.so | head -1)" | head -60; }
  kill $java
  wait $java || true
done
[ -z "$failed" ] || { echo "FAILED:$failed"; exit 1; }
