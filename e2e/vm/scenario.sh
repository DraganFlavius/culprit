#!/bin/sh
# Runs inside the test VM, or through e2e/host/run.sh in a container. Workloads print their own ground truth ("truth ...");
# e2e/vm/check.py compares it with the agent's reports.
for m in nf_defrag_ipv4 nf_defrag_ipv6 libcrc32c nf_conntrack nf_nat x_tables ip_tables iptable_nat xt_nat xt_tcpudp nfnetlink nf_conntrack_netlink; do
  [ -f /m/$m.ko ] && insmod /m/$m.ko
done
IP=/sbin/ip; mkdir -p /run/netns; O=/tmp/out
$IP netns add peer; $IP link add v0 type veth peer name v1; $IP link set v1 netns peer
$IP addr add 10.0.1.5/24 dev v0; $IP link set v0 up; $IP link set lo up
$IP netns exec peer $IP link set lo up; $IP netns exec peer $IP link set v1 up
$IP netns exec peer $IP addr add 10.0.1.10/24 dev v1
for a in 10.0.2.10 203.0.113.50 10.77.0.9 169.254.169.254; do $IP netns exec peer $IP addr add $a/32 dev v1; $IP route add $a via 10.0.1.10; done
$IP route add 10.96.0.0/16 via 10.0.1.10
$IP netns exec peer /bin/loads sink & $IP netns exec peer /bin/loads slow-sink & $IP netns exec peer /bin/loads rpc-server & sleep 1
C=/sys/fs/cgroup; mkdir -p $C/shop; for g in $C $C/shop; do echo +memory > $g/cgroup.subtree_control; done
for w in checkout-api image-resizer reports-worker web-frontend search-api; do mkdir -p $C/shop/$w; done
in_cg() { sh -c 'echo $$ > /sys/fs/cgroup/shop/$1/cgroup.procs; shift; exec "$@"' sh "$@"; }
clean() { for f in $C/shop/*/cgroup.procs; do for p in $(cat $f); do kill -9 $p; done; done 2>/dev/null; sleep 1; }
agent() { # name seconds [options]; returns once the probes are attached
  n=$1; s=$2; shift 2; rm -f /tmp/agent.err
  culprit report --prices /prices.toml --seconds $s --out $O/$n "$@" >/tmp/agent.txt 2>/tmp/agent.err & A=$!
  until grep -qE "watching|error" /tmp/agent.err; do sleep 0.2; done; }
fin() { wait $A; echo "### $n exit $?"; grep -v watching /tmp/agent.err; cat /tmp/agent.txt; }
# Kubernetes-style exec probes: every pod keeps starting a tiny known program.
probes() { ( t=0; while [ $t -lt $1 ]; do for w in checkout-api image-resizer reports-worker web-frontend; do in_cg $w /bin/true; done; sleep 10; t=$((t + 10)); done ) & }
export UNIT=$(loads calibrate)

in_cg checkout-api checkout v1 50 & in_cg image-resizer loads resizer 50 &
in_cg reports-worker loads reports 50 10.0.1.10 & in_cg web-frontend loads frontend 50 &
in_cg search-api loads api 50 10.0.1.10 20 & probes 45; sleep 3
agent baseline 40; fin; clean

in_cg checkout-api checkout v2 95 & in_cg image-resizer loads resizer 95 &
in_cg reports-worker loads reports 95 10.0.2.10 & in_cg web-frontend loads frontend 95 &
in_cg search-api loads api 95 10.0.1.10 60 & probes 90; sleep 3 # three times the requests
agent incident 50 --baseline $O/baseline/report.json
cp /bin/loads /tmp/.kworker-upd; in_cg web-frontend /tmp/.kworker-upd miner-sim 75 203.0.113.50 &
fin
agent late-start 10 --baseline $O/baseline/report.json; fin; clean

agent signals 12 --baseline $O/baseline/report.json
in_cg image-resizer loads net-bench 1 169.254.169.254 &
in_cg image-resizer culprit report --prices /prices.toml --seconds 1 --out /tmp/rogue >/dev/null 2>&1 & fin

agent memory 14 --baseline $O/baseline/report.json; in_cg image-resizer loads hold 12 256 & fin

agent exact-blocking 18; in_cg reports-worker loads reports 8 10.0.2.10 & in_cg checkout-api checkout v2 10 & fin
agent exact-fast 16; in_cg reports-worker loads nb-writer 8 10.0.2.10 9000 & fin
agent exact-sendfile 14; in_cg reports-worker loads sendfile 6 10.0.2.10 & fin
agent exact-slow 24; in_cg reports-worker loads nb-writer 8 10.0.2.10 9001 & fin
agent exact-udp 10; in_cg reports-worker loads udp 0 10.0.2.10 & fin

${IPTABLES:-iptables-legacy} -t nat -A OUTPUT -d 10.96.0.20 -p tcp --dport 9000 -j DNAT --to-destination 10.0.2.10:9000
${IPTABLES:-iptables-legacy} -t nat -A OUTPUT -d 10.96.0.20 -p udp --dport 9000 -j DNAT --to-destination 10.0.2.10:9000
agent service-new 14; in_cg reports-worker loads reports 8 10.96.0.20 & fin
in_cg reports-worker loads reports 30 10.96.0.20 & sleep 4; agent service-old 12; fin; clean
agent service-udp 10; in_cg reports-worker loads udp 0 10.96.0.20 & fin
agent unknown-zone 12; in_cg reports-worker loads reports 6 10.77.0.9 & fin

echo 1024 65000 > /proc/sys/net/ipv4/ip_local_port_range
loads server & in_cg web-frontend loads server 2>/dev/null & sleep 1
sed 's/^budget_percent.*/budget_percent = 100.0/' /prices.toml > /tmp/free.toml
culprit report --prices /tmp/free.toml --seconds 20 --out $O/short-conns >/tmp/agent.txt 2>/tmp/agent.err & A=$!; n=short-conns
until grep -qE "watching|error" /tmp/agent.err; do sleep 0.2; done; in_cg checkout-api loads clients 12 & fin

# Daemon: learns two windows, then an attack; the database is down at first.
mkdir -p $O/rows; loads http-sink 25 $O/rows &
sed 's/^window_seconds.*/window_seconds = 10/; s/^learn_windows.*/learn_windows = 2/' /prices.toml > /tmp/d.toml
printf '\n[clickhouse]\nurl = "http://127.0.0.1:8123"\ntable = "culprit.windows"\nfunctions_table = "culprit.functions"\n' >> /tmp/d.toml
in_cg web-frontend loads frontend 90 & in_cg image-resizer loads resizer 90 & in_cg reports-worker loads reports 90 10.0.2.10 & sleep 1
CLICKHOUSE_PASSWORD=secret culprit daemon --prices /tmp/d.toml --state $O/daemon >$O/daemon.log 2>$O/daemon.err & D=$!
sleep 34; in_cg web-frontend /tmp/.kworker-upd miner-sim 60 203.0.113.50 & sleep 28
kill -TERM $D; wait $D; echo "### daemon exit $?"; sleep 2; cat $O/daemon.log $O/daemon.err; clean

echo "### governor: a flood it cannot afford"
loads sink & S=$!; sleep 1; in_cg reports-worker loads net-bench 40 127.0.0.1 >/dev/null &
agent governor 35; fin; clean; kill $S; sleep 1
[ -z "$QUICK" ] || { echo "### END"; exit; }
echo "### overhead"; sed 's/^budget_percent.*/budget_percent = 100.0/' /prices.toml > /tmp/free.toml
PRICES=/tmp/free.toml ROUNDS=4 sh /overhead.sh; echo "with the 1% budget:"; PRICES=/prices.toml ROUNDS=4 WARM=16 sh /overhead.sh
echo "### END"
