#!/bin/sh
# Runs the demo of routed links between hosts over EVPN: two hosts and the
# route reflector of their rack on an underlay, FRR on each host, and an
# etcd cluster of three Cloud Hypervisor microVMs on routed links in the
# VRF infra, across both hosts. No Kubernetes, no CNI main plugin.
# Prints PASS or FAIL for each check, and exits non-zero if any fails.
#
# Runs in Docker in Docker, with the demo directory of the repository at
# /demo; dind.sh starts it.
set -eu

FRR_IMAGE="quay.io/frrouting/frr:10.6.0"
ETCD_IMAGE="quay.io/coreos/etcd:v3.7.4"
BUSYBOX_IMAGE="busybox:1.37-musl"
BIN=/demo/chained-cilium/bin

step() { printf '\n== %s\n' "$*"; }

passed=0
failed=0

# check NAME COMMAND...: the check passes if the command succeeds.
check() {
	name=$1
	shift
	if out=$("$@" 2>&1); then
		printf 'PASS  %s\n' "$name"
		passed=$((passed + 1))
	else
		printf 'FAIL  %s\n' "$name"
		failed=$((failed + 1))
	fi
	[ -z "$out" ] || printf '%s\n' "$out" | head -3 | sed 's/^/      /'
}

on() {
	host=$1
	shift
	docker exec "$host" "$@"
}

# eventually SECONDS COMMAND...: retries the command until it succeeds.
eventually() {
	seconds=$1
	shift
	for _ in $(seq "$seconds"); do
		"$@" >/dev/null 2>&1 && {
			"$@"
			return 0
		}
		sleep 1
	done
	"$@"
}

sessions_up() {
	[ "$(on tor vtysh -c 'show bgp l2vpn evpn summary json' | grep -o '"state": *"Established"' | wc -l)" -eq 2 ]
}

# routed_to HOST ADDRESS: the host routes the address of a microVM on the
# other host through BGP, that is over EVPN.
routed_to() { on "$1" ip route show vrf infra "$2" | grep 'proto bgp'; }

latest() { on "$1" sh -c "grep -E '^ETCD' /tmp/$2/serial.log | tail -1"; }

step "the route reflector of the rack and two hosts on an underlay"
docker network create --subnet 172.31.0.0/24 underlay >/dev/null
docker run -d --name tor --hostname tor --privileged --network underlay --ip 172.31.0.2 \
	-v /demo:/demo --entrypoint sleep "$FRR_IMAGE" infinity >/dev/null
on tor sh /demo/routed-evpn/tor.sh
for i in 1 2; do
	docker run -d --name "host$i" --hostname "host$i" --privileged --cgroupns private --network underlay \
		--ip "172.31.0.1$i" -v /demo:/demo --entrypoint sleep "$FRR_IMAGE" infinity >/dev/null
	on "host$i" sh /demo/routed-evpn/host.sh "$i" "172.31.0.1$i"
done

step "the etcd microVMs: etcd-1 and etcd-2 on host1, etcd-3 on host2"
container=$(docker create "$ETCD_IMAGE")
docker cp "$container:/usr/local/bin/etcd" "$BIN/etcd"
docker cp "$container:/usr/local/bin/etcdctl" "$BIN/etcdctl"
docker rm "$container" >/dev/null
docker run --rm -v /demo:/demo "$BUSYBOX_IMAGE" sh /demo/routed-evpn/guest/build.sh

on host1 sh /demo/routed-evpn/microvm.sh add etcd-1 10.100.1.0/24
on host1 sh /demo/routed-evpn/microvm.sh add etcd-2 10.100.1.0/24
on host2 sh /demo/routed-evpn/microvm.sh add etcd-3 10.100.2.0/24
ip1=$(on host1 cat /tmp/etcd-1/ip)
ip2=$(on host1 cat /tmp/etcd-2/ip)
ip3=$(on host2 cat /tmp/etcd-3/ip)
echo "addresses from host-local: etcd-1 $ip1, etcd-2 $ip2, etcd-3 $ip3"

cluster="etcd-1=http://$ip1:2380,etcd-2=http://$ip2:2380,etcd-3=http://$ip3:2380"
on host1 sh /demo/routed-evpn/microvm.sh boot etcd-1 etcd.name=etcd-1 "etcd.cluster=$cluster" etcd.writer=1
on host1 sh /demo/routed-evpn/microvm.sh boot etcd-2 etcd.name=etcd-2 "etcd.cluster=$cluster"
on host2 sh /demo/routed-evpn/microvm.sh boot etcd-3 etcd.name=etcd-3 "etcd.cluster=$cluster"

step "checks"
check "the route reflector has an EVPN session with each host" eventually 90 sessions_up
check "flintlock routes etcd-1 in the VRF of host1" sh -c \
	"docker exec host1 ip route show vrf infra proto 241 | grep '^$ip1 ' | grep -q nk-etcd-1"
check "host2 learns the route of etcd-1 over EVPN" eventually 90 routed_to host2 "$ip1"
check "host1 learns the route of etcd-3 over EVPN" eventually 90 routed_to host1 "$ip3"
for vm in host1:etcd-1 host1:etcd-2 host2:etcd-3; do
	check "${vm#*:} boots and configures eth0 from its routed link" eventually 90 \
		on "${vm%%:*}" grep 'GUEST eth0 configured' "/tmp/${vm#*:}/serial.log"
done

healthy() { latest "$1" "$2" | grep -q 'healthy=3 members=3'; }
check "the etcd cluster forms across the hosts" eventually 120 healthy host2 etcd-3
read_back() { latest host2 etcd-3 | grep -q 'value=written-by-etcd-1'; }
check "a key written on host1 is read on host2" eventually 60 read_back
check "the routed links still check out" sh -c \
	"for s in etcd-1 etcd-2; do docker exec host1 grep -q 'check=<nil>' /tmp/\$s/vm.status || exit 1; done
	docker exec host2 grep -q 'check=<nil>' /tmp/etcd-3/vm.status"
latest host2 etcd-3

printf '\n%d passed, %d failed\n' "$passed" "$failed"
[ "$failed" -eq 0 ]
