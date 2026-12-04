#!/bin/sh
# Runs the demo of Cilium without Kubernetes: etcd and two hosts on a
# private underlay, a Cilium agent on each host with its state in etcd, and
# three Cloud Hypervisor microVMs of two tenants chained to Cilium devices.
# Prints PASS or FAIL for each check, and exits non-zero if any fails.
#
# IPAM=cilium (the default) lets Cilium give addresses and carries them
# over VXLAN; IPAM=cni gives each microVM the address that the caller picked
# through a CNI IPAM plugin, and the hosts route natively.
#
# Runs in Docker in Docker, with the demo directory of the repository at
# /demo; dind.sh starts it.
set -eu

IPAM=${IPAM:-cilium}

CILIUM_IMAGE="quay.io/cilium/cilium:v1.20.5"
ETCD_IMAGE="quay.io/coreos/etcd:v3.7.4"
BUSYBOX_IMAGE="busybox:1.37-musl"
POLICIES=/tmp/kvstore-policies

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
	docker exec -e IPAM="$IPAM" "$host" "$@"
}

agent_ok() {
	for _ in $(seq 120); do
		[ "$(on "$1" cilium-dbg status --brief 2>/dev/null)" = OK ] && return 0
		sleep 1
	done
	echo "the agent of $1 is not ready" >&2
	return 1
}

latest_round() { on "$1" sh -c "grep '^ROUND' /tmp/$2/serial.log | tail -1"; }

# next_round HOST VM: waits for a round of the microVM that starts after
# now, and prints it.
next_round() {
	now=$(latest_round "$1" "$2" | awk '{print $2}')
	now=${now:-0}
	for _ in $(seq 120); do
		line=$(latest_round "$1" "$2")
		n=$(printf '%s' "$line" | awk '{print $2}')
		if [ -n "$n" ] && [ "$n" -gt $((now + 1)) ]; then
			printf '%s\n' "$line"
			return 0
		fi
		sleep 1
	done
	echo "no new round from $2" >&2
	return 1
}

has() { printf '%s\n' "$1" | grep -q " $2"; }

step "etcd and two hosts on a private underlay"
mkdir -p "$POLICIES"
docker network create --subnet 172.30.0.0/24 underlay >/dev/null
docker run -d --name etcd --network underlay --ip 172.30.0.10 "$ETCD_IMAGE" \
	etcd --name etcd --data-dir /tmp/etcd --listen-client-urls http://0.0.0.0:2379 \
	--advertise-client-urls http://172.30.0.10:2379 >/dev/null
for i in 1 2; do
	docker run -d --name "host$i" --hostname "host$i" --privileged --cgroupns private --network underlay \
		--ip "172.30.0.1$i" -v /demo:/demo -v "$POLICIES:/policies" --entrypoint sleep "$CILIUM_IMAGE" infinity >/dev/null
	on "host$i" sh /demo/cilium-kvstore/host.sh "$i"
done

step "Cilium agents without Kubernetes"
check "the agent of host1 is ready" agent_ok host1
check "the agent of host2 is ready" agent_ok host2
on host1 cilium-dbg status | grep -E 'KVStore|Kubernetes:|Routing|Device Mode'
check "the hosts find each other through etcd" sh -c \
	"[ \$(docker exec host1 cilium-dbg node list | grep -c kvstore) -eq 1 ]"

if [ "$IPAM" = cni ]; then
	# The routing agent of a real host would announce these over BGP.
	on host1 ip route replace 10.244.2.0/24 via 172.30.0.12
	on host2 ip route replace 10.244.1.0/24 via 172.30.0.11
fi

step "microVMs: vm-a1 on host1, vm-a2 and vm-b2 on host2 (IPAM=$IPAM)"
docker run --rm -v /demo/chained-cilium:/demo "$BUSYBOX_IMAGE" sh /demo/guest/build.sh
# With IPAM=cni these are the addresses that the caller picked; Cilium's
# IPAM ignores them.
on host1 sh /demo/cilium-kvstore/microvm.sh add vm-a1 a 10.244.1.10
on host2 sh /demo/cilium-kvstore/microvm.sh add vm-a2 a 10.244.2.10
on host2 sh /demo/cilium-kvstore/microvm.sh add vm-b2 b 10.244.2.20
a1=$(on host1 cat /tmp/vm-a1/ip)
a2=$(on host2 cat /tmp/vm-a2/ip)
b2=$(on host2 cat /tmp/vm-b2/ip)
on host1 cat /tmp/vm-a1/unlabelled
on host1 sh /demo/cilium-kvstore/microvm.sh boot vm-a1 "$a2" "$a2" "$b2"
on host2 sh /demo/cilium-kvstore/microvm.sh boot vm-a2 "$a1" "$a1" "$b2"
on host2 sh /demo/cilium-kvstore/microvm.sh boot vm-b2 "$a1" "$a2" "$a1"

step "checks"
if [ "$IPAM" = cni ]; then
	check "the microVMs have the addresses that the caller picked" \
		[ "$a1 $a2 $b2" = "10.244.1.10 10.244.2.10 10.244.2.20" ]
fi
check "an endpoint is restricted until it is labelled" sh -c \
	"docker exec host1 cat /tmp/vm-a1/unlabelled | grep -q 'reserved:init'"
check "the labels of vm-a1 make its identity" sh -c \
	"docker exec host1 cilium-dbg endpoint get \$(docker exec host1 cat /tmp/vm-a1/endpoint) \
	-o jsonpath='{[0].status.identity.labels}' | grep 'flintlock:tenant=a' | grep -vq 'reserved:init'"
check "host2 knows the identity of vm-a1 from etcd" sh -c \
	"id=\$(docker exec host1 cilium-dbg endpoint get \$(docker exec host1 cat /tmp/vm-a1/endpoint) \
	-o jsonpath='{[0].status.identity.id}'); docker exec host2 cilium-dbg bpf ipcache list | grep '$a1/32' | grep -q \"identity=\$id \""
check "the microVM boots and configures eth0 from the adapter" sh -c \
	"for i in \$(seq 90); do docker exec host1 grep 'GUEST eth0' /tmp/vm-a1/serial.log && exit; sleep 1; done; exit 1"

round=$(next_round host1 vm-a1 || true)
check "vm-a1 to vm-a2 on the other host ($(on host1 cilium-dbg status | sed -n 's/^Routing: *//p'))" \
	has "$round" peer=PASS
check "vm-a1 to the other tenant, before isolation" has "$round" other=PASS
check "a spoofed source from the guest is dropped by Cilium" sh -c \
	"docker exec host1 cilium-dbg metrics list | grep drop_count_total | grep -q 'Invalid source ip'"

cp /demo/cilium-kvstore/policies/*.yaml "$POLICIES/"
sleep 5
round=$(next_round host1 vm-a1 || true)
check "vm-a1 to vm-a2, after isolation" has "$round" peer=PASS
check "vm-a1 to the other tenant is denied" has "$round" other=FAIL
round_b=$(next_round host2 vm-b2 || true)
check "the other tenant to vm-a1 is denied" has "$round_b" peer=FAIL
check "Hubble shows the denial for the labels of vm-a1" sh -c \
	"docker exec host1 hubble observe --verdict DROPPED --last 300 -o compact --ip $a1 | grep -q 'Policy denied\|DENIED'"

on host1 pkill -x cilium-agent
sleep 2
on host1 sh /demo/cilium-kvstore/host.sh 1
check "the agent of host1 is back" agent_ok host1
round=$(next_round host1 vm-a1 || true)
check "vm-a1 keeps its labels and traffic after a restart of the agent" sh -c \
	"echo '$round' | grep -q ' peer=PASS' && echo '$round' | grep -q ' other=FAIL'"
check "the adapter still checks out" sh -c "docker exec host1 cat /tmp/vm-a1/vm.status | grep -q 'check=<nil>'"

printf '\n%d passed, %d failed\n' "$passed" "$failed"
[ "$failed" -eq 0 ]
