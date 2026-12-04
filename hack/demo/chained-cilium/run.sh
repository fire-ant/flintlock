#!/bin/sh
# Runs the chained-mode demo: a kind cluster with Cilium in netkit mode, a
# pod that stands for a microVM, and a guest behind a tap chained to the
# pod's eth0. Prints PASS or FAIL for each check, and exits non-zero if any
# check fails.
#
# GUEST=vm (the default where /dev/kvm exists) boots a Cloud Hypervisor
# microVM in the namespace of the pod; GUEST=namespace runs a guest network
# stack in a namespace instead.
#
# Needs docker, kind, kubectl and helm, Linux 6.8 or later with netkit, and
# bin/chaindrive; GUEST=vm also needs bin/cloud-hypervisor and bin/vmlinux.
# dind.sh provides them all and runs this script in Docker in Docker.
set -eu

DEMO_DIR=$(cd "$(dirname "$0")" && pwd)
CLUSTER=chained-demo
NODE_IMAGE="kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed"
CILIUM_VERSION=1.20.5
BUSYBOX_IMAGE="busybox:1.37-musl"
WORKER=$CLUSTER-worker
SPOOFED=10.244.254.1

if [ -z "${GUEST:-}" ]; then
	GUEST=namespace
	[ -c /dev/kvm ] && GUEST=vm
fi

needs=chaindrive
[ "$GUEST" != vm ] || needs="$needs cloud-hypervisor vmlinux"
for need in $needs; do
	if [ ! -s "$DEMO_DIR/bin/$need" ]; then
		echo "bin/$need is missing: dind.sh builds and fetches it" >&2
		exit 1
	fi
done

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

# refuse COMMAND...: succeeds if the command fails.
refuse() { ! "$@"; }

on_worker() { docker exec "$WORKER" "$@"; }
agent() { kubectl -n kube-system get pod -l k8s-app=cilium --field-selector "spec.nodeName=$1" -o name; }

# The guest sends from inside: a namespace guest is probed on demand, a
# microVM probes in rounds that it writes to its serial console.
serial=/tmp/vm/serial.log
latest_round() { on_worker sh -c "grep '^ROUND' $serial | tail -1"; }

# next_round: waits for a round that starts after now, and prints it.
next_round() {
	now=$(latest_round | awk '{print $2}')
	now=${now:-0}
	for _ in $(seq 90); do
		line=$(latest_round)
		n=$(printf '%s' "$line" | awk '{print $2}')
		if [ -n "$n" ] && [ "$n" -gt $((now + 1)) ]; then
			printf '%s\n' "$line"
			return 0
		fi
		sleep 1
	done
	echo "no new round from the microVM" >&2
	return 1
}

# guest_reaches TARGET ADDR: the guest's round trip to an echo server.
guest_reaches() {
	if [ "$GUEST" = vm ]; then
		printf '%s\n' "$round" | grep -q " $1=PASS"
	else
		on_worker /demo/bin/chaindrive roundtrip guest "$2:7" 1048576
	fi
}

reaches_guest() { kubectl exec -n "$1" "$2" -- sh -c "echo hello | nc -w 2 $vm_ip 7000 | grep -q hello"; }

dropped_as_spoofed() {
	kubectl -n kube-system exec "$(agent "$WORKER")" -c cilium-agent -- cilium-dbg metrics list |
		grep 'drop_count_total' | grep -q 'Invalid source ip'
}

step "kind cluster $CLUSTER"
cat >/tmp/$CLUSTER.yaml <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: $CLUSTER
networking: {disableDefaultCNI: true, kubeProxyMode: none}
nodes:
- {role: control-plane, image: "$NODE_IMAGE"}
- {role: worker, image: "$NODE_IMAGE", extraMounts: [{hostPath: "$DEMO_DIR/bin", containerPath: /demo/bin}]}
- {role: worker, image: "$NODE_IMAGE", extraMounts: [{hostPath: "$DEMO_DIR/bin", containerPath: /demo/bin}]}
EOF
kind create cluster --config /tmp/$CLUSTER.yaml --wait 0s

step "Cilium $CILIUM_VERSION in netkit mode with a VXLAN overlay"
helm repo add cilium https://helm.cilium.io >/dev/null
helm repo update cilium >/dev/null
helm upgrade --install cilium cilium/cilium --version "$CILIUM_VERSION" --namespace kube-system \
	--values "$DEMO_DIR/cilium-values.yaml" --set k8sServiceHost=$CLUSTER-control-plane
kubectl -n kube-system rollout status ds/cilium --timeout=600s
kubectl -n kube-system exec "$(agent "$WORKER")" -c cilium-agent -- cilium-dbg status --verbose |
	grep -E 'Device Mode|Routing:'

step "workloads of two tenants"
kubectl apply -f "$DEMO_DIR/workloads.yaml"
kubectl wait --for=condition=Ready -n tenant-a pod/vm-a pod/peer-a --timeout=300s
kubectl wait --for=condition=Ready -n tenant-b pod/peer-b --timeout=300s
peer_a=$(kubectl get pod -n tenant-a peer-a -o jsonpath='{.status.podIP}')
peer_b=$(kubectl get pod -n tenant-b peer-b -o jsonpath='{.status.podIP}')
service=$(kubectl get svc -n tenant-a peer -o jsonpath='{.spec.clusterIP}')
vm_ip=$(kubectl get pod -n tenant-a vm-a -o jsonpath='{.status.podIP}')
sandbox=$(on_worker crictl ps --name sandbox -q)
pid=$(on_worker crictl inspect --output go-template --template '{{.info.pid}}' "$sandbox")

if [ "$GUEST" = vm ]; then
	step "chain the adapter to the eth0 of vm-a, and boot a Cloud Hypervisor microVM behind its tap"
	docker run --rm -v "$DEMO_DIR:/demo" "$BUSYBOX_IMAGE" sh /demo/guest/build.sh
	on_worker mkdir -p /tmp/vm
	docker exec -d "$WORKER" sh -c "/demo/bin/chaindrive vm /proc/$pid/ns/net /tmp/vm > /tmp/vm/chaindrive.log 2>&1"
	until on_worker test -s /tmp/vm/vm.cmdline; do sleep 1; done
	on_worker cat /tmp/vm/chaindrive.log
	mac=$(on_worker cat /tmp/vm/vm.mac)
	cmdline="console=ttyS0 quiet $(on_worker cat /tmp/vm/vm.cmdline)"
	cmdline="$cmdline demo.peer=$peer_a demo.svc=$service demo.other=$peer_b demo.spoof=$SPOOFED"
	# The VMM runs in the namespace of the pod and opens the adapter's tap.
	docker exec -d "$WORKER" sh -c "nsenter -t $pid -n /demo/bin/cloud-hypervisor \
		--kernel /demo/bin/vmlinux --initramfs /demo/bin/initramfs.gz --cmdline '$cmdline' \
		--cpus boot=1 --memory size=512M --net tap=tap0,mac=$mac \
		--serial file=$serial --console off > /tmp/vm/cloud-hypervisor.log 2>&1"
	status=/tmp/vm/vm.status
else
	step "chain the adapter to the eth0 of vm-a, and start a guest namespace behind its tap"
	docker exec -d "$WORKER" sh -c "/demo/bin/chaindrive up /proc/$pid/ns/net guest > /tmp/chaindrive.log 2>&1"
	until on_worker test -s /tmp/chaindrive-guest.status; do sleep 1; done
	on_worker cat /tmp/chaindrive.log
	docker exec -d "$WORKER" sh -c "ip netns exec guest /demo/bin/chaindrive echo :7000 > /tmp/guest-echo.log 2>&1"
	on_worker /demo/bin/chaindrive spoof guest "$SPOOFED" "$peer_a" >/dev/null
	status=/tmp/chaindrive-guest.status
fi

step "checks"
check "the pod's namespace keeps no IPv4 address" \
	sh -c "! docker exec $WORKER nsenter -t $pid -n ip -4 -o addr show dev eth0 | grep -q inet"

if [ "$GUEST" = vm ]; then
	check "the microVM boots and configures eth0 from the adapter" \
		sh -c "for i in \$(seq 90); do docker exec $WORKER grep 'GUEST eth0' $serial && exit; sleep 1; done; exit 1"
	round=$(next_round || true)
fi

check "guest to a pod of its tenant on the other node, over VXLAN" guest_reaches peer "$peer_a"
check "guest to a ClusterIP service" guest_reaches svc "$service"
check "pod of its tenant to the guest" reaches_guest tenant-a peer-a
check "guest to the other tenant, before isolation" guest_reaches other "$peer_b"
check "a spoofed source from the guest is dropped by Cilium" dropped_as_spoofed

kubectl apply -f "$DEMO_DIR/tenancy.yaml"
sleep 5
[ "$GUEST" != vm ] || round=$(next_round || true)
check "guest to its own tenant, after isolation" guest_reaches peer "$peer_a"
check "guest to the other tenant is denied" refuse guest_reaches other "$peer_b"
check "the other tenant to the guest is denied" refuse reaches_guest tenant-b peer-b
check "Hubble shows the denial for the identity of vm-a" sh -c \
	"kubectl -n kube-system exec $(agent "$WORKER") -c cilium-agent -- hubble observe --last 200 -o compact \
	--verdict DROPPED --from-pod tenant-a/vm-a | grep -q 'Policy denied\|DENIED'"

kubectl -n kube-system delete "$(agent "$WORKER")" --wait=false >/dev/null
sleep 3
kubectl -n kube-system rollout status ds/cilium --timeout=300s >/dev/null
[ "$GUEST" != vm ] || round=$(next_round || true)
check "guest traffic after a restart of the Cilium agent" guest_reaches peer "$peer_a"
check "the adapter still checks out" sh -c "docker exec $WORKER cat $status | grep -q 'check=<nil>'"

printf '\n%d passed, %d failed (guest: %s)\n' "$passed" "$failed" "$GUEST"
[ "$failed" -eq 0 ]
