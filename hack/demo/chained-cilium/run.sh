#!/bin/sh
# Runs the chained-mode demo: a kind cluster with Cilium in netkit mode, a
# pod that stands for a microVM, and a guest behind a tap chained to the
# pod's eth0. Prints PASS or FAIL for each check, and exits non-zero if any
# check fails.
#
# Needs docker, kind, kubectl and helm, Linux 6.8 or later with netkit, and
# bin/chaindrive (dind.sh builds it). The cluster's bridges are made in the
# network namespace of this docker; dind.sh runs the demo in Docker in
# Docker to keep them off the host.
set -eu

DEMO_DIR=$(cd "$(dirname "$0")" && pwd)
CLUSTER=chained-demo
NODE_IMAGE="kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed"
CILIUM_VERSION=1.20.5
WORKER=$CLUSTER-worker

if [ ! -x "$DEMO_DIR/bin/chaindrive" ]; then
	echo "bin/chaindrive is missing: build it with dind.sh, or with" >&2
	echo "  CGO_ENABLED=0 go build -o $DEMO_DIR/bin/chaindrive ./hack/demo/chained-cilium/chaindrive" >&2
	exit 1
fi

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
in_guest() { on_worker /demo/bin/chaindrive roundtrip guest "$@"; }
agent() { kubectl -n kube-system get pod -l k8s-app=cilium --field-selector "spec.nodeName=$1" -o name; }

step "kind cluster $CLUSTER"
cat > /tmp/$CLUSTER.yaml <<EOF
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

step "chain the adapter to the eth0 of vm-a, and start a guest behind its tap"
sandbox=$(on_worker crictl ps --name sandbox -q)
pid=$(on_worker crictl inspect --output go-template --template '{{.info.pid}}' "$sandbox")
docker exec -d "$WORKER" sh -c "/demo/bin/chaindrive up /proc/$pid/ns/net guest > /tmp/chaindrive.log 2>&1"
until on_worker test -s /tmp/chaindrive-guest.status; do sleep 1; done
on_worker cat /tmp/chaindrive.log
docker exec -d "$WORKER" sh -c "ip netns exec guest /demo/bin/chaindrive echo :7000 > /tmp/guest-echo.log 2>&1"

step "checks"
check "the pod's namespace keeps no IPv4 address" \
	sh -c "! docker exec $WORKER nsenter -t $pid -n ip -4 -o addr show dev eth0 | grep -q inet"
check "guest to a pod of its tenant on the other node, over VXLAN" in_guest "$peer_a:7" 4194304
check "guest to a ClusterIP service" in_guest "$service:7" 1048576
check "pod of its tenant to the guest" \
	kubectl exec -n tenant-a peer-a -- sh -c "echo hello | nc -w 2 $vm_ip 7000 | grep -q hello"
check "guest to the other tenant, before isolation" in_guest "$peer_b:7" 65536

kubectl apply -f "$DEMO_DIR/tenancy.yaml"
sleep 5
check "guest to its own tenant, after isolation" in_guest "$peer_a:7" 65536
check "guest to the other tenant is denied" refuse in_guest "$peer_b:7" 65536
check "the other tenant to the guest is denied" \
	refuse kubectl exec -n tenant-b peer-b -- sh -c "echo hello | nc -w 2 $vm_ip 7000 | grep -q hello"
check "Hubble shows the denial for the identity of vm-a" sh -c \
	"kubectl -n kube-system exec $(agent "$WORKER") -c cilium-agent -- hubble observe --last 50 -o compact \
	--verdict DROPPED --from-pod tenant-a/vm-a | grep -q 'Policy denied\|DENIED'"

on_worker /demo/bin/chaindrive spoof guest 10.244.254.1 "$peer_a" >/dev/null
sleep 2
check "a spoofed source from the guest is dropped by Cilium" sh -c \
	"kubectl -n kube-system exec $(agent "$WORKER") -c cilium-agent -- hubble observe --last 100 -o compact \
	--verdict DROPPED | grep -q 'Invalid source ip'"

kubectl -n kube-system delete "$(agent "$WORKER")" --wait=false >/dev/null
sleep 3
kubectl -n kube-system rollout status ds/cilium --timeout=300s >/dev/null
check "guest traffic after a restart of the Cilium agent" in_guest "$peer_a:7" 4194304
check "the adapter still checks out" sh -c "docker exec $WORKER cat /tmp/chaindrive-guest.status | grep -q 'check=<nil>'"

printf '\n%d passed, %d failed\n' "$passed" "$failed"
[ "$failed" -eq 0 ]
