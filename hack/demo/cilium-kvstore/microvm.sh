#!/bin/sh
# What flintlockd, or the agent beside it, does for a microVM on a host of
# a Cilium cluster without Kubernetes. Runs in a host container.
#
#   microvm.sh add NAME TENANT [ADDRESS] make the namespace, run cilium-cni,
#                                        chain the adapter, label the endpoint;
#                                        with IPAM=cni, at the address given
#   microvm.sh boot NAME PEER SVC OTHER  boot Cloud Hypervisor in the namespace
set -eu

bin=/demo/chained-cilium/bin
command=$1
name=$2
dir=/tmp/$name

endpoint() { cat "$dir/endpoint"; }

identity() {
	cilium-dbg endpoint get "$(endpoint)" -o jsonpath='{[0].status.identity.id} {[0].status.identity.labels}'
}

add() {
	tenant=$1
	mkdir -p "$dir"
	ip netns add "$name"

	# The main plugin of the chain. The CNI container ID is the name of the
	# microVM, which Cilium records as the attachment of the endpoint. With
	# IPAM=cni, cilium-cni asks the static IPAM plugin for the address that
	# the caller picked, as flintlockd would pass the address from CAPMVM.
	if [ "${IPAM:-cilium}" = cni ]; then
		ipam=',"ipam":{"type":"static","addresses":[{"address":"'"$2"'/32"}]}'
	else
		ipam=
	fi
	printf '{"cniVersion":"1.0.0","name":"cilium","type":"cilium-cni"%s}' "$ipam" >"$dir/cni.json"
	CNI_COMMAND=ADD CNI_CONTAINERID="$name" CNI_NETNS="/run/netns/$name" CNI_IFNAME=eth0 \
		CNI_PATH="/opt/cni/bin:$bin/cni" /opt/cni/bin/cilium-cni <"$dir/cni.json" >"$dir/cni-result.json"
	grep -o '"address": *"[0-9.]*' "$dir/cni-result.json" | grep -o '[0-9.]*$' | head -1 >"$dir/ip"
	cilium-dbg endpoint get "cni-attachment-id:$name:eth0" -o jsonpath='{[0].id}' >"$dir/endpoint"
	echo "$name: address $(cat "$dir/ip"), endpoint $(endpoint), before labels: $(identity)" >"$dir/unlabelled"

	# The chained adapter, held by standin as flintlockd would hold it.
	nohup "$bin/standin" vm "/run/netns/$name" "$dir" >"$dir/standin.log" 2>&1 &
	until [ -s "$dir/vm.cmdline" ]; do sleep 0.2; done

	# The labels that a pod would get from Kubernetes: the tenant is the
	# namespace, so namespaced Cilium policies apply as they would to pods.
	cilium-dbg endpoint labels "$(endpoint)" \
		--add "k8s:io.kubernetes.pod.namespace=tenant-$tenant" \
		--add "k8s:io.cilium.k8s.policy.cluster=flintlock" \
		--add "flintlock:tenant=$tenant" --add "flintlock:microvm=$name" >/dev/null

	# Adding labels leaves reserved:init in place, and so does deleting it
	# in the same call; an endpoint that keeps it stays restricted.
	cilium-dbg endpoint labels "$(endpoint)" --delete reserved:init >/dev/null

	# Kubernetes turns source-IP checks on through the pod; here the
	# controller must. The agent refuses while it regenerates the endpoint
	# for its new identity.
	for _ in $(seq 30); do
		cilium-dbg endpoint config "$(endpoint)" SourceIPVerification=Enabled >/dev/null 2>&1 && return 0
		sleep 1
	done
	echo "$name: cannot turn on source-IP verification" >&2
	return 1
}

boot() {
	cmdline="console=ttyS0 quiet $(cat "$dir/vm.cmdline")"
	cmdline="$cmdline demo.peer=$1 demo.svc=$2 demo.other=$3 demo.spoof=10.244.254.1"
	nohup ip netns exec "$name" "$bin/cloud-hypervisor" --kernel "$bin/vmlinux" --initramfs "$bin/initramfs.gz" \
		--cmdline "$cmdline" --cpus boot=1 --memory size=512M --net "tap=tap0,mac=$(cat "$dir/vm.mac")" \
		--serial "file=$dir/serial.log" --console off >"$dir/cloud-hypervisor.log" 2>&1 &
}

shift 2
case $command in
add) add "$@" ;;
boot) boot "$@" ;;
*)
	echo "usage: microvm.sh add NAME TENANT [ADDRESS] | boot NAME PEER SVC OTHER" >&2
	exit 1
	;;
esac
