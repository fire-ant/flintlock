#!/bin/sh
# What flintlockd does for a microVM on a routed link. Runs in a host
# container.
#
#   microvm.sh add NAME RANGE          make the namespace, get an address from
#                                      the host-local CNI IPAM plugin in RANGE,
#                                      and build the routed link in VRF infra
#   microvm.sh boot NAME ARGS...       boot Cloud Hypervisor in the namespace,
#                                      with ARGS as extra kernel arguments
set -eu

bin=/demo/chained-cilium/bin
command=$1
name=$2
dir=/tmp/$name

add() {
	range=$1
	mkdir -p "$dir"
	ip netns add "$name"

	# The address, from an IPAM plugin of the CNI project: flintlockd would
	# call it, or take the address that CAPMVM claimed.
	printf '{"cniVersion":"1.0.0","name":"infra","ipam":{"type":"host-local","ranges":[[{"subnet":"%s"}]]}}' \
		"$range" >"$dir/ipam.json"
	CNI_COMMAND=ADD CNI_CONTAINERID="$name" CNI_NETNS="/run/netns/$name" CNI_IFNAME=eth0 CNI_PATH="$bin/cni" \
		"$bin/cni/host-local" <"$dir/ipam.json" >"$dir/ipam-result.json"
	grep -o '"address": *"[0-9.]*' "$dir/ipam-result.json" | grep -o '[0-9.]*$' | head -1 >"$dir/ip"

	# The routed link of chaindrive, held by standin as flintlockd would
	# hold it. The overlay between hosts takes 50 bytes of the MTU.
	nohup "$bin/standin" routed "/run/netns/$name" infra "nk-$name" "$(cat "$dir/ip")" 1450 "$dir" \
		>"$dir/standin.log" 2>&1 &
	until [ -s "$dir/vm.cmdline" ]; do sleep 0.2; done
}

boot() {
	cmdline="console=ttyS0 quiet $(cat "$dir/vm.cmdline") $*"
	nohup ip netns exec "$name" "$bin/cloud-hypervisor" --kernel "$bin/vmlinux" --initramfs "$bin/etcd-initramfs.gz" \
		--cmdline "$cmdline" --cpus boot=1 --memory size=512M --net "tap=tap0,mac=$(cat "$dir/vm.mac")" \
		--serial "file=$dir/serial.log" --console off >"$dir/cloud-hypervisor.log" 2>&1 &
}

shift 2
case $command in
add) add "$@" ;;
boot) boot "$@" ;;
*)
	echo "usage: microvm.sh add NAME RANGE | boot NAME ARGS..." >&2
	exit 1
	;;
esac
