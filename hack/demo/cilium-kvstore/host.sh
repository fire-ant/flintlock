#!/bin/sh
# Starts the Cilium agent of host $1 without Kubernetes: its state in etcd,
# netkit devices, and policies from files in /policies. Runs in a host
# container.
#
# IPAM=cilium (the default): Cilium gives addresses from a fixed range of
# the host, and a VXLAN overlay carries them between hosts.
# IPAM=cni: a CNI IPAM plugin gives the address that the caller picked, and
# the hosts route natively, with no overlay. A host does not publish its
# range in this mode, so Cilium installs no routes to other hosts: a routing
# agent must, as run.sh does with static routes.
set -eu

host=$1

# Without Kubernetes, the kubernetes IPAM mode takes the range of the host
# from --ipv4-range. The delegated mode, which leaves addresses to a CNI
# IPAM plugin, needs a router address, which tunnel mode does not allow, so
# it routes natively.
if [ "${IPAM:-cilium}" = cni ]; then
	# The health endpoint of the agent would need an address from Cilium's
	# IPAM, which the delegated mode does not have.
	set -- --ipam=delegated-plugin --local-router-ipv4="10.244.$host.1" --enable-endpoint-health-checking=false \
		--routing-mode=native --ipv4-native-routing-cidr=10.244.0.0/16
else
	set -- --ipam=kubernetes --routing-mode=tunnel --tunnel-protocol=vxlan
fi

mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
mkdir -p /run/cilium/cgroupv2
mountpoint -q /run/cilium/cgroupv2 || mount -t cgroup2 none /run/cilium/cgroupv2
mkdir -p /etc/cilium
printf 'endpoints:\n- http://172.30.0.10:2379\n' >/etc/cilium/etcd.yaml

# netkit needs kube-proxy replacement.
nohup cilium-agent "$@" \
	--enable-k8s=false \
	--kvstore=etcd --kvstore-opt=etcd.config=/etc/cilium/etcd.yaml \
	--identity-allocation-mode=kvstore \
	--cluster-name=flintlock \
	--ipv4-range="10.244.$host.0/24" \
	--datapath-mode=netkit --kube-proxy-replacement=true \
	--enable-ipv4=true --enable-ipv6=false --enable-ipv4-masquerade=false \
	--enable-l7-proxy=false \
	--enable-hubble=true \
	--devices=eth0 \
	--static-cnp-path=/policies \
	>/var/log/cilium-agent.log 2>&1 &
