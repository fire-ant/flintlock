#!/bin/sh
# Starts the Cilium agent of host $1 without Kubernetes: its state in etcd,
# addresses from a fixed range for the host, netkit devices and a VXLAN
# overlay, and policies from files in /policies. Runs in a host container.
set -eu

host=$1

mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
mkdir -p /run/cilium/cgroupv2
mountpoint -q /run/cilium/cgroupv2 || mount -t cgroup2 none /run/cilium/cgroupv2
mkdir -p /etc/cilium
printf 'endpoints:\n- http://172.30.0.10:2379\n' >/etc/cilium/etcd.yaml

# Without Kubernetes, the kubernetes IPAM mode takes the range of the host
# from --ipv4-range; the delegated mode needs a router address, which
# tunnel mode does not allow. netkit needs kube-proxy replacement.
nohup cilium-agent \
	--enable-k8s=false \
	--kvstore=etcd --kvstore-opt=etcd.config=/etc/cilium/etcd.yaml \
	--identity-allocation-mode=kvstore \
	--cluster-name=flintlock \
	--ipam=kubernetes --ipv4-range="10.244.$host.0/24" \
	--routing-mode=tunnel --tunnel-protocol=vxlan \
	--datapath-mode=netkit --kube-proxy-replacement=true \
	--enable-ipv4=true --enable-ipv6=false --enable-ipv4-masquerade=false \
	--enable-l7-proxy=false \
	--enable-hubble=true \
	--devices=eth0 \
	--static-cnp-path=/policies \
	>/var/log/cilium-agent.log 2>&1 &
