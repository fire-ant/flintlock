#!/bin/sh
# Installs the pinned versions of kind, kubectl and helm into
# /usr/local/bin, and checks them against the published checksums. Fetches
# Cloud Hypervisor and the kernel of the demo microVM into bin/, and checks
# them against the checksums below.
#
# With the argument "vm" it fetches only Cloud Hypervisor, the kernel and
# the CNI plugins.
set -eu

KIND_VERSION=v0.33.0
KUBECTL_VERSION=v1.36.4
HELM_VERSION=v4.3.2

if [ "${1:-}" != vm ]; then
cd /usr/local/bin

wget -q "https://kind.sigs.k8s.io/dl/$KIND_VERSION/kind-linux-amd64" -O kind
echo "$(wget -qO- "https://kind.sigs.k8s.io/dl/$KIND_VERSION/kind-linux-amd64.sha256sum" | cut -d' ' -f1)  kind" |
	sha256sum -c -
chmod +x kind

wget -q "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/amd64/kubectl" -O kubectl
echo "$(wget -qO- "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/amd64/kubectl.sha256")  kubectl" |
	sha256sum -c -
chmod +x kubectl

archive="helm-$HELM_VERSION-linux-amd64.tar.gz"
wget -q "https://get.helm.sh/$archive" -O "/tmp/$archive"
echo "$(wget -qO- "https://get.helm.sh/$archive.sha256sum" | cut -d' ' -f1)  /tmp/$archive" | sha256sum -c -
tar -xzf "/tmp/$archive" -C /usr/local/bin --strip-components=1 linux-amd64/helm
fi

# The VMM and the guest kernel of the demo microVM.
CH_VERSION=v55.0
CH_SHA256=ce7133bf535ed5a4e2a63ea1f26025445a5b1241f73ddfb81ff2fbcb2e803a59
KERNEL_RELEASE=ch-release-v7.2.8-20261125
KERNEL_SHA256=77690853bc1ebe56aa316e602c3b98f8cbb708c280980d90c4e4d00169ae15e4

bin=$(cd "$(dirname "$0")" && pwd)/bin
mkdir -p "$bin"
wget -q "https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/$CH_VERSION/cloud-hypervisor-static" \
	-O "$bin/cloud-hypervisor"
echo "$CH_SHA256  $bin/cloud-hypervisor" | sha256sum -c -
chmod +x "$bin/cloud-hypervisor"
wget -q "https://github.com/cloud-hypervisor/linux/releases/download/$KERNEL_RELEASE/vmlinux-x86_64" -O "$bin/vmlinux"
echo "$KERNEL_SHA256  $bin/vmlinux" | sha256sum -c -

# The IPAM plugins of the CNI project, for addresses that the caller picks.
CNI_PLUGINS_VERSION=v1.10.0
CNI_PLUGINS_SHA256=ce8603d6a1bd448efba5bd6dc44f38dce349f821aa57e1bb354b52628ebf1853
archive="cni-plugins-linux-amd64-$CNI_PLUGINS_VERSION.tgz"
wget -q "https://github.com/containernetworking/plugins/releases/download/$CNI_PLUGINS_VERSION/$archive" -O "/tmp/$archive"
echo "$CNI_PLUGINS_SHA256  /tmp/$archive" | sha256sum -c -
mkdir -p "$bin/cni"
tar -xzf "/tmp/$archive" -C "$bin/cni" ./static ./host-local
