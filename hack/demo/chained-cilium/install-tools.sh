#!/bin/sh
# Installs the pinned versions of kind, kubectl and helm into
# /usr/local/bin, and checks them against the published checksums.
set -eu

KIND_VERSION=v0.33.0
KUBECTL_VERSION=v1.36.4
HELM_VERSION=v4.3.2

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
