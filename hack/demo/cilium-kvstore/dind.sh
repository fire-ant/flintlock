#!/bin/sh
# Runs the demo of Cilium without Kubernetes inside Docker in Docker, so
# that its networks stay out of the network namespace of the host. Cilium
# still loads its programs into the kernel of the host, which needs Linux
# 6.8 or later with netkit, and the microVMs need /dev/kvm.
#
#   hack/demo/cilium-kvstore/dind.sh            build, start and run the demo
#   IPAM=cni hack/demo/cilium-kvstore/dind.sh   the same with CNI IPAM and native routing
#   hack/demo/cilium-kvstore/dind.sh teardown   remove the container and its volume
set -eu

DEMO_DIR=$(cd "$(dirname "$0")/.." && pwd)
REPO=$(cd "$DEMO_DIR/../.." && pwd)
NAME=${DEMO_CONTAINER:-flintlock-kvstore-demo}
DIND_IMAGE="docker:29.9.2-dind"
GO_IMAGE="golang:1.26.11@sha256:dd1390438221f8eeb6ac8d2c298a22a55a7212a09d2e66bee100f6103e036d62"
GOMODCACHE_HOST=${GOMODCACHE_HOST:-$HOME/go/pkg/mod}

if [ "${1:-}" = teardown ]; then
	docker stop "$NAME" >/dev/null 2>&1 || true
	docker container rm "$NAME" >/dev/null 2>&1 || true
	docker volume rm "$NAME-docker" >/dev/null 2>&1 || true
	echo "removed $NAME"
	exit 0
fi

echo "== build bin/standin"
mkdir -p "$DEMO_DIR/chained-cilium/bin" "$GOMODCACHE_HOST"
docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e GOCACHE=/tmp/go-cache -e GOMODCACHE=/go-mod \
	-e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false -v "$GOMODCACHE_HOST:/go-mod" -v "$REPO:/src" -w /src \
	"$GO_IMAGE" go build -o hack/demo/chained-cilium/bin/standin ./hack/demo/chained-cilium/standin

echo "== start $NAME"
docker run -d --privileged --name "$NAME" --cgroupns private \
	-v "$NAME-docker:/var/lib/docker" -v "$DEMO_DIR:/demo" "$DIND_IMAGE" >/dev/null
until docker exec "$NAME" docker info >/dev/null 2>&1; do sleep 1; done

echo "== fetch Cloud Hypervisor and the guest kernel, checking their checksums"
docker exec "$NAME" sh /demo/chained-cilium/install-tools.sh vm

docker exec -e IPAM="${IPAM:-cilium}" "$NAME" sh /demo/cilium-kvstore/run.sh
