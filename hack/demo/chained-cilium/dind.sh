#!/bin/sh
# Runs the chained-mode demo inside Docker in Docker, so that the bridges
# of the kind cluster and the devices of Cilium stay out of the network
# namespace of the host. Cilium still loads its programs into the kernel of
# the host, which needs Linux 6.8 or later with netkit.
#
#   hack/demo/chained-cilium/dind.sh            build, start and run the demo
#   hack/demo/chained-cilium/dind.sh teardown   remove the cluster and the container
set -eu

DEMO_DIR=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$DEMO_DIR/../../.." && pwd)
NAME=${DEMO_CONTAINER:-flintlock-chained-demo}
DIND_IMAGE="docker:29.9.2-dind"
GO_IMAGE="golang:1.26.11@sha256:dd1390438221f8eeb6ac8d2c298a22a55a7212a09d2e66bee100f6103e036d62"
GOMODCACHE_HOST=${GOMODCACHE_HOST:-$HOME/go/pkg/mod}

if [ "${1:-}" = teardown ]; then
	docker exec "$NAME" kind delete cluster --name chained-demo 2>/dev/null || true
	docker stop "$NAME" >/dev/null 2>&1 || true
	docker container rm "$NAME" >/dev/null 2>&1 || true
	docker volume rm "$NAME-docker" >/dev/null 2>&1 || true
	echo "removed $NAME"
	exit 0
fi

echo "== build bin/chaindrive"
mkdir -p "$DEMO_DIR/bin" "$GOMODCACHE_HOST"
docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e GOCACHE=/tmp/go-cache -e GOMODCACHE=/go-mod \
	-e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false -v "$GOMODCACHE_HOST:/go-mod" -v "$REPO:/src" -w /src \
	"$GO_IMAGE" go build -o hack/demo/chained-cilium/bin/chaindrive ./hack/demo/chained-cilium/chaindrive

echo "== start $NAME"
docker run -d --privileged --name "$NAME" --cgroupns private \
	-v "$NAME-docker:/var/lib/docker" -v "$DEMO_DIR:/demo" "$DIND_IMAGE" >/dev/null
until docker exec "$NAME" docker info >/dev/null 2>&1; do sleep 1; done

echo "== install kind, kubectl and helm, checking their checksums"
docker exec "$NAME" sh /demo/install-tools.sh

docker exec "$NAME" sh /demo/run.sh
