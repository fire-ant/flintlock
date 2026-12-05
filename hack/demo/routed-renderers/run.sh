#!/usr/bin/env bash
# Renders the network-config that flintlockd gives the guest of a routed
# interface with the cloud-init of each distribution, applies it with the
# network tool of that distribution, and reports what the kernel has then:
# the address, the default route and the MTU of the interface. Each case runs
# in a privileged container without a network, so nothing reaches the host.
#
#   hack/demo/routed-renderers/run.sh [gateway|link-local ...]
#
# Needs Docker, and Go to generate the network-config, or CONFIG_DIR.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT

VARIANTS=("${@:-gateway link-local}")
read -r -a VARIANTS <<<"${VARIANTS[*]}"

MAC=02:00:00:00:00:09

# CONFIG_DIR may hold the configs already, generated where Go is, as
# go run ./hack/demo/routed-renderers/gen VARIANT >CONFIG_DIR/VARIANT.yaml.
for variant in "${VARIANTS[@]}"; do
	if [[ -n "${CONFIG_DIR:-}" ]]; then
		cp "${CONFIG_DIR}/${variant}.yaml" "${WORK}/${variant}.yaml"
	else
		(cd "${ROOT}" && go run ./hack/demo/routed-renderers/gen "${variant}") >"${WORK}/${variant}.yaml"
	fi
done

# The network daemons wait for udev to set up a link, so the cases that use
# one start udevd first.
UDEV='/usr/lib/systemd/systemd-udevd --daemon >/dev/null 2>&1 && udevadm trigger --action=add && udevadm settle'

# netplan matches an interface by its permanent MAC, which a virtio NIC has
# and the veth of this harness does not: match its MAC instead.
PERMANENT_MAC="find /run/systemd/network -type f -exec sed -i s/^PermanentMACAddress=/MACAddress=/ {} +"

# Each case: name, base image, packages, cloud-init distro, renderer, and the
# command that applies what the renderer wrote. The eni renderer of cloud-init
# adds routes with route(8), so the cases that use it need net-tools.
CASES=(
	"ubuntu-netplan|ubuntu:24.04|apt-get update && apt-get install -y --no-install-recommends cloud-init netplan.io systemd udev iproute2|ubuntu|netplan|${UDEV} && netplan generate && ${PERMANENT_MAC} && (/usr/lib/systemd/systemd-networkd &)"
	"debian-networkd|debian:13|apt-get update && apt-get install -y --no-install-recommends cloud-init systemd udev iproute2|debian|networkd|${UDEV} && (/usr/lib/systemd/systemd-networkd &)"
	"debian-ifupdown|debian:13|apt-get update && apt-get install -y --no-install-recommends cloud-init ifupdown net-tools iproute2|debian|eni|mkdir -p /run/network && ifup eth0"
	"fedora-networkmanager|fedora:42|dnf install -y cloud-init NetworkManager systemd-udev dbus-daemon iproute|fedora|network-manager|${UDEV} && mkdir -p /run/dbus && dbus-daemon --system --fork && (NetworkManager --no-daemon >/tmp/nm.log 2>&1 &)"
	"rocky-sysconfig|rockylinux/rockylinux:9|dnf install -y cloud-init NetworkManager systemd-udev dbus-daemon iproute|rhel|sysconfig|${UDEV} && mkdir -p /run/dbus && dbus-daemon --system --fork && printf '[main]\\nplugins=ifcfg-rh,keyfile\\n' >/etc/NetworkManager/conf.d/90-ifcfg.conf && (NetworkManager --no-daemon >/tmp/nm.log 2>&1 &)"
	"alpine-ifupdown|alpine:3.22|apk add --no-cache cloud-init ifupdown-ng iproute2|alpine|eni|ifup eth0"
)

for spec in "${CASES[@]}"; do
	IFS='|' read -r name image install distro renderer apply <<<"${spec}"

	docker build -q -t "routed-renderers-${name}" - >/dev/null <<EOF
FROM ${image}
RUN ${install}
EOF

	for variant in "${VARIANTS[@]}"; do
		result="$(docker run --rm --privileged --network none -v "${WORK}:/in:ro" "routed-renderers-${name}" sh -c "
			ip link add eth0 type veth peer name peer0 && ip link set eth0 address ${MAC} && ip link set peer0 up
			cloud-init devel net-convert -p /in/${variant}.yaml -k yaml -D ${distro} -m eth0,${MAC} -O ${renderer} -d / >/dev/null 2>&1 || echo RENDER-FAILED
			${apply} >/tmp/apply.log 2>&1 || echo APPLY-FAILED
			sleep 8
			echo addr=\$(ip -4 -o addr show dev eth0 | awk '{print \$4}' | tr '\n' ' ')
			echo route=\$(ip -4 route show default | tr ' ' '_')
			echo mtu=\$(cat /sys/class/net/eth0/mtu)
		" 2>&1 || true)"

		addr="$(sed -n 's/^addr=//p' <<<"${result}" | xargs)"
		route="$(sed -n 's/^route=//p' <<<"${result}")"
		mtu="$(sed -n 's/^mtu=//p' <<<"${result}")"
		status=FAIL

		case "${variant}" in
		gateway)
			[[ "${addr}" == "10.100.1.2/24" && "${route}" == default_via_10.100.1.1_* && "${mtu}" == 1450 ]] && status=PASS
			;;
		link-local)
			# The guest has the route, whichever way its tool made the gateway
			# reachable, with the MTU of the network on it.
			[[ "${addr}" == "10.100.1.2/32" && "${route}" == default_via_169.254.1.1_* && "${route}" == *mtu_1450* ]] && status=PASS
			;;
		esac

		failed="$(grep -o '[A-Z]*-FAILED' <<<"${result}" | xargs || true)"
		printf '%-4s %-22s %-10s addr=%-15s mtu=%-5s route=%s %s\n' "${status}" "${name}" "${variant}" "${addr:-none}" "${mtu}" "${route:-none}" "${failed}"
	done
done
