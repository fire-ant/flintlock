# Renderer matrix for routed guests

A guest on a routed network configures itself from the cloud-init
network-config that flintlockd writes, with the network tool of its
distribution. This matrix checks that each tool ends with the address, the
default route and the MTU that the guest needs, on the kernel, not only in
the files that cloud-init renders.

For each case, a privileged container without a network:

1. makes a veth `eth0` with the MAC of the guest;
2. renders the network-config with the cloud-init of the distribution;
3. applies it with the tool of the distribution;
4. reads the address, the default route and the MTU of `eth0` from the
   kernel.

Two network-configs are checked, both written by flintlockd's generator
(`gen/`):

- `gateway`: the routed network has a gateway in the prefix of the guest
  (`gateway=` of `--routed-network`). The guest gets an ordinary address,
  prefix and default route, and the MTU on its interface.
- `link-local`: the network has no gateway. The guest gets a single address
  and an on-link default route through 169.254.1.1, with the MTU on the route.

## Running it

```sh
hack/demo/routed-renderers/run.sh                 # both configs
hack/demo/routed-renderers/run.sh gateway         # one
CONFIG_DIR=DIR hack/demo/routed-renderers/run.sh  # configs generated elsewhere
```

It needs Docker, and Go to run the generator, or `CONFIG_DIR` with
`gateway.yaml` and `link-local.yaml` from
`go run ./hack/demo/routed-renderers/gen gateway|link-local`.

## Results

Linux 7.2, 5 December 2026:

| Distribution | Tool | `gateway` | `link-local` |
| ------------ | ---- | --------- | ------------ |
| Ubuntu 24.04 | netplan, systemd-networkd | pass | pass |
| Debian 13 | systemd-networkd | pass | no default route |
| Debian 13 | ifupdown | pass | no default route |
| Fedora 42 | NetworkManager | pass | pass, without the on-link flag |
| Rocky Linux 9 | NetworkManager, from the sysconfig files | pass | no MTU on the route |
| Alpine 3.22 | ifupdown-ng | pass | no default route |

The `gateway` config is the one to use: every tool configures it. The
`link-local` config needs a tool that keeps the on-link flag, or that reaches
the gateway another way, as NetworkManager does.

## What the harness changes

- **udev.** systemd-networkd and NetworkManager wait for udev to set up a link,
  so their cases start `systemd-udevd` first. A guest runs it anyway.
- **The permanent MAC.** netplan matches an interface by its permanent MAC,
  which a virtio NIC has and a veth does not. The netplan case rewrites
  `PermanentMACAddress=` to `MACAddress=` in the files that netplan generates.
- **net-tools.** The eni renderer of cloud-init adds routes with `route(8)`, so
  a guest that uses ifupdown needs net-tools; the Debian ifupdown case
  installs it.

## What it does not cover

- **DHCP.** The DHCP replies of the link are tested with udhcpc and dhcpcd in
  `infrastructure/network/chaindrive` and with systemd-networkd in real
  guests in `test/e2e`, not with the DHCP client of each distribution here.
- **A booted guest of each distribution.** The e2e boots Ubuntu guests only.
