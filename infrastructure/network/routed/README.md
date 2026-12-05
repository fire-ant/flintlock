# Routed networks in flintlockd

This package is the routed network provider of ADR 1440, in the spike of
ADRs 1433 to 1440. It attaches a network interface of a microVM to a routed
network of the host: it makes a network namespace for the microVM, and builds
a link of [`chaindrive`](../chaindrive/README.md) in it. The link is the tap
that the VMM opens, a netkit pair to the host, the eBPF programs that enforce
the policy of the microVM, and a host route to the guest in the VRF of the
network.

The same link and the same programs serve Cloud Hypervisor and Firecracker:
the VMM only opens the tap, so the enforcement does not depend on the VMM.

What is in the spike:

| Area | In the spike |
| ---- | ------------ |
| Routed networks on the host, from flags | yes |
| A field in the API that names the network | no: `bridge_name: network:<name>` stands in for it |
| Cloud Hypervisor and Firecracker | yes, both in the e2e on Linux 7.2 |
| Addresses | static, IPv4 tested; IPv6 generated but not tested in a guest |
| Interfaces of a microVM on a routed network | one, the routed one |
| Pinning in bpffs and adoption after a restart | yes |
| Replacing the programs on an upgrade, make-before-break | no |
| Removing the pins of microVMs that no longer exist, at start | no: only their delete removes them |
| Addresses from a CNI IPAM plugin, chained networks | no (ADR 1440) |

## Configuring a host

flintlockd gets its routed networks from flags:

```sh
flintlockd run \
  --routed-network infra=vrf-infra,mtu=1450,mark=0x10000/0xff0000 \
  --routed-network tenant-a=vrf-a,mark=0x20000 \
  --routed-pin-root /sys/fs/bpf/flintlock
```

| Option | Meaning |
| ------ | ------- |
| `NAME=VRF` | the name that interfaces give, and the VRF device of the network on the host, which must exist |
| `mtu=` | the MTU of the default route of the guests, such as the MTU of the overlay between hosts; none means the MTU of the link |
| `mark=VALUE[/MASK]` | the tenant mark of the network (ADR 1437); the mask defaults to `0xff0000` |
| `--routed-pin-root` | the directory in a bpffs that the links are pinned in, one directory for each microVM, named by its UID |

The host also needs Linux 6.8 or later with netkit and VRF support, a bpffs
at the pin root, and a routing agent that announces the routes of the VRF to
the fabric, if microVMs on other hosts must reach the network (ADR 1436; see
[`hack/demo/routed-evpn`](../../../hack/demo/routed-evpn/README.md)).

A microVM asks for a routed network with a tap interface whose bridge name is
`network:<name>`, and a static address:

```json
{
  "device_id": "eth0",
  "type": "TAP",
  "address": { "address": "10.100.1.2/24" },
  "overrides": { "bridge_name": "network:infra" }
}
```

The prefix length of the address does not apply: the link routes the single
address to the guest. The gateway of the address does not apply either: the
guest routes through the gateway of the link.

## Creating a microVM

```mermaid
sequenceDiagram
    participant P as create plan
    participant S as routed service
    participant C as chaindrive
    participant K as kernel
    participant V as VMM
    P->>P: check the microVM (see below)
    P->>S: Attach(UID, network, address, MAC)
    S->>K: make /run/netns/flintlock-UID
    S->>C: Create(spec, pin directory)
    C->>K: netkit pair, tap, programs, route in the VRF
    C->>K: pin the programs and maps
    S-->>P: primary, namespace, tap, MAC, route MTU
    P->>P: record them in the status of the interface
    P->>V: create, with the network-config of flintlockd
    V->>K: start in the namespace and open the tap
```

The create plan refuses a microVM before anything is attached when:

- it has more than one interface: the namespace of the microVM holds the link
  of one interface, and the taps of other interfaces are in the namespace of
  the host;
- `add_network_config` is off: the network-config of the caller cannot know
  the link;
- the provider does not report the routed network capability.

The routed service names the primary from a hash of the UID of the microVM,
`flnk` and 11 hex digits, so that an attach finds what an earlier attach of
the same microVM left behind.

### The MAC of the guest

The link is built for one MAC: the adapter on the tap drops frames from any
other. The MAC is the one in the spec of the interface, or a generated one,
which the status keeps, so that a link that is built again keeps it. Cloud
Hypervisor gets it in `--net mac=`, Firecracker in its configuration, and
cloud-init matches the interface by it.

### The network of the guest

flintlockd writes the network-config of cloud-init; it is the only writer, so
nothing clashes. For a routed interface it gives the guest its address as
`/32` or `/128`, and an on-link default route through the gateway of the
link, `169.254.1.1` or `fe80::1`, with the MTU of the network:

```yaml
version: 2
ethernets:
  eth0:
    match:
      macaddress: "02:00:00:00:00:09"
    addresses: ["10.100.1.2/32"]
    dhcp4: false
    dhcp6: false
    routes:
    - to: 0.0.0.0/0
      via: 169.254.1.1
      on-link: true
      mtu: 1450
```

Cloud Hypervisor puts it on its cloud-init disk, and Firecracker on the kernel
command line, as for other interfaces.

The guest must render it with netplan. cloud-init 26.2 with netplan writes the
route with `GatewayOnLink` and `MTUBytes`. Its other renderers drop parts of
the route:

| Renderer of cloud-init | Result |
| ---------------------- | ------ |
| netplan | the route, on-link, with its MTU |
| networkd | no on-link flag and no MTU: an IPv4 guest gets no default route |
| NetworkManager | no on-link flag |
| sysconfig | no MTU |
| eni | not checked |

A route to the gateway with scope link would mend networkd and
NetworkManager, but the eni and sysconfig renderers fail on a route without a
gateway. The Ubuntu images of flintlock use netplan.

### The metadata service of Firecracker

A Firecracker guest reads its cloud-init data from MMDS. flintlock gives
Firecracker microVMs a metadata interface for that, but a microVM on a routed
network has no other interface, so the routed interface takes the requests to
MMDS instead. The guest sends them through its default route, to the MAC of
the gateway of the link. Firecracker takes a frame for MMDS by its destination
address alone, so it answers the request before the frame reaches the tap.
The e2e checks that every read of the vendor-data succeeds.

## Deleting a microVM

```mermaid
sequenceDiagram
    participant P as delete plan
    participant V as VMM
    participant S as routed service
    participant K as kernel
    P->>V: stop
    P->>S: Detach(UID, primary, namespace)
    S->>K: remove the pins, then the link and its route
    S->>K: unmount the namespace
```

The VMM stops before the link goes. Detach removes a primary by name only if
it is a netkit device whose name starts with `flnk`. A flintlockd without
routed networks still detaches the links of microVMs that were created when
it had them.

## Restarts and pinning

The programs and maps of each link are pinned under the pin root (ADR 1439),
so the policy of a microVM stays enforced, with its state, while flintlockd
is stopped. When flintlockd starts, it reconciles every microVM, and the
attach step of a routed interface runs while the service does not hold its
link. Attach then takes the pinned link over instead of building it:

```mermaid
stateDiagram-v2
    [*] --> Pins: Attach
    Pins --> Adopt: the pin directory holds a link
    Pins --> Build: no pins
    Adopt --> Held: the link is as the microVM needs it
    Adopt --> Refused: it is not, and its primary is there
    Adopt --> Build: its primary is gone, and the stale pins go
    Build --> Held: Create, pinned
    Held --> [*]: Detach removes the pins and the link
    Refused --> Refused: the error names what differs, the link is left as it is
```

Adopt checks that each pinned program is still attached to its device and
hook, and runs the checks of `chaindrive.Link.Check` against the spec of the
microVM: the devices, the routes, the programs, and the sources and rules in
the maps. A link that does not match is never removed to recover, since the
VMM of a running microVM uses it.

Pinning is split between the two packages:

| | chaindrive: how | flintlock: where and when |
| - | --------------- | ------------------------- |
| Pinning | what to pin and its names, refusing a directory that is not a bpffs or holds a link | the pin root, and one directory for each microVM |
| Adoption | loading the pins and checking them | when to adopt, build again or refuse |
| Removal | removing the pins in `Delete` and in the undo of `Create` | removing the pins of a deleted microVM; never the pin root for a microVM without a UID |
| Upgrades (not done) | replacing the programs, and recording the layout of the maps in the pin directory | when to upgrade the links of a host |
| Leftovers (not done) | listing pinned links | removing those of microVMs that no longer exist |

## Limits

- **One routed interface** for each microVM, with no other interface.
- **Static addresses.** Addresses from a CNI IPAM plugin are in ADR 1440, not
  in the spike.
- **No upgrades of the programs.** A new flintlockd adopts pinned links with
  the programs that an older one loaded, and does not replace them. The pin
  directory does not record the layout of the maps yet, so a change of the
  layout is found only by the checks of the adoption, and such a link is left
  as it is.
- **A link that is gone under a running microVM**, such as one an operator
  deleted, is built again in a new namespace, but the VMM stays on the tap of
  the old one until the microVM is created again.
- **Pins of microVMs that no longer exist** are removed only by their delete.
- **The guest must use netplan**, see above.

## Tests

| Test | What it shows |
| ---- | ------------- |
| `service_linux_test.go` | attach, detach, adoption after a restart, a refused adoption, a link built again after its primary went, and detach after a restart; in a network and mount namespace of their own, with a bpffs of their own |
| `core/steps/network/routed_test.go` | the attach and detach steps, the MAC kept for a link built again |
| `core/plans/microvm_routed_test.go` | the steps of the plans, and the microVMs that the create plan refuses |
| `infrastructure/microvm/*/routed_test.go`, `create_test.go` | each VMM starts in the namespace and opens the tap of the link with its MAC |
| `test/e2e/routed_test.go` | a Cloud Hypervisor and a Firecracker microVM boot on a routed network, answer a ping from the VRF, keep answering while flintlockd is stopped, are adopted by the next flintlockd, and leave nothing behind when deleted |
