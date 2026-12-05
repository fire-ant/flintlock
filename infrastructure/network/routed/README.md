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
| Addresses | from the API; IPv4 tested, IPv6 generated but not tested in a guest |
| A guest network that every distribution configures | yes, with a gateway in the prefix of the guests: checked with six distributions in [`hack/demo/routed-renderers`](../../../hack/demo/routed-renderers/README.md) |
| DHCP for the guest | yes, IPv4, answered by the link; Cloud Hypervisor and Firecracker guests in the e2e |
| Interfaces of a microVM on a routed network | one, the routed one |
| Pinning in bpffs and adoption after a restart | yes |
| Replacing the programs on an upgrade, make-before-break | yes, in chaindrive's `Adopt`; not run across two real builds of flintlockd |
| Removing the links and pins of microVMs that no longer exist, at start | yes |
| Addresses from a CNI IPAM plugin, chained networks | no (ADR 1440) |

## Configuring a host

flintlockd gets its routed networks from flags:

```sh
flintlockd run \
  --routed-network infra=vrf-infra,mtu=1450,mark=0x10000/0xff0000,gateway=10.100.1.1/24 \
  --routed-network tenant-a=vrf-a,mark=0x20000,gateway=10.200.0.1/16 \
  --routed-pin-root /sys/fs/bpf/flintlock
```

| Option | Meaning |
| ------ | ------- |
| `NAME=VRF` | the name that interfaces give, and the VRF device of the network on the host, which must exist |
| `mtu=` | the MTU of the guests, such as the MTU of the overlay between hosts; none means the MTU of the link |
| `gateway=ADDRESS/PREFIX` | the IPv4 gateway of the guests, in the prefix of their addresses; see [The network of the guest](#the-network-of-the-guest). Without it, guests reach a link-local gateway, which not every distribution configures |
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

On a network with a gateway, the prefix of the address must be the one of the
network, and a gateway in the address, if it has one, must be the gateway of
the network. The link routes the single address to the guest either way.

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
- the provider does not report the routed network capability.

With `add_network_config` off, the guest must configure itself with DHCP,
which the link answers: the routed service refuses it, before it attaches
anything, on a network without a gateway.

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

On a network with a gateway, the guest gets an ordinary configuration, which
the network tool of every distribution handles: its address with the prefix
of the network, a default route through the gateway, and the MTU of the
network on its interface. flintlockd writes it in the network-config of
cloud-init:

```yaml
version: 2
ethernets:
  eth0:
    match:
      macaddress: "02:00:00:00:00:09"
    addresses: ["10.100.1.2/24"]
    mtu: 1450
    dhcp4: false
    dhcp6: false
    routes:
    - to: 0.0.0.0/0
      via: 10.100.1.1
```

The link makes it work without a shared network: the adapter on the tap
answers ARP for the gateway and for every other address of the prefix with
the MAC of the gateway, so the guest sends all its traffic to the host, which
routes it, also to other guests of the prefix. It never answers for an
address of the guest itself, so a probe of the guest for a conflict goes
unanswered. The gateway address answers ARP, not pings.

The link also answers DHCP of the guest, with its address, the prefix and
gateway, the DNS servers of the address and the MTU. A guest without the
network-config of flintlockd, or without cloud-init, can configure itself
with the DHCP client of its distribution; the e2e does that with a
network-config of the caller that asks for DHCP on the interface by its MAC.
The fallback of cloud-init is no help on every kernel: it takes the first
interface with a carrier, which can be a `dummy0` that the kernel makes.

The gateway and MTU of a guest are recorded in the status of its interface
when it is attached first, and stay for its life: a later change of the
network applies to new microVMs, and the link of a running guest is adopted
as the guest knows it.

[`hack/demo/routed-renderers`](../../../hack/demo/routed-renderers/README.md)
renders this network-config with the cloud-init of six distributions,
applies it with their tools, and reads the result from the kernel:

| Distribution | Tool | With a gateway | Link-local |
| ------------ | ---- | -------------- | ---------- |
| Ubuntu 24.04 | netplan, systemd-networkd | pass | pass |
| Debian 13 | systemd-networkd | pass | no default route |
| Debian 13 | ifupdown | pass | no default route |
| Fedora 42 | NetworkManager | pass | pass |
| Rocky Linux 9 | NetworkManager, from sysconfig files | pass | no MTU on the route |
| Alpine 3.22 | ifupdown-ng | pass | no default route |

On a network without a gateway, an IPv4 guest gets a single address and an
on-link default route through the link-local gateway, 169.254.1.1, with the
MTU on the route, which only some tools configure, as the table shows. An
IPv6 guest gets a single address and a default route through fe80::1, which
is on its link as any link-local address is, with the MTU on its interface;
IPv6 has no DHCP from the link.

Cloud Hypervisor puts the network-config on its cloud-init disk, and
Firecracker on the kernel command line, as for other interfaces.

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
    Adopt --> Held: completely pinned at this layout, the programs of this version in place
    Adopt --> Replaced: not completely pinned, or another layout
    Replaced --> Held: a new instance, make before break
    Adopt --> Refused: devices, routes, frozen configuration or maps differ, and its primary is there
    Adopt --> Build: its primary is gone, and the stale pins go
    Build --> Held: Create, pinned
    Held --> [*]: Detach removes the pins and the link
    Refused --> Refused: the error names what differs, the link is left as it is
```

Adopt, in chaindrive, has three outcomes:

- **Take over** a link that is completely pinned at the layout of this
  version. The programs of this version take the place of those that differ,
  each with an atomic update of its link, so an upgraded flintlockd runs its
  own programs and the guest keeps its connections and the maps their state.
- **Replace** a link that is not completely pinned, or is pinned at another
  layout. A new instance of the programs and maps is attached in front of the
  old one, pinned beside it, and then takes the place of its pins. The flows
  of the old instance are lost.
- **Refuse** a link whose devices, routes, frozen configuration (the MAC of
  the guest, its tenant mark, the indexes of its devices) or maps are not what
  the microVM needs. It is never removed to recover, since the VMM of a
  running microVM uses it.

When flintlockd starts, before its API and controllers run, it lists the
microVMs in its repository and sweeps the links of those that are not in it:
the link, its pins and the namespace. Such links are left by a delete that
stopped part way. A microVM marked deleted counts as live, since its delete
detaches it, and a failure to list sweeps nothing, since a wrong empty list
would cut off every running microVM.

Pinning is split between the two packages:

| | chaindrive: how | flintlock: where and when |
| - | --------------- | ------------------------- |
| Pinning | what to pin and its names, refusing a directory that is not a bpffs or holds a link | the pin root, and one directory for each microVM |
| Adoption | loading the pins and checking them | when to adopt, build again or refuse |
| Removal | removing the pins in `Delete` and in the undo of `Create` | removing the pins of a deleted microVM; never the pin root for a microVM without a UID |
| Upgrades | the layout version in the pin directory, replacing the programs of an adopted link, and replacing an instance of another layout make before break | none: a new flintlockd upgrades each link when it adopts it |
| Leftovers | listing the pin directories of a pin root | sweeping those of microVMs that are not in the repository, when it starts |

## Limits

- **One routed interface** for each microVM, with no other interface.
- **Static addresses.** Addresses from a CNI IPAM plugin are in ADR 1440, not
  in the spike.
- **Upgrades are tested within chaindrive**, with programs of another version
  made by a test seam, not with two real builds of flintlockd.
- **A replacement loses the flows** of the old instance: replies to
  connections that the guest opened before it may be dropped, under an egress
  policy that passes only replies.
- **A link that is gone under a running microVM**, such as one an operator
  deleted, is built again in a new namespace, but the VMM stays on the tap of
  the old one until the microVM is created again.
- **IPv6 is static only**: a single address and fe80::1 from the
  network-config of flintlockd, without DHCP or router advertisements.
- **The gateway answers ARP, not pings**, and DHCP gives one IPv4 address.

## Tests

| Test | What it shows |
| ---- | ------------- |
| `service_linux_test.go` | attach, detach, adoption after a restart, a refused adoption, a link built again after its primary went, detach after a restart, and the sweep; in a network and mount namespace of their own, with a bpffs of their own |
| `chaindrive/pin_linux_test.go` | a released link keeps enforcing; adoption that keeps, upgrades, replaces or refuses; a replacement stopped part way, in which the new programs in front decide, and that the next adoption ends |
| `internal/command/run/sweep_test.go` | the sweep keeps microVMs marked deleted, and sweeps nothing when the list fails |
| `guest_linux_test.go` | the gateway, MTU and DNS servers of a guest, kept for its life, and the refusals of an address or gateway of the API that disagree with the network, and of a guest that needs DHCP on a network without a gateway |
| `core/steps/network/routed_test.go` | the attach and detach steps, the MAC, gateway and MTU kept for a link built again |
| `chaindrive/gateway_*_test.go` | the ARP and DHCP answers of the adapter, frame by frame; two guests of one prefix on one host; udhcpc and dhcpcd in guests without addresses |
| `hack/demo/routed-renderers` | the network-config of a guest, rendered and applied with the tools of six distributions |
| `core/plans/microvm_routed_test.go` | the steps of the plans, and the microVMs that the create plan refuses |
| `infrastructure/microvm/*/routed_test.go`, `create_test.go` | each VMM starts in the namespace and opens the tap of the link with its MAC |
| `test/e2e/routed_test.go` | Cloud Hypervisor and Firecracker microVMs boot on a routed network with a gateway, with the network-config of flintlockd and with DHCP, answer a ping from the VRF, keep answering while flintlockd is stopped, are adopted by the next flintlockd, and leave nothing behind when deleted |
