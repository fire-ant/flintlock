# Networks of microVMs in flintlockd: routed and bridged

This package, `links`, is the link service of ADR 1440 (`ports.LinkService`),
in the spike of ADRs 1433 to 1440. It attaches a network interface of a
microVM to a network of the host: it makes a network namespace for the
microVM, and builds a link of [`chaindrive`](../chaindrive/README.md) in it.
The link is the tap that the VMM opens, a netkit pair to the host, and the
eBPF programs that enforce the policy of the microVM. A network is of a kind,
whose provider connects the link to it:

| Kind | Flag | Provider | The link |
| --- | --- | --- | --- |
| routed | `--routed-network` | `routed_linux.go` | in a VRF, with a host route to the guest |
| bridged | `--bridged-network` | `bridged_linux.go` | a port of a bridge (see [Bridged networks](#bridged-networks)) |

The rest of the life of a link is the same for both kinds, in
`service_linux.go`: its namespace, its pins and adoption, its egress policy
and rate limit, its state and drop events, and, on a bridged network, the
learning of the addresses of its guest. The attach, policy and detach steps
of a microVM (`core/steps/network/link_*.go`) and the API do not depend on the
kind.

The same link and the same programs serve Cloud Hypervisor and Firecracker:
the VMM only opens the tap, so the enforcement does not depend on the VMM.

What is in the spike:

| Area | In the spike |
| ---- | ------------ |
| Routed networks on the host, from flags | yes |
| A field in the API that names the network | yes: `network`, with `group`, `shared_addresses` and `routed_prefixes` (ADR 1436) |
| Cloud Hypervisor and Firecracker | yes, both in the e2e on Linux 7.2 |
| Addresses | from the API, or allocated by the network with `allocate`; IPv4 tested, IPv6 generated but not tested in a guest |
| A guest network that every distribution configures | yes, with a gateway in the prefix of the guests: checked with six distributions in [`hack/demo/routed-renderers`](../../../hack/demo/routed-renderers/README.md) |
| DHCP for the guest | yes, IPv4, answered by the link; Cloud Hypervisor and Firecracker guests in the e2e |
| Interfaces of a microVM on a routed network | one, the routed one |
| An egress policy for each network, with DNS servers | yes: `egress=none\|internet\|allow`, `allow=`, `deny=`, `dns=` |
| Reaching the internet from addresses that the outside does not route | yes: `masquerade=`, source NAT in eBPF, IPv4; Cloud Hypervisor and Firecracker guests in the e2e |
| Pinning in bpffs and adoption after a restart | yes |
| Replacing the programs on an upgrade, make-before-break | yes, in chaindrive's `Adopt`; not run across two real builds of flintlockd |
| Removing the links and pins of microVMs that no longer exist, at start | yes |
| Bridged networks, with the same links and policy on a bridge | yes: `--bridged-network`; Cloud Hypervisor and Firecracker guests in the e2e |
| Addresses from a CNI IPAM plugin, chained networks | no (ADR 1440) |

## Configuring a host

flintlockd gets its routed networks from flags:

```sh
flintlockd run \
  --routed-network infra=vrf-infra,mtu=1450,mark=0x10000/0xff0000,gateway=10.100.1.1/24 \
  --routed-network tenant-a=vrf-a,mark=0x20000,gateway=10.200.0.1/16 \
  --link-pin-root /sys/fs/bpf/flintlock
```

| Option | Meaning |
| ------ | ------- |
| `NAME=VRF` | the name that interfaces give, and the VRF device of the network on the host, which must exist |
| `mtu=` | the MTU of the guests, such as the MTU of the overlay between hosts; none means the MTU of the link |
| `gateway=ADDRESS/PREFIX` | the IPv4 gateway of the guests, in the prefix of their addresses; see [The network of the guest](#the-network-of-the-guest). IPv4 guests need it: a network without it takes IPv6 guests only, whose gateway is fe80::1 |
| `mark=VALUE[/MASK]` | the tenant mark of the network (ADR 1437); the mask defaults to `0xff0000` |
| `egress=none\|internet\|allow` | the egress policy of the guests: nothing at all, public addresses only, or only what `allow=` gives. Without it there is no policy, and everything but the metadata services passes |
| `allow=PREFIX[:PROTO:FIRST[-LAST][+...]]` | a destination of the policy, such as `allow=203.0.113.10/32:tcp:443`, repeated; with `internet`, an exception to the ranges it denies |
| `deny=PREFIX` | a destination that the policy drops, also for replies, repeated |
| `dns=ADDRESS` | a DNS server of the guests, repeated: DHCP and the network-config give it, and `internet` and `allow` let UDP and TCP 53 to it through |
| `allocate` | give an interface without an address the first free address of the prefix of the gateway; needs `gateway=` |
| `dnsproxy=ADDRESS` | serve DNS for the guests at ADDRESS, an address of the VRF, which they get as their resolver; needed for allow rules by name. See [Rules by name](#rules-by-name) |
| `upstream=ADDRESS[:PORT]` | a resolver that the DNS proxy forwards to, repeated; none means the nameservers of `/etc/resolv.conf` of the host |
| `prefix6=PREFIX` | an IPv6 prefix of the guests: `allocate` gives each new guest a /128 of it too, and a `masquerade=` uplink forwards their IPv6 without NAT; needs `allocate` |
| `ingress=any\|replies` | `replies` lets the guests get only replies to the connections that they opened, and the ICMP errors about them; `any`, the default, takes anything that reaches the link |
| `masquerade=UPLINK[@ADDRESS]` | send what the guests send to the outside from ADDRESS, or the first IPv4 address of UPLINK; needs `gateway=`, and one network for each uplink. See [Sandboxes](#sandboxes) |
| `--link-pin-root` | the directory in a bpffs that the links are pinned in, one directory for each microVM, named by its UID |

The host also needs Linux 6.8 or later with netkit and VRF support, a bpffs
at the pin root, and a routing agent that announces the routes of the VRF to
the fabric, if microVMs on other hosts must reach the network (ADR 1436; see
[`hack/demo/routed-evpn`](../../../hack/demo/routed-evpn/README.md)).

A microVM asks for a routed network with a tap interface that names it, and a
static address, unless the network allocates one:

```json
{
  "device_id": "eth0",
  "type": "TAP",
  "address": { "address": "10.100.1.2/24" },
  "network": "infra"
}
```

The prefix of an IPv4 address must be the one of the network, and a gateway
in the address, if it has one, must be the gateway of the network. The link
routes the single address to the guest. An interface on a network has no
bridge name in its overrides.

`ServerInfo` lists the networks of the host, with their mode, gateway, and
what they offer: allocation, IPv6, a masquerade, a DNS proxy, their egress
policy and replies only. A flintlockd from before networks ignores the
`network` of an interface and gives it a plain tap without a policy, and it
lists no networks, so a client checks that the network is listed before it
relies on its policy.

### Groups, shared addresses and routed prefixes

The nodes of a cluster share virtual IPs, such as the endpoint of the control
plane, and route prefixes of their own, such as their pod networks (ADR 1436):

```json
{
  "device_id": "eth0",
  "type": "TAP",
  "address": { "address": "10.100.1.2/24" },
  "network": "infra",
  "group": "cluster-a",
  "shared_addresses": ["10.100.1.100"],
  "routed_prefixes": ["10.244.1.0/24"]
}
```

| Field | What the link does |
| ----- | ------------------ |
| `routed_prefixes` | routes each prefix to the guest in the VRF, and lets the guest send from it; a prefix that another link of the VRF routes is refused |
| `shared_addresses` | lets the guest send from each address, and answers its ordinary ARP request for it, so a node that does not hold the address reaches it through the host; the route belongs to whoever moves the address, such as a routing agent that learns it from the guest over BGP |
| `group` | the microVMs that may share addresses: flintlockd refuses a microVM whose shared address a microVM of another group has on the same network of the host |

```mermaid
flowchart LR
    subgraph host["Host, VRF infra"]
        cp1["cp-1 10.100.1.2<br/>group cluster-a<br/>shared 10.100.1.100<br/>routed 10.244.1.0/24"]
        cp2["cp-2 10.100.1.3<br/>group cluster-a<br/>shared 10.100.1.100<br/>routed 10.244.2.0/24"]
        agent["routing agent<br/>moves the route of 10.100.1.100"]
    end
    cp1 -- "10.244.1.0/24 (flintlockd)" --- host
    cp2 -- "10.244.2.0/24 (flintlockd)" --- host
    agent -. "10.100.1.100 to the holder" .-> cp1
```

The fields are fixed for the life of the microVM: they are frozen in its
link. A group is checked on this host only; the layer above flintlock owns
groups across hosts. A network that allocates refuses shared addresses and
routed prefixes in the prefix of its gateway, which it could give to another
guest.

## The egress policy of an interface

An interface can have an egress policy of its own, in place of the policy of
its network, and `UpdateNetworkPolicy` changes it while the microVM runs:

```json
{
  "device_id": "eth0",
  "type": "TAP",
  "network": "sandbox",
  "egress": {
    "mode": "ALLOW",
    "allow": [{ "prefix": "203.0.113.10/32", "ports": [{ "protocol": "TCP", "first": 443 }] }]
  }
}
```

```
PUT /v1alpha1/microvm/{uid}/interface/eth0/policy
{ "egress": { "mode": "NONE" } }
```

Mode `NETWORK` goes back to the policy of the network. An update changes what
it has: without `egress`, the policy stays as it is, and the same goes for
`rate_limit`. The DNS servers of the
network stay reachable on port 53 with any mode but `NONE`.

```mermaid
sequenceDiagram
    participant C as caller
    participant A as flintlockd API
    participant R as repository
    participant P as reconcile plan
    participant S as routed service
    participant L as link (chaindrive)
    C->>A: UpdateNetworkPolicy(uid, eth0, policy)
    A->>A: validate the policy
    A->>R: save the spec with the policy
    A-->>C: the microVM, with the new spec
    A->>P: microVM updated
    P->>P: the policy of the link differs from the spec
    P->>S: UpdateEgress(primary, policy)
    S->>L: UpdateEgress: the rules, in an order that never passes more than both
    P->>R: record the policy in the status
```

The policy is saved before the link gets it. A crash after the save, before
or after the link got it, loses nothing: the next flintlockd adopts the link
with the policy of the spec, whatever rules the link had. The new policy
applies to the next packet that the guest sends, on connections that it
opened before too. Its replies to connections that peers opened to it pass
with `INTERNET` and `ALLOW`, unless a deny drops them; `NONE` drops them too.

## Observing the traffic of a microVM

What the links and masquerades keep of their traffic (see
[chaindrive](../chaindrive/README.md#observing-a-link)) is read from their
pins, so it needs no adoption and keeps coming while flintlockd is stopped.

**Metrics.** `flintlock-metrics serve --link-pin-root DIR` serves Prometheus
metrics at `/network`, with the labels `uid`, `namespace`, `name`,
`interface` and `network`:

| Metric | What |
| ------ | ---- |
| `flintlock_network_packets_total{counter}` | packets and frames by counter, such as `out_pass`, `out_drop_denied`, `in_forward` |
| `flintlock_network_bytes_total{direction}` | bytes that the guest sent (`out`) and got (`in`) |
| `flintlock_network_flows`, `flintlock_network_flows_capacity` | connections that peers opened to the guest, and how many the link tracks before the oldest go |
| `flintlock_network_events_missed_total{outcome}` | drop events that the budget left out (`skipped`) or a full buffer lost (`lost`) |
| `flintlock_masquerade_connections`, `flintlock_masquerade_connections_capacity` | by `network`: the connections that the masquerade maps, and how many before the oldest go |
| `flintlock_masquerade_packets_total{counter}` | by `network`: replies sent back to guests (`nat_in`), and packets for its address that no connection matched (`nat_in_miss`) |

A table near its capacity drops the state of its oldest connections, so its
fill is the alert to watch before connections break.

**Connection state.** `GetNetworkState` (`GET /v1alpha1/microvm/{uid}/network`)
returns the counters of the link of each interface, and the connections it
tracks: those that peers opened (`INBOUND`) and those of the guest through
the masquerade (`MASQUERADE`, with the port of the masquerade), each with the
time since its last packet.

**Drops.** `WatchNetworkEvents` streams each drop as it happens: the reason
(the name of its counter), the direction, the protocol and the addresses. A
link sends at most 256 a second; the rest are counted.

```
reason=out_drop_blocked direction=out protocol=tcp source=100.64.0.2:41000 destination=9.9.9.9:8080
```

### Rules by name

An allow rule can name a destination instead of a prefix, such as
`api.example.com` or `*.example.com` for the names under it, in the
`fqdn` of a rule of the API, or as `allow=api.example.com:tcp:443` of a
network:

```json
"egress": { "mode": "ALLOW", "allow": [
  { "fqdn": "api.example.com", "ports": [{ "protocol": "TCP", "first": 443 }] }
] }
```

The guest reaches the addresses that it resolves the name to, for the ports
of the rule, until their time to live runs out. That needs the DNS proxy of
the network (`dnsproxy=`), which the guests get as their resolver:

```mermaid
sequenceDiagram
    participant G as guest
    participant P as DNS proxy (flintlockd)
    participant U as upstream resolver
    participant L as link (learned map)
    G->>P: api.example.com A?
    P->>U: api.example.com A?
    U-->>P: 203.0.113.10, TTL 60
    P->>P: a rule of the guest allows the name
    P->>L: learn 203.0.113.10, tcp/443, 65 s
    P-->>G: 203.0.113.10
    G->>L: tcp to 203.0.113.10:443
    L->>L: guest_out passes it until the time runs out
```

The proxy learns before it answers, so the first connection of the guest
passes. A block, such as of the metadata services, decides before what a
guest learned. What a link learned is pinned with it: while flintlockd is
stopped, the guests keep reaching the addresses they learned until their
time runs out, but new lookups get no answer. Each link learns at most 4096
addresses, and the oldest go first. A guest that resolves with another
resolver, or connects to an address it did not resolve with the proxy, does
not reach it.

## The rate limit of an interface

An interface can have a rate limit, which `UpdateNetworkPolicy` changes while
the microVM runs, without its egress policy when the request has none:

```json
{
  "device_id": "eth0",
  "type": "TAP",
  "network": "sandbox",
  "rate_limit": {
    "egress_bits_per_second": 100000000,
    "ingress_bits_per_second": 400000000,
    "egress_packets_per_second": 20000,
    "new_connections_per_second": 50
  }
}
```

Bandwidth is paced, not policed: each packet leaves at the earliest time that
its limit allows, so TCP slows down to it as to any bottleneck, and only a
packet that would leave more than two seconds ahead is dropped. A bandwidth
is at least 262144 bits a second. Packets and new connections a second are
token buckets that hold a second of them. A rate limit of zeros lifts it.
`flintlock_network_packets_total{counter="rate_drop_..."}` counts what the
limits drop, and `WatchNetworkEvents` shows it (see
[chaindrive](../chaindrive/README.md#limits-of-a-guest)).

## Port forwards of an interface

An interface on a network with a masquerade can forward ports of the address
of the masquerade to its guest, for a guest that serves something to the
internet while it gets replies only otherwise:

```json
{
  "device_id": "eth0",
  "type": "TAP",
  "network": "sandbox",
  "port_forwards": [
    {"protocol": "TCP", "port": 30080, "guest_port": 8000}
  ]
}
```

flintlockd refuses a port that another microVM on the same network of the
host forwards, a port twice, and port forwards on a network without a
masquerade or for a guest without an IPv4 address. The masquerade refuses,
at the attach, a port of the host's own address in its local port range or
that a socket of the host has. The forwards go with the microVM, and are
pinned with the masquerade, so they live through a restart of flintlockd.
They are set when the microVM is created; `UpdateNetworkPolicy` does not
change them (see
[chaindrive](../chaindrive/README.md#port-forwards)).

## Bridged networks

A bridged network links the guests to a bridge of the host instead of a VRF:
the guests are on its segment, with its other hosts, routers and DHCP
servers, as for a CI runner that needs the caches and services of a lab
network, or the bare-metal nodes of a cluster on one VLAN. Its links are
those of a routed network, pinned and adopted in the same way, with the same
egress policy, rate limits, replies only, state and events; the programs on
the link check what a guest of a segment can claim instead (see
[chaindrive](../chaindrive/README.md#routed-and-bridged-segments)):

```sh
flintlockd run \
  --bridged-network ci=br-ci,gateway=10.2.0.1/24,egress=allow,allow=10.2.0.0/24,allow=0.0.0.0/0:tcp:443,ingress=replies
```

`NAME=BRIDGE` names the network and its bridge, which must exist; its
options are those of a routed network that apply to a segment:

- **`gateway=`** is the router of the segment, which the guests get as their
  default route, with the prefix of their addresses. The link does not
  answer for it: the router does. Without it, the guests get no default
  route from flintlockd.
- **`mtu=`**, **`mark=`**, **`egress=`**, **`allow=`** and **`deny=`** by
  prefix, **`dns=`** and **`ingress=replies`** are those of a routed network.

flintlockd refuses `allocate`, `masquerade`, `prefix6`, `dnsproxy` and
`upstream`, and allow rules by name, which need a DNS proxy: on a segment,
the router and the servers of the segment do that. A network name is unique
across `--routed-network` and `--bridged-network`, and the interfaces name
it as any network, with `network`.

A guest has the static address of its interface, with its prefix: the link
lets it send from that address, its shared addresses and its routed
prefixes, and claim them in ARP and neighbour discovery, and nothing else,
unless it learns its addresses.
flintlockd refuses a microVM whose static address or MAC another microVM on
the same network of the host has, since on a segment nothing else would
catch it: the other guest would lose its traffic. A guest that configures
itself, without the network-config of flintlockd, may take its address from
a DHCP server of the segment, which must give it the address of its spec.

The guest gets its address with the prefix of the API, a default route
through `gateway`, or through the gateway of its address, and its DNS
servers. An IPv6 guest learns its router from the advertisements of the
segment. A Firecracker guest reaches its metadata service as on a routed
network.

### Learning the addresses of a guest

On a segment of one tenant, a guest can take its addresses from the segment,
with DHCP and SLAAC, instead of from the API (ADR 1438). The interface names
the prefixes that it learns addresses of, and then needs no address of its
own:

```json
{
  "device_id": "eth0",
  "type": "TAP",
  "network": "ci",
  "learn_prefixes": ["10.2.0.0/24", "2001:db8:2::/64"]
}
```

flintlockd configures the guest with DHCP for an IPv4 prefix and router
advertisements for an IPv6 one. When the guest uses an address of them, the
link drops it and reports the claim; flintlockd probes the guest for the
address, through its link only, and binds it when the guest answers, within
two seconds. It never binds:

- the unspecified, loopback, multicast, broadcast and link-local addresses,
  and IPv4-mapped IPv6 addresses;
- the network address of a prefix to learn, and the broadcast address of an
  IPv4 one;
- the gateway and the DNS servers of the network, and the DNS servers of the
  interface;
- an address that another microVM of the network on this host has, as its
  own or learned.

The same rules hold for the static and shared addresses of a bridged guest:
flintlockd refuses a microVM whose address is the gateway or a DNS server of
the network, the network or broadcast address of its prefix, or an address
that another guest of the network learned.

A guest learns at most 16 addresses, and flintlockd waits for at most 4
probes of a guest at once and probes an address again after five seconds, so
a guest that claims many cannot keep it busy. `GetNetworkState` lists what
the guest learned, as `learned_addresses`, and flintlockd logs each. Prefixes
to learn need a bridged network: a routed network routes the addresses of its
guests, and learns none.

## The filter of an uplink

`--uplink-filter` puts an XDP filter on an uplink of the host (see
[chaindrive](../chaindrive/README.md#the-filter-of-an-uplink)): it drops
what comes from blocked sources, and TCP SYNs over a rate, before the stack
and the masquerade see them, such as for a host whose uplink faces the
internet:

```sh
flintlockd run \
  --uplink-filter eth0,block=198.51.100.0/24,block=2001:db8:bad::/48,syn-source=50,syn-destination=2000
```

- `UPLINK` is the device; `mode=native` (the default) attaches it in its
  driver, `mode=generic` to any device. flintlockd does not fall back from one
  to the other: an uplink whose driver has no XDP needs `mode=generic`.
- `block=PREFIX`, repeated, are the blocked sources.
- `syn-source=RATE` is the TCP SYNs a second of a source, an IPv4 address or
  an IPv6 /64; `syn-destination=RATE` the SYNs a second to an address and
  port of the host, from all sources. Under a flood from spoofed sources, the
  limit of a destination drops the SYNs of real clients too, as any limit
  that a spoofed source cannot evade must.

flintlockd puts the filters in place when it starts, before it serves, and
refuses to start if it cannot, rather than run without the filter it was
given. The filter is pinned under the pin root as `_filter-UPLINK`, so it
keeps filtering while flintlockd is stopped; flintlockd started again takes
it over, and puts the blocklist and limits of its flags in place. Started
without the flag, flintlockd takes the filter off the uplink. By hand:
`rm -r /sys/fs/bpf/flintlock/_filter-UPLINK`. flintlockd refuses an uplink
with an XDP program of another owner. flintlock-metrics counts what it
passed and dropped, as `flintlock_uplink_filter_packets_total`.

## Privileges

flintlockd runs as root, and `flintlockd.service` gives it every
capability. [`hack/systemd/flintlockd.service.d/capabilities.conf`](../../../hack/systemd/flintlockd.service.d/capabilities.conf)
is an opt-in drop-in that bounds it, and the VMMs and helpers that it starts,
which inherit the bound, to:

| Capability | For |
| --- | --- |
| `CAP_SYS_ADMIN` | mounts, the network namespaces of the microVMs, and the pins of their links in bpffs |
| `CAP_NET_ADMIN` | netlink, the netkit pairs and taps, and attaching tcx and XDP programs |
| `CAP_NET_RAW` | the packet socket of the probes of learned addresses |
| `CAP_BPF` | loading the programs and maps |
| `CAP_SETGID` | dropping the supplementary groups of the VMMs that it starts |

and, on a host with virtiofs volumes, to those of virtiofsd, which it starts
for them:

| Capability | For |
| --- | --- |
| `CAP_SYS_CHROOT` | the chroot of virtiofsd into the share |
| `CAP_SETPCAP` | setting the bounding set of virtiofsd |
| `CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_FSETID`, `CAP_SETUID`, `CAP_MKNOD`, `CAP_SETFCAP` | the defaults of virtiofsd, to serve the files of the share as their owners |

flintlockd keeps `CAP_SYS_ADMIN`, so the drop-in bounds what it can do rather
than make it least-privileged. The set comes from a trace of the capability
checks of flintlockd and its children during the e2e suite, and the suite
passes under exactly that set, with `NoNewPrivileges`, for every test but the
overlay boot, which runs mkfs.erofs and was not run. Each part is needed:
without `CAP_SETGID`, no VMM starts; without `CAP_SYS_CHROOT`, `CAP_SETPCAP`
or the defaults of virtiofsd, virtiofsd exits and the microVM with it.
`CAP_PERFMON` and `CAP_SYSLOG` are checked but not needed.

[`hack/systemd/flintlock-metrics.service`](../../../hack/systemd/flintlock-metrics.service)
runs flintlock-metrics as root with no capability at all: opening a pin is a
check of the permissions of the file, which root owns, and since Linux 5.19
`kernel.unprivileged_bpf_disabled` only limits loading programs and creating
maps. The e2e pass with flintlock-metrics under an empty bounding set on
Linux 7.2.

The eBPF objects are embedded in the binaries of flintlockd, so they are as
trusted as the binaries. A recent kernel can check a signature of a BPF loader
(Linux 7.2 has the fields; a BPF LSM policy has to require it), but that
loader is a light skeleton of libbpf, and cilium/ebpf, which flintlockd loads its
programs with, has no way to load signed programs: the objects are not
signed.

## Sandboxes

An agent sandbox needs the internet, or a few APIs, and nothing else: no
peers, no other sandboxes, nobody that opens a connection to it. A routed
network gives that with a few options and nothing outside flintlockd but the
uplink of the host:

```sh
flintlockd run \
  --routed-network sandbox=vrf-sandbox,gateway=100.64.0.1/16,allocate,prefix6=2001:db8:1:1:ff::/80,egress=internet,ingress=replies,dns=1.1.1.1,masquerade=eth0
```

The host needs:

- an unreachable default in the VRF, for IPv4 and, with `prefix6`, IPv6,
  which the masquerade takes what it would drop from, so the VRF's own
  routes and addresses stay in it:
  `ip -4 route add vrf vrf-sandbox unreachable default metric 4278198272`,
  and the same with `-6`;
- forwarding on the uplink, for IPv4 and, with `prefix6`, IPv6
  (`net.ipv6.conf.eth0.forwarding=1`, with `accept_ra=2` if the uplink
  takes its address from router advertisements).

flintlockd refuses the first attach on the network without them, with what
to set.

and an interface with no address:

```json
{
  "device_id": "eth0",
  "type": "TAP",
  "network": "sandbox"
}
```

```mermaid
flowchart LR
    subgraph ns["namespace of the microVM"]
        g["guest 100.64.0.2, 2001:db8:1:1:ff::1<br/>allocated"]
    end
    subgraph host["host"]
        out["guest_out<br/>egress=internet"]
        vrf["VRF vrf-sandbox<br/>routes of the guests,<br/>unreachable default"]
        nat["masquerade<br/>NAT maps, pinned"]
        up["eth0, the uplink<br/>192.0.2.1"]
        in["uplink_in<br/>NAT replies, IPv6,<br/>proxy NDP"]
        gin["guest_in<br/>replies only"]
    end
    net[("internet")]
    g --> out
    out -. "drop: private ranges,<br/>other sandboxes, the host" .-> vrf
    out -- "public IPv4" --> nat --> up --> net
    out -- "public IPv6, as it is" --> up
    net -- "replies" --> in --> gin --> g
    net -. "a new connection: dropped" .-> gin
```

- **`allocate`** gives each interface the first address of the prefix that
  no link of the network has. The routes that the links put in the VRF are
  the record, so nothing else keeps state, and a microVM whose status was
  lost gets the address of its link back.
- **`egress=internet`** passes public addresses only. The guest cannot
  reach the host, other sandboxes or anything in a private range; `allow=`
  adds exceptions, such as an internal API.
- **`dns=`** gives the guests a resolver over DHCP and in the network-config,
  and lets them reach it, even in a private range. `egress=none` cuts a guest
  off from its resolver too.
- **`prefix6=`** gives each new guest an IPv6 address of a global prefix as
  well, which needs no NAT: the uplink of the masquerade forwards it as it
  is, and answers the neighbour solicitations of its network for the
  guests, so the prefix can be part of the /64 of the uplink. Guests that
  configure themselves with DHCP get IPv4 only.
- **`ingress=replies`** lets nobody open a connection to the guests, from the
  internet over IPv6, from the VRF or from the host: they get the replies to
  their own connections, and the ICMP errors about them, only.
- **`masquerade=`** sends what the guests send to public addresses out of the
  uplink from its address, with source NAT in eBPF (see
  [chaindrive](../chaindrive/README.md#the-masquerade)). The first attach on
  the network builds it, and it is pinned under the pin root as
  `_masquerade-NAME`, so connections live through a restart of flintlockd.
  One program on the uplink serves every guest of the network, and only one
  network can masquerade out of an uplink: two would take the same ports.
  A detach makes the masquerade forget the connections of the link, through
  its pins, so a detach needs neither the uplink nor the network.

What the VRF routes, and the VRF's own addresses, stay in the VRF: a sandbox
network whose prefix the fabric carries, with an `allow=` for the guests of
other hosts, reaches them from the address of the guest, and only what the
unreachable default of the VRF would drop goes through the masquerade. In
mode `internet`, the network denies its own public prefixes, such as
`prefix6`, so its guests do not reach each other at their public
addresses.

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
which the link answers for IPv4 with a gateway: the routed service refuses
it, before it attaches anything, for an IPv6 guest.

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
unanswered, and answers for a shared address of its group only an ordinary
request, as from a node that does not hold it. The gateway address answers
ARP, not pings.

The link also answers DHCP of the guest, with its address, the prefix and
gateway, the DNS servers of the address and the MTU. A guest without the
network-config of flintlockd, or without cloud-init, can configure itself
with the DHCP client of its distribution; the e2e does that with a
network-config of the caller that asks for DHCP on the interface by its MAC.
The fallback of cloud-init is no help on every kernel: it takes the first
interface with a carrier, which can be a `dummy0` that the kernel makes.

The gateway, MTU, egress policy, DNS servers, masquerade and allocated
address of a guest are recorded in the status of its interface when it is
attached first, and stay for its life: they are frozen in its link, so a
later change of the network applies to new microVMs, and the link of a
running guest is adopted as the guest knows it. The masquerade is the
exception: a guest that has it needs it. When `masquerade=` is taken off a
network, its guests that have the masquerade are refused, with an error that
says so, until the option is back or they are created again, and the sweep
at start removes the masquerade from the uplink.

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

The Link-local column is a guest with a single address and an on-link
default route through the link-local gateway, 169.254.1.1, with the MTU on
the route, which only some tools configure, as the table shows. A routed
network therefore refuses an IPv4 guest without a gateway (ADR 1437); a link
recorded before that keeps the link-local gateway that it has. An IPv6 guest
gets a single address and a default route through fe80::1, which is on its
link as any link-local address is, with the MTU on its interface; IPv6 has
no DHCP from the link.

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
    Adopt --> Refused: devices, routes, frozen configuration or sources differ, and its primary is there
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
  the guest, its tenant mark, the indexes of its devices) or sources are not
  what the microVM needs. It is never removed to recover, since the VMM of a
  running microVM uses it.

Whichever the outcome, an adopted link gets the egress policy of the spec of
its interface, from whatever rules it had (see
[The egress policy of an interface](#the-egress-policy-of-an-interface)).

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
- **Addresses** are static or allocated by the host. Each host allocates on
  its own, so two hosts need prefixes of their own. The status of a microVM
  shows the addresses that its network allocated, in `address` and `address6`
  of each network interface.
  Addresses from a CNI IPAM plugin are in ADR 1440, not in the spike.
- **The masquerade drops fragments, ICMP errors and ICMP other than echo**,
  so path MTU discovery through it does not work: the MTU of the network must
  fit the path. IPv6 is forwarded without NAT instead, with `prefix6`; a
  guest with a static IPv6 address only gets no forwarding.
- **Replies only drops later fragments** of a reply, which have no ports to
  match: large UDP replies, such as some DNS answers, need TCP. The
  address of the masquerade is read from the uplink when the masquerade is
  built; if it changes, the network needs `masquerade=UPLINK@ADDRESS` or a
  restart of flintlockd, and connections through the old address are lost.
  A masquerade that is built again, as after its uplink was made again, has
  new maps, and the guests that are adopted after it use them. One built
  again over a masquerade of an older layout, as an upgrade does, shares its
  NAT and port forward maps, make before break, so its connections stay.
- **The NAT table is shared**: one LRU table of 65,536 connections for every
  guest of the masquerade, with no quota for each guest and no timeouts. A
  guest that opens many connections pushes out the oldest of the others.
- **Upgrades are tested with two real builds** in `TestE2EUpgrade`, from
  layout 10 to 11 and back, for routed links only. Bridged links, the
  masquerade and a crash during a replacement are tested within chaindrive,
  with a test seam for another version; an upgrade of the uplink filter is not
  tested.
- **A replacement keeps the flows** of the old instance by sharing its flow
  maps, when the instance has a layout from 6 to that of the build: a guest
  that gets replies only keeps its connections. A build before this one, or a
  replacement of a newer layout, starts with no flows, and the peer of a
  connection on which the guest only waits cannot reach it until the guest
  sends on it again.
- **A link that is gone under a running microVM**, such as one an operator
  deleted, is built again in a new namespace, but the VMM stays on the tap of
  the old one until the microVM is created again.
- **IPv6 is static only**: a single address and fe80::1 from the
  network-config of flintlockd, without DHCP or router advertisements.
- **The gateway answers ARP, not pings**, and DHCP gives one IPv4 address.
- **A bridged guest without prefixes to learn has static addresses only**:
  a DHCP server of the segment must give it the address of its spec, and an
  address that it takes with SLAAC reaches nobody. It may claim any
  link-local address in neighbour discovery, with its own MAC.
- **Learning is for a segment of one tenant** (ADR 1438): the probe shows
  that the guest holds an address, not that no other host of the segment
  does, which is for the DHCP server of the segment, or the duplicate
  detection of the guest, to decide. flintlockd checks the other microVMs of
  the network on this host only, and those of the links that it holds: right
  after it starts, until it has adopted every link, it does not check against
  the links that it has yet to adopt. DHCP snooping, which would let learning
  be used between tenants, is not done. A learned address has no lifetime: the
  guest keeps it while its link lives, the pins keep it through a restart of
  flintlockd, and a link that is built again learns again. While flintlockd
  is stopped, a guest learns nothing new; privacy addresses that change take
  one of the 16 places each. A link that another version of flintlockd
  pinned, with another layout, gets new maps on adoption, and its guest
  learns again.
- **The filter of an uplink is configured by flags**: a change of its
  blocklist or limits takes a restart of flintlockd, which keeps the filter in
  place across it. Tested on veth uplinks only, in both modes.
- **Give a bridge a fixed MAC**, or it takes the lowest MAC of its ports,
  which changes as links come and go.
- **Port forwards are IPv4, TCP and UDP**, fixed at creation, and do not
  hairpin: neither the host nor a guest reaches a forward at the address of
  the masquerade.

## Tests

| Test | What it shows |
| ---- | ------------- |
| `service_linux_test.go` | attach, detach, adoption after a restart, a refused adoption, a link built again after its primary went, detach after a restart, and the sweep; allocation, also concurrent and after a lost status; the masquerade built with the first attach, kept by the sweep and a detach, taken over after a restart, not built by a detach, forgotten through its pins with the uplink gone, refused and swept once the network has none; shared addresses and routed prefixes; the egress policy of the spec on attach, update and adoption; the state of a link and its drops, to two watchers that share one reader; in a network and mount namespace of their own, with a bpffs of their own; an IPv4 guest refused on a routed network without a gateway, an IPv6 one attached, and a recorded IPv4 link adopted |
| `chaindrive/observe_integration_linux_test.go` | drop events with their reason and addresses, flows, bytes either way, the budget of events under a flood, and the connections of a guest through the masquerade with their idle times, all read from the pins |
| `chaindrive/masquerade_integration_linux_test.go` | TCP, UDP and ping through the masquerade, isolation, two guests with one source port, forgetting a link through the masquerade and through its pins, connections through an adoption, a link that takes the maps of a masquerade built again, connections through a masquerade built again over an older layout and lost over a newer one, and destinations that the VRF routes staying in it |
| `chaindrive/pin_linux_test.go` | a released link keeps enforcing; adoption that keeps, upgrades, replaces or refuses; a replacement stopped part way, in which the new programs in front decide, and that the next adoption ends |
| `internal/command/run/sweep_test.go` | the sweep keeps microVMs marked deleted, and sweeps nothing when the list fails |
| `learn_linux_test.go`, `learn_internal_linux_test.go` | the learner against a guest played on the tap of its link: it learns, refuses the infrastructure and the addresses of other guests, and learns for an adopted link; the addresses never bound, the probe window, the retry and the caps |
| `chaindrive/bridged_*_test.go`, `chaindrive/learn_integration_linux_test.go` | the guards of a bridged link frame by frame, two guests and a router on a bridge, adoption and pacing; claims, probes and binding of learned addresses |
| `guest_linux_test.go` | the gateway, MTU and DNS servers of a guest, kept for its life, and the refusals of an address or gateway of the API that disagree with the network, and of a guest that needs DHCP on a network without a gateway |
| `core/steps/network/link_test.go` | the attach, policy and detach steps, the MAC, gateway and MTU kept for a link built again |
| `chaindrive/gateway_*_test.go` | the ARP and DHCP answers of the adapter, frame by frame; two guests of one prefix on one host; udhcpc and dhcpcd in guests without addresses |
| `hack/demo/routed-renderers` | the network-config of a guest, rendered and applied with the tools of six distributions |
| `core/plans/microvm_link_test.go` | the steps of the plans, and the microVMs that the create plan refuses |
| `config_test.go`, `infrastructure/grpc/server_test.go` | what `ServerInfo` shows of the networks of the host |
| `infrastructure/microvm/*/link_test.go`, `create_test.go` | each VMM starts in the namespace and opens the tap of the link with its MAC |
| `test/e2e/routed_sandbox_test.go` | Cloud Hypervisor and Firecracker guests on a sandbox network get an allocated address, which the status of the microVM shows also after flintlockd adopts the link, and download and upload 8 MiB through the masquerade to a server behind the uplink, which sees the address of the uplink only; while flintlockd is stopped and after it adopts the link. `GetNetworkState` shows the bytes and the connection through the masquerade, flintlock-metrics serves the bytes also while flintlockd is stopped, and `WatchNetworkEvents` shows the drops of a guest that `UpdateNetworkPolicy` cut off |
| `test/e2e/bridged_test.go` | Cloud Hypervisor and Firecracker guests on a bridged network: static, configured by the DHCP server of the segment, and learning their addresses from DHCP and SLAAC, across a restart of flintlockd |
| `test/e2e/upgrade_test.go` | a link of a Cloud Hypervisor and a Firecracker microVM through two builds of flintlockd, from layout 10 to 11, back and up again: each build replaces the link, with new maps, the pins of that build and nothing else, and each hook runs the program of its pin only; the guest reaches the host after each change, and the test logs whether it kept its connection, which a replacement may cost on a network that takes replies only |
| `test/e2e/routed_test.go` | Cloud Hypervisor and Firecracker microVMs boot on a routed network with a gateway, with the network-config of flintlockd and with DHCP, answer a ping from the VRF, keep answering while flintlockd is stopped, are adopted by the next flintlockd, and leave nothing behind when deleted; `ServerInfo` lists the network |
