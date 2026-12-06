# chaindrive: the network link of a microVM

This package is a spike of the design in ADRs 1433, 1434, 1436, 1437, 1438
and 1439 (draft PR #1435). It builds the link of one microVM in a **routed
segment**: an L3 netkit pair, eBPF programs for the adapter and the policy,
and host routes in the VRF of the tenant. This page explains the pieces, the
use cases they serve, and how a routed segment compares with a bridged one.

What the spike covers and what it does not:

| Area | ADR | In this spike |
| ---- | --- | ------------- |
| eBPF policy on netkit, one program per direction | 1433, 1439 | yes |
| netkit pair with drop as the default policy | 1434 | yes, in L3 mode |
| Routed segment: adapter on the tap, host routes, VIPs as routes, tenant mark | 1437 | yes |
| A gateway in the prefix of the guest, with ARP answered for the prefix (`Spec.Gateway`) | 1437 | yes |
| DHCP for the guest, answered by the adapter (`Spec.DHCP`) | none yet | yes, IPv4 |
| Static, shared and routed sources | 1436, 1438 | yes |
| Egress modes and stateful replies | 1433 | yes |
| Bridged segment: L2 pair, tc redirects, guard with learning | 1434, 1438 | no |
| Chained mode: the tap behind the device of another CNI, which owns policy | none yet | yes; run once with Cilium over IPv4 |
| Pinning in bpffs and adoption after a restart | 1439 | yes, for routed links (`Spec.PinDir`, `Adopt`), with a layout version, upgrades of the programs and make-before-break replacement; not for chained adapters |
| API fields, CAPMVM and `fl` | 1436 | no |
| A real Firecracker or Cloud Hypervisor guest | 1434, 1437 | yes, through flintlockd: the link service and its routed and bridged providers ([`../links`](../links/README.md)) and its e2e boot both on Linux 7.2. The tests of this package use a guest network stack in a namespace and copy its frames to the tap as a VMM does |

## Kernels and the link device

```mermaid
flowchart TD
    start(["flintlockd creates a microVM"]) --> kernel{"Host kernel 6.8 or later?"}
    kernel -- yes --> netkit["netkit pair<br/>default policy: drop"]
    kernel -- no --> veth["veth pair"]
    netkit --> policy{"Does the microVM ask for a policy?"}
    policy -- yes --> attach["Attach the peer and primary programs<br/>(this package)"]
    policy -- no --> plain["Plain link"]
    veth --> asks{"Does the microVM ask for a policy?"}
    asks -- yes --> fail(["Create fails: the policy is not available"])
    asks -- no --> plain
```

Cloud Hypervisor needs a 6.8 host, so every Cloud Hypervisor host gets netkit
and the policy. Firecracker validates 5.10, 6.1 and 6.18 hosts; only 6.18
hosts get netkit and the policy. There is no fallback to nftables or tc
(ADR 1433).

## One link

Each microVM has its own network namespace (ADR 0205, #206). The namespace
holds the tap of the VMM and the peer of the netkit pair, and has no IP
configuration. The primary of the pair is on the host, in the VRF of the
tenant. Every microVM has its own instance of the programs and maps, with
its configuration frozen in read-only data when the instance is loaded.

```mermaid
flowchart LR
    subgraph guest["Guest"]
        eth0["eth0 (virtio-net)<br/>10.1.0.5/32<br/>default via 169.254.1.1 on-link"]
    end

    subgraph vmns["Network namespace of the microVM (no addresses)"]
        vmm["VMM<br/>(Firecracker or Cloud Hypervisor)"]
        tap["tap0<br/>tcx ingress: tap_in"]
        peer["nk0<br/>netkit peer"]
    end

    subgraph host["Host namespace"]
        primary["nkvm1<br/>netkit primary, L3 mode<br/>peer program: guest_out<br/>primary program: guest_in"]
        vrf["VRF of the tenant<br/>10.1.0.5/32 dev nkvm1 proto 241"]
        maps[("maps of this microVM<br/>sources, rules, flows, counters")]
    end

    eth0 <--> vmm
    vmm <--> tap
    tap -- "tap_in redirects IP frames" --> peer
    peer -- "netkit: guest_out runs" --> primary
    primary -- "guest_in redirects to the tap" --> tap
    primary --- vrf
    primary -.- maps
```

netkit sets the device of a packet to the other end of the pair before its
programs run. A `primary` program therefore sees the peer, and its redirect
to the tap resolves in the namespace of the microVM: no program runs inside
that namespace on the way in, and only the host can see or change the
programs of the pair.

### The three programs

| Program | Hook | Job |
| ------- | ---- | --- |
| `tap_in` | tcx ingress of the tap | The adapter. It answers ARP and neighbour solicitation for the gateway (169.254.1.1 or the gateway of `Spec.Gateway`, fe80::1, MAC 02:00:00:00:00:01), ARP for the rest of the prefix of `Spec.Gateway` but what the guest owns, and DHCP with `Spec.DHCP`. It drops frames from other MACs, VLAN tags, broadcast, multicast and non-IP frames, and sends IP frames to the netkit peer with the all-zero MAC of the L3 primary. |
| `guest_out` | netkit `peer` | The policy for what the guest sends: allowed sources, egress rules, stateful replies, and the tenant mark. It ends every packet with pass or drop, or, with `Spec.Masquerade`, sends what it passes for the outside from the address of the masquerade. |
| `guest_in` | netkit `primary` | Records the connections that peers open to the guest, writes the MACs of the guest and the gateway, and redirects to the tap. |
| `uplink_in` | tcx ingress of the uplink, once for each `Masquerade` | Takes replies to the masquerade back to the guest; see [The masquerade](#the-masquerade). |

The default policy of a netkit pair applies only while no program is
attached. A chain whose last program returns "next" lets a packet pass, so
the policy is one program for each direction, not a chain (ADR 1439).

### The gateway of the guest

A guest reaches the host through one gateway, whose MAC the adapter answers
with. Without `Spec.Gateway` it is link-local, 169.254.1.1, outside the
prefix of the guest, so the guest needs an on-link route to it, which not
every network tool configures. With `Spec.Gateway`, such as 10.100.1.1/24,
the gateway is in the prefix of the guest, and the guest has an ordinary
address, prefix and default route. The adapter then answers ARP for every
address of the prefix but what the guest owns, its addresses and routed
prefixes, so a guest sends even its traffic for other guests of the prefix
to the host, which routes it; a probe of the guest for a conflict on its own
address goes unanswered. A shared address is answered for an ordinary
request, since another guest of the group may hold it, as a node that does
not hold the endpoint of its control plane must reach it. A probe or a
gratuitous ARP for it goes unanswered, so a guest that takes the address
hears of no other holder.

With `Spec.DHCP`, the adapter also answers DHCP of the guest:

| Request | Answer |
| ------- | ------ |
| discover | offer of the address of the guest |
| request of the address of the guest, broadcast or a renewal by unicast to the gateway | ack |
| request of another address | nak |
| release, decline, inform | dropped |

A reply is a broadcast from the gateway, of a fixed size, with the server, a
lease of a day, the mask and router of `Spec.Gateway`, `Spec.Nameservers` and
`Spec.MTU`. The options are built when the link is created and frozen with
the programs, like the rest of their configuration. A link without
`Spec.Gateway` or `Spec.DHCP`, and the adapter of a chained link, behave as
before: the new fields of the configuration are zero.

### What the guest sends

```mermaid
sequenceDiagram
    autonumber
    participant G as Guest eth0
    participant T as tap0 (tap_in)
    participant P as netkit peer (guest_out)
    participant H as Host stack, VRF of the tenant
    participant F as Fabric or peer

    G->>T: ARP who-has 169.254.1.1
    T-->>G: ARP reply from 02:00:00:00:00:01 (bounced to the tap)
    G->>T: IP frame to 02:00:00:00:00:01
    T->>P: dst MAC set to zero, redirect to nk0
    Note over P: netkit scrubs the mark when crossing namespaces,<br/>then guest_out checks the packet
    alt allowed
        P->>H: pass, skb->mark = tenant mark
        H->>F: routed by the VRF (or by a rule on the mark)
    else source, destination or protocol not allowed
        P--xP: drop, with a counter for the reason
    end
```

### What the host sends to the guest

```mermaid
sequenceDiagram
    autonumber
    participant F as Fabric or peer
    participant H as Host stack, VRF of the tenant
    participant N as netkit primary (guest_in)
    participant T as tap0
    participant G as Guest eth0

    F->>H: packet to 10.1.0.5
    H->>N: route 10.1.0.5/32 dev nkvm1
    Note over N: a TCP SYN, a UDP datagram or an echo request<br/>records a flow for replies
    N->>T: write guest and gateway MACs, redirect to the tap
    T->>G: frame from 02:00:00:00:00:01
```

## The policy for what the guest sends

```mermaid
flowchart TD
    pkt(["Packet from the guest"]) --> ip{"IPv4 or IPv6,<br/>well formed?"}
    ip -- no --> dropp["drop: protocol or malformed"]
    ip -- yes --> src{"Source in sources?<br/>(addresses, shared addresses, routed prefixes)"}
    src -- no --> drops["drop: source"]
    src -- yes --> sr{"IPv4 options, or an IPv6 routing<br/>header with segments left?"}
    sr -- yes --> dropp
    sr -- no --> icmp{"ICMP error that quotes a TCP, UDP<br/>or echo packet from its destination?"}
    icmp -- yes --> quoted["Check it as the answer to the quoted packet:<br/>its destination must be a source of the guest"]
    quoted -- "not a source" --> drops
    quoted -- ok --> rule
    icmp -- no --> rule{"Rule for the destination<br/>(most specific prefix)"}
    rule -- none --> dropd["drop: denied"]
    rule -- block --> dropb["drop: blocked (also for replies)"]
    rule -- "allow, all traffic" --> pass["pass, set the tenant mark"]
    rule -- "allow, port ranges" --> port{"Port in a range?"}
    port -- yes --> pass
    port -- no --> reply
    rule -- deny --> reply{"Reply to a flow that a peer opened,<br/>not yet expired?"}
    reply -- yes --> pass
    reply -- no --> dropd
```

The guest cannot open a flow itself: only `guest_in` records flows, from what
the host routes to the guest. Flows expire after 3600 s for TCP, 120 s for
UDP and 30 s for echo.

### Egress modes

The modes are those of #1329 (`none`, `egress`, `egress-allow-list`). A
policy compiles to longest-prefix rules in the `rules` trie of the microVM.

| Mode | Rules of the mode | User rules |
| ---- | ----------------- | ---------- |
| no policy | allow `0.0.0.0/0` and `::/0`; block the metadata services | none |
| `EgressNone` | block `0.0.0.0/0` and `::/0` | none |
| `EgressInternet` (`egress`) | allow `0.0.0.0/0` and `::/0`; deny the IANA ranges that are not globally reachable; block the metadata services | allows (exceptions) and denies |
| `EgressAllowList` (`egress-allow-list`) | deny `0.0.0.0/0` and `::/0`; block the metadata services | allows and denies |

- A **deny** drops, but passes replies to flows that a peer opened. A
  **block** drops always, also replies. A user deny is a block.
- An allow with port ranges passes those ranges, and inherits the ranges of
  the allows that cover it, back to the nearest deny, block, or allow that
  replaced a rule of the mode.
- An allow that covers a metadata service does not open it. Only an allow of
  its exact prefix with port ranges does, for example `168.63.129.16/32`
  udp/53 for the DNS of an Azure host.

### Changing the policy while the microVM runs

An update never passes, even briefly, what both the old and the new policy
drop. The changes are ordered so that every intermediate state of the trie
is at most as permissive as one of the two:

```mermaid
flowchart LR
    old(["Rules of the old policy"]) --> writes["1. Write new and changed rules:<br/>blocks, then denies, then allows,<br/>most specific prefix first"]
    writes --> removals["2. Remove the old rules that are gone:<br/>least specific prefix first"]
    removals --> new(["Rules of the new policy"])
    writes -. "a write fails" .-> rollback["Roll back from the state reached<br/>(same ordering)"]
    removals -. "a removal fails" .-> rollback
    rollback --> oldagain(["Old policy, and an error"])
    rollback -. "the rollback fails too" .-> dirty(["Check fails until an update succeeds"])
```

## The masquerade

A guest whose address the network outside does not route back, such as an
agent sandbox in 100.64.0.0/10, reaches the internet through a `Masquerade`:
source NAT in eBPF, without iptables, conntrack or nftables on the host. One
masquerade serves every link of a host that sends out of one uplink, and a
link uses it with `Spec.Masquerade`.

```mermaid
sequenceDiagram
    participant G as guest 100.64.0.2
    participant O as guest_out (peer)
    participant N as NAT maps (shared, pinned)
    participant U as uplink
    participant I as uplink_in (tcx ingress)
    participant P as guest_in (primary)
    G->>O: 100.64.0.2:41000 to 9.9.9.9:443
    O->>O: the egress policy passes it
    O->>O: the main table routes 9.9.9.9 out of the uplink
    O->>N: a free port of the masquerade, 61001
    O->>U: 192.0.2.1:61001 to 9.9.9.9:443, bpf_redirect_neigh
    U->>I: 9.9.9.9:443 to 192.0.2.1:61001
    I->>N: the guest and port of 61001, for this remote
    I->>P: 9.9.9.9:443 to 100.64.0.2:41000, bpf_redirect
    P->>G: the flows of the link see the reply as before
```

- **What goes through it.** A packet that the policy of the link passes, for
  a destination beyond the prefix of `Spec.Gateway` that the unreachable
  default of the VRF would drop, and that the main table of the host routes
  out of the uplink. The route lookup of a program cannot tell an address of
  the VRF from no route, so the VRF needs that default (`ip route add vrf
  VRF unreachable default metric 4278198272`, as the kernel documentation of
  VRFs recommends), and `NewMasquerade` refuses a VRF without it. What the
  VRF routes, such as the guests of other hosts, and its own addresses, such
  as a resolver of the host, stay in the VRF, from the address of the guest.
- **Forwarding.** The route lookups of the programs refuse a device that
  does not forward, so `NewMasquerade` refuses an uplink without forwarding,
  and a link turns forwarding on for its own primary.
- **Ports.** Each connection gets a port of the masquerade, chosen at random
  among free ones. When the address of the masquerade is one of the host's,
  the ports are outside `ip_local_port_range`, so the host's own connections
  keep theirs, and `uplink_in` lets everything that is not a reply or a
  port forward go on to the host. With an address of its own, the masquerade takes 1024 to 65535,
  and drops what is not a reply.
- **State.** `nat_out` and `nat_in` are LRU hash maps of 65,536
  connections, shared by the links and the masquerade, and pinned with the
  masquerade, so connections live through a restart of flintlockd, and
  through an upgrade that changes the layout of the masquerade: the new one
  is attached in front of the old one and shares its NAT and port forward
  maps, from the layouts that `masqueradeState` names. `Forget`,
  or `ForgetPinned` with the pins alone, drops the connections of a link
  before the link goes, so a late reply cannot reach a guest that gets the
  address later. The tag of a program leaves out its maps, so the adoption
  of a link replaces a `guest_out` that uses the maps of an earlier
  masquerade, as after the masquerade was built again.
- **Checksums and offloads.** The rewrite uses the checksum helpers of the
  kernel, with pseudo-header updates, so segments that the guest hands over
  with TSO and a partial checksum go out whole. The e2e moves 8 MiB both ways
  through it with Cloud Hypervisor and Firecracker guests.

What it does not do: fragments, ICMP errors and ICMP other than echo. These
are dropped, so path MTU discovery through the masquerade does not work; the
MTU of the network must fit the path.

### IPv6 without NAT

IPv6 needs no masquerade: with `MasqueradeSpec.Prefix6`, the guests have
addresses of a global prefix, and the uplink forwards their IPv6 as it is:

- out: `guest_out` sends a packet from the prefix that the unreachable
  default of the VRF would drop, and the main table routes out of the uplink,
  with `bpf_redirect_neigh`, unchanged;
- in: `uplink_in` sends a packet for the prefix to the primary that the VRF
  routes it to, where `guest_in` runs as for any packet to the guest;
- neighbour discovery: when the prefix is on the link of the uplink, the
  network of the uplink asks for the addresses of the guests, and `uplink_in`
  answers each solicitation for an address that the VRF routes with the MAC
  of the uplink. It answers no duplicate address detection.

The uplink needs IPv6 forwarding on (`net.ipv6.conf.UPLINK.forwarding=1`),
and `accept_ra=2` if it takes its own address from router advertisements.

### Replies only

A link with `Spec.IngressRepliesOnly` lets its guest get only replies to the
connections that it opened, and the ICMP errors about them, such as packet
too big: `guest_out` records each connection that the guest opens in
`out_flows`, an LRU of 16,384, and `guest_in` drops anything else, counting
it as `in_drop_unsolicited`. A guest with a public IPv6 address is then not
reachable from the internet, as a masqueraded IPv4 guest is not.

### Port forwards

`Masquerade.Forward` forwards a TCP or UDP port of the address of the
masquerade to a port of a guest, so the internet can open connections to a
guest that it otherwise cannot reach:

```mermaid
sequenceDiagram
    participant R as peer 203.0.113.7
    participant I as uplink_in (tcx ingress)
    participant F as forwards_in / forwards_out
    participant P as guest_in (primary)
    participant G as guest 100.64.0.2
    participant O as guest_out (peer)
    R->>I: 203.0.113.7:50000 to 192.0.2.1:30080
    I->>I: no connection of nat_in
    I->>F: TCP 30080 is 100.64.0.2:8000 behind primary 7
    I->>P: 203.0.113.7:50000 to 100.64.0.2:8000, bpf_redirect
    P->>G: replies only lets a forwarded port in
    G->>O: 100.64.0.2:8000 to 203.0.113.7:50000, a reply
    O->>F: 100.64.0.2:8000 is port 30080
    O->>R: 192.0.2.1:30080 to 203.0.113.7:50000
```

- **Ports.** `forwards_in`, from a protocol and port to a guest, and
  `forwards_out`, its reverse, are hash maps of 1024 forwards, shared and
  pinned with the masquerade. A port of the host's own address must be
  outside `ip_local_port_range`, and no socket of the host may have it,
  since the forward takes its packets before the host does. The masquerade
  never gives a forwarded port to a connection of a guest.
- **Who gets in.** The peer keeps its own address, so the guest sees who
  connected, and `guest_in` lets a packet to a forwarded port of the guest
  in although the guest gets replies only, and paces and records it as any
  packet to the guest. The guest's replies leave from the port of the forward, as
  `guest_out` masquerades replies as well as new connections.
- **Ownership.** A port that another guest has is refused, unless the link
  of that guest is gone, as after a crash between the removal of a primary
  and the forget of its forwards. `Unforward` removes one; `Forget` removes
  those of a link with its connections; `ReadPinnedMasquerade` lists them.

Not forwarded: IPv6, which reaches a guest without NAT and needs no forward;
ICMP and fragments; and connections from the host itself or from a guest to
the address of the masquerade, which do not pass `uplink_in`.

## The filter of an uplink

A `Filter` is an XDP program on an uplink of the host, in front of the stack
and of the tcx programs of the uplink, such as the masquerade: the earliest
place to drop what nobody on the host should get.

```mermaid
flowchart LR
    nic["uplink"] --> xdp["uplink_filter (XDP)<br/>blocked sources, SYN rates"]
    xdp -- "drop" --> gone["dropped, counted"]
    xdp -- "pass" --> tcx["uplink_in (tcx)<br/>masquerade, forwards, IPv6"]
    tcx --> stack["host stack"]
    tcx --> guests["links of the guests"]
```

- **What it drops.** IPv4 and IPv6 from a source of `FilterSpec.Blocked`, an
  LPM trie of up to 4096 prefixes, fragments included; and TCP SYNs over
  `SYNPerSource` a second of a source, an IPv4 address or an IPv6 /64, or over
  `SYNPerDestination` a second to an address and port of the host from all
  sources, so that SYNs from spoofed sources, which have a bucket each, still
  meet a limit. A bucket holds a second of SYNs.
- **What it parses.** Up to two VLAN tags, and up to four IPv6 extension
  headers before TCP, so a SYN behind them counts; a later fragment has no
  TCP header and is no SYN. What it cannot parse, such as ARP or a third VLAN
  tag, passes and counts as `pass_unparsed`.
- **Mode.** `FilterNative` attaches it in the driver, with support for frames
  in several buffers such as jumbo frames; `FilterGeneric` attaches it to any
  device, after the kernel has an skb. A filter is attached in the mode of its
  spec or not at all. A generic program that takes frames in several buffers
  makes the tcx programs behind it miss what it passes (Linux 7.2), so a
  generic filter is loaded without; a generic program gets every frame in one
  buffer anyway.
- **Life.** It is pinned in its own directory with its own layout version,
  so it keeps filtering while its owner is stopped, and `NewFilter` takes it
  over and puts the blocklist and limits of the spec in place, adding before
  it removes. `NewFilter` refuses an uplink with an XDP program of another
  owner, and a filter of another mode is replaced. `Delete`, or
  `DeletePinnedFilter`, takes it off the uplink; so does removing its pin
  directory by hand.

Tested on veth only, in both modes, with an empty filter under every test of
the masquerade, the port forwards and IPv6.

## Learned addresses

`Link.Learn` lets a guest reach an address, for the ports of a rule, until a
time to live runs out: the DNS proxy of the routed provider learns the
addresses of the names that the rules of a guest allow, before it answers.
`guest_out` passes a packet to a learned address after the rules, unless a
block of the rules decides first, and counts it as `out_pass_learned`. The
`learned` map is an LRU of 4096 addresses, pinned with the link, so what a
guest learned outlives a restart of the process; `ReadPinnedLink` lists it.

## Limits of a guest

`Spec.Limits`, which `UpdateLimits` changes while the guest runs, limits the
traffic of a guest; zero is no limit:

| Limit | How |
| ----- | --- |
| `OutBitsPerSecond`, `InBitsPerSecond` | pacing: `tap_in` and `guest_in` give each packet the earliest time that it may leave at, after the packets before it, and the fq qdiscs of the peer and the tap, which the link gives them, keep to it. A packet that would leave more than two seconds ahead is dropped, so a guest that sends faster than its limit fills no queue, and TCP adapts as to any bottleneck |
| `PacketsPerSecond` | a token bucket of a second of packets in `guest_out`; what finds none is dropped |
| `ConnectionsPerSecond` | a token bucket of a second of new connections in `guest_out`: a TCP SYN, or UDP or ICMP echo to a destination that the guest has not sent to lately; a dropped SYN is sent again by the guest a second later, when the bucket has filled |

The limits are in a map, not in the frozen configuration, so an adoption
puts those of the spec in place, as it does the egress policy. The drops
count as `rate_drop_out_bandwidth`, `rate_drop_in_bandwidth`,
`rate_drop_packets` and `rate_drop_connections`, and are drop events. The
fq qdiscs live on the devices of the namespace of the microVM, which
flintlock owns; the host and its uplink need none. Chained links have no
limits.

## Observing a link

A link and a masquerade keep what shows how their traffic goes, in maps that
are pinned with them, so they survive a restart of the process that holds
them, and another process can read them by their pins:

| What | Where | Read with |
| ---- | ----- | --------- |
| Counters: forwards, ARP and DHCP answers, drops by reason, the masquerade either way, bytes either way, events missed | `map_counters`, per CPU | `ReadPinnedLink`, `ReadPinnedMasquerade`; `Counters.ByName` names them, such as `out_drop_denied` |
| Connections that peers opened to the guest, with the time of their last packet | `map_flows`, LRU of 4,096 | `ReadPinnedLink` |
| Connections of guests through the masquerade, with the port and the time of their last packet | `map_nat_in` of the masquerade, LRU of 65,536 | `ReadPinnedMasquerade`, for one link or all |
| Drops, one event each: the reason, the direction, and the protocol and addresses of the packet | `map_events`, a ring buffer of 64 KiB | `WatchPinnedEvents` |

```mermaid
flowchart LR
    subgraph kernel["kernel"]
        progs["tap_in, guest_out, guest_in"] -- "count" --> counters[("map_counters")]
        progs -- "a drop, within the budget of the second" --> events[("map_events<br/>ring buffer")]
        progs -- "track" --> flows[("map_flows")]
        nat["guest_out, uplink_in"] -- "track" --> natin[("map_nat_in")]
    end
    counters --> metrics["flintlock-metrics<br/>Prometheus"]
    flows --> metrics
    natin --> metrics
    counters --> state["flintlockd<br/>GetNetworkState"]
    flows --> state
    natin --> state
    events --> watch["flintlockd<br/>WatchNetworkEvents"]
```

A link sends at most 256 events a second, so a flood of drops costs a counter
(`event_skipped`), not a ring buffer; a full buffer counts what it loses
(`event_lost`). Nobody reading costs nothing but the space. A ring buffer
hands each event to one reader, so a process with several watchers of a link
shares one reader among them.

## Tenancy on one host

A tenant is an address space: a VRF on each host, carried between hosts by
the fabric. flintlock attaches the primary of each microVM to the VRF of its
segment and adds its host routes there. The VRFs, the routing agent and the
fabric are outside flintlock (ADR 1436).

```mermaid
flowchart TB
    subgraph host["Host"]
        subgraph a["VRF tenant-a (table 10)"]
            a1["nkvm1<br/>10.1.0.5"]
            a2["nkvm2<br/>10.1.0.6"]
        end
        subgraph b["VRF tenant-b (table 20)"]
            b1["nkvm3<br/>10.1.0.5 (the same address)"]
        end
        agent["Routing agent (outside flintlock)<br/>announces the routes of proto 241,<br/>learns VIPs and pod prefixes over BGP"]
        uplink["Uplink to the fabric"]
    end
    fabric[("Routed fabric<br/>for example BGP with EVPN,<br/>one VNI per tenant")]
    bm["Bare-metal nodes of tenant-a"]

    a1 --- agent
    a2 --- agent
    b1 --- agent
    agent --- uplink
    uplink --- fabric
    fabric --- bm
```

What separates the tenants on one host:

| Layer | Mechanism |
| ----- | --------- |
| Address space | The VRF of the segment. Two tenants can use the same addresses; uniqueness is checked within a VRF only. |
| Sources | Each microVM sends only from its own addresses, its shared addresses and its routed prefixes. |
| Destinations | The egress policy of each microVM. |
| Identity on the host | The tenant mark, set on every packet that passes, in bits of `skb->mark` that flintlock owns. netkit clears the mark when a packet leaves the namespace of the microVM, so the guest side cannot forge it. Routing rules, conntrack, tc and a program on the uplink can match it. |
| Blast radius | Each microVM has its own program instance and maps, so a fault in the state of one microVM does not reach another. |

## Use cases

### Agent sandbox

A sandbox has one address and no peers that open connections to it, or only
the host. `EgressNone` cuts it off. `EgressAllowList` lets it reach a model
API or a package mirror and nothing else, not the host network, other
sandboxes or the metadata services. `EgressInternet` lets it reach public
addresses only. With a [masquerade](#the-masquerade), its address needs no
route outside the host: the routed provider of flintlockd turns this into a
sandbox network that allocates the address too (see
[`routed`](../links/README.md#sandboxes)).

```mermaid
flowchart LR
    sb["Sandbox microVM<br/>EgressAllowList:<br/>203.0.113.10/32 tcp/443"] --> out["guest_out"]
    out -- "tcp/443 to 203.0.113.10" --> api["Model API"]
    out -. "drop: denied" .-> lan["Host network, other sandboxes"]
    out -. "drop: blocked" .-> md["169.254.169.254"]
```

### Kubernetes control plane of a tenant

Control-plane nodes are microVMs; workers can be microVMs or bare-metal
machines on the fabric of the tenant. The endpoint of the API server is a
shared address of the group, and each node can have a routed prefix for its
pods.

```mermaid
flowchart LR
    subgraph hostA["Host A, VRF tenant-a"]
        cp1["cp-1<br/>10.1.0.5<br/>shared 10.1.0.100<br/>routed 10.244.1.0/24"]
    end
    subgraph hostB["Host B, VRF tenant-a"]
        cp2["cp-2<br/>10.1.0.6<br/>shared 10.1.0.100<br/>routed 10.244.2.0/24"]
    end
    fabric[("Fabric of tenant-a")]
    w["Bare-metal worker"]

    cp1 -- "BGP via the routing agent:<br/>10.1.0.100/32 (kube-vip)" --> fabric
    cp2 -- "BGP via the routing agent:<br/>10.1.0.100/32" --> fabric
    w -- "API server at 10.1.0.100" --> fabric
```

- **The virtual IP is a route.** Both nodes may send from `10.1.0.100`. The
  route of the VIP points at the active node, or has both as next hops, and
  moves when the agent or the layer above flintlock changes it. kube-vip in
  ARP mode does not work in a routed segment; kube-vip in BGP mode does.
- **The source check is a list, not a lookup in the routing table.** A
  strict reverse-path check would drop the node that the VIP route does not
  point at.
- **Mixed clusters.** A bare-metal node reaches the control plane through
  the fabric of the tenant. Its egress allow list must include the node
  networks, because `egress` mode denies private ranges.

The VIP moving between two microVMs:

```mermaid
sequenceDiagram
    participant A as Routing agent or layer above flintlock
    participant R as VRF tenant-a
    participant C as Client
    participant V1 as cp-1 (nkvm1)
    participant V2 as cp-2 (nkvm2)

    A->>R: 10.1.0.100/32 dev nkvm1
    C->>R: connect 10.1.0.100:6443
    R->>V1: delivered to cp-1, which answers from 10.1.0.100
    A->>R: replace with 10.1.0.100/32 dev nkvm2
    C->>R: connect 10.1.0.100:6443
    R->>V2: delivered to cp-2, which answers from 10.1.0.100
```

### Guest that routes a prefix

A node with a pod network, or a microVM that acts as a gateway, has a routed
prefix. The prefix is a host route to its primary and an allowed source, so
its pods can send through it, and it can answer with ICMP errors such as
"packet too big" for connections of its pods.

## Routed and bridged segments

ADR 1437 makes a segment either routed (L3) or bridged (L2). A link with
`Spec.VRF` is routed; a link with `Spec.Bridge` is bridged: its netkit pair
is in L2 mode, its primary is a port of the bridge, and the guest has the
neighbours, routers and DHCP servers of the segment.

```mermaid
flowchart TB
    subgraph routed["Routed: Spec.VRF"]
        direction LR
        rg1["guest 1"] --> rt1["tap_in<br/>answers ARP, ND, DHCP"] --> rp1["netkit L3<br/>guest_out, guest_in"] --> rv["VRF<br/>/32 and /128 host routes"]
        rg2["guest 2"] --> rt2["tap_in"] --> rp2["netkit L3"] --> rv
        rv --> rf["routed fabric"]
    end
    subgraph bridged["Bridged: Spec.Bridge"]
        direction LR
        bg1["guest 1"] --> bt1["tap_in<br/>MAC and tags"] --> bp1["netkit L2<br/>guest_out_l2, guest_in_l2"] --> br["bridge<br/>one broadcast domain"]
        bg2["guest 2"] --> bt2["tap_in"] --> bp2["netkit L2"] --> br
        br --> bf["router, DHCP, VLAN or VNI"]
    end
```

A bridged link has the programs `guest_out_l2` and `guest_in_l2` in place of
`guest_out` and `guest_in`; `tap_in` sends the frames of the guest on as they
are, after it checks their source MAC and drops VLAN tags, and paces them for
the limits. What the guest sends:

| Frame | Passes when | Counter when dropped |
| --- | --- | --- |
| Any | from the MAC of the guest, untagged, ARP, IPv4 or IPv6 | `out_drop_l2` |
| ARP | a request or reply for IPv4 over Ethernet, from the MAC of the guest and a source of the guest, or a probe from no address | `out_drop_neighbour` |
| Neighbour solicitation, router solicitation | from a source of the guest or a link-local address, or a solicitation from no address without a link-layer address, to detect a duplicate; every link-layer address option the MAC of the guest | `out_drop_neighbour` |
| Neighbour advertisement | from a source of the guest or a link-local address, for a target that is one of them, with the MAC of the guest | `out_drop_neighbour` |
| MLD report or done | from a source of the guest, a link-local address or no address | `out_drop_neighbour` |
| DHCP from port 68 to 67 | from no address or a source of the guest, for the MAC of the guest in `chaddr`, so that it cannot take the leases of others | `out_drop_neighbour` |
| DHCPv6 from port 546 to 547 | from a source of the guest or a link-local address | `out_drop_neighbour` |
| Router advertisement, redirect, MLD query, DHCP or DHCPv6 answer | never: only the routers and servers of the segment send them | `out_drop_router` |
| Other IP | the sources, limits and rules of a routed link | as on a routed link |

Neighbour discovery is found behind extension headers, as `parse` walks them,
and fragmented neighbour discovery is IP like any other, so a link-local
source drops it. What passed as ARP, neighbour discovery or MLD counts
`out_pass_neighbour`, is not also IP, and takes the tokens of the packets a
second of the guest, so that a guest cannot flood its segment with it; it
passes whatever the egress policy of the guest, which covers IP only.

What the bridge sends: `guest_in_l2` passes the frames for the MAC of the
guest, broadcast and multicast; a frame for another MAC, which the bridge
floods while it has not learned where the MAC is, counts `in_drop_l2`
without an event. ARP, neighbour discovery, MLD and the answers of DHCP and
DHCPv6 servers pass whatever the guest asked for; IP of a guest that gets replies only must answer a connection that
it opened, as on a routed link. Frames reach the guest as they are.

The pair, the peer and the tap take the MTU of the bridge, so that a new port
does not lower it, and the programs are attached before the primary joins the
bridge. An adoption puts the primary back on its bridge when the bridge was
made again, which releases its ports; a pinned link of the other kind is not
adopted. A bridge without an address of its own takes the lowest MAC of its
ports, which changes as links come and go: give the bridge a fixed MAC.

| | Routed (L3) | Bridged (L2) |
| --- | --- | --- |
| Neighbours of a guest | The host only | Every guest on the bridge |
| Broadcast, multicast, ARP and ND between guests | Dropped by the adapter | Carried; ARP and ND checked against the MAC and sources of the guest |
| Guest addresses | Set by the caller, or allocated by flintlockd on a network that allocates; each is a host route | Static, from the caller, or learned from DHCP and SLAAC of a segment of one tenant |
| Virtual IPs | Routes, moved by BGP or by the layer above flintlock | Gratuitous ARP within one L2 domain, for a shared address of the guest |
| Across racks | Yes, the fabric carries the routes | Only as far as the L2 domain reaches |
| Bare-metal nodes in the same cluster | On the routed fabric | On the same VLAN or VNI |
| DHCP and SLAAC in the guest | DHCP for IPv4, answered by the adapter for its own guest; no SLAAC | From a server or router on the segment |
| Masquerade, port forwards, DNS proxy | Yes | No: the segment has its own router |

### Learning the addresses of a guest

A bridged guest has the addresses of its spec, and, with
`Spec.LearnPrefixes`, those of its segment that it takes with DHCP or SLAAC,
for a segment of one tenant (ADR 1438). A claim of the guest to an address of
those prefixes that is not a source binds nothing: the caller probes the guest
for it, and binds it only when the guest answers.

```mermaid
sequenceDiagram
    participant G as guest
    participant O as guest_out_l2
    participant C as claims (ring buffer)
    participant F as flintlockd
    participant I as guest_in_l2
    G->>O: ARP, a solicitation or traffic from 10.2.0.7
    O->>O: in learnable, not a source: dropped
    O->>C: claim 10.2.0.7, announce
    C->>F: the claim
    F->>F: not never-bound, no other guest of the network has it
    F->>I: Probe: ARP request from no address, or a solicitation from fe80::ff:fe00:ffe
    I->>G: the probe, to the guest only
    G->>O: ARP reply or advertisement for 10.2.0.7
    O->>C: claim 10.2.0.7, reply
    C->>F: the answer, within two seconds of the probe
    F->>O: Bind: 10.2.0.7 is a source
```

- **Claims.** `guest_out_l2` reports an address of the `learnable` prefixes
  that is not a source, from an ARP request or reply, a neighbour
  solicitation or advertisement, or IP traffic, to the `claims` ring buffer,
  at most 64 a second, and drops what claimed it as before. The guest's own
  checks for duplicates, an ARP probe or a solicitation from no address, are
  no claims. `ReadClaims` reads them.
- **Probes.** `Probe` sends an ARP request from no address, or a neighbour
  solicitation from a link-local address that a guest still checking the
  address for duplicates does not take for one, from `ProbeMAC`, through the
  primary, so that the guest alone gets it. Its answer is a claim of the
  kind `ClaimReply`.
- **Sources.** `Bind` adds the address to `sources` as learned, up to 16 for
  each guest; `LearnedSources` and `ReadPinnedLink` list them. They are pinned
  with the link, so an adoption keeps them, and checks that they are in the
  prefixes to learn of the spec, which must be those of the link. An
  adoption of a link that another version pinned, with another layout,
  builds new maps: the guest learns its addresses again.

What the probe shows is that the guest holds the address, not that no other
host of the segment does: the DHCP server of the segment, or the duplicate
detection of the guest, decides that. A learned address has no lifetime: it
stays with the link, and a link that is built again learns again.

## Chained mode: another CNI owns the link

ADR 1440 gives flintlockd a network provider for each mode of a network.
In routed and bridged mode flintlock makes the link and enforces the
policy, as above; only routed is built, as the routed provider of
flintlockd. In **chained** mode a CNI main plugin makes the device in the
namespace of the microVM and owns everything about the link: its
addresses, its routes, the host side, the overlay, and the policy, which
it enforces with its own mechanisms. flintlock adds only the tap of the
VMM and carries frames between the tap and that device (`Chain`,
`Adapter`).

| | routed / bridged | chained |
| --- | --- | --- |
| Device in the namespace | netkit pair made by flintlock | made by the main plugin (veth or netkit) |
| Addresses and IPAM | the caller of flintlock | the main plugin |
| Policy, anti-spoofing, identity | `guest_out` and the tenant mark | the main plugin |
| Overlay and services | the fabric outside flintlock | the main plugin |
| Programs of flintlock | `tap_in`, `guest_out`, `guest_in` | `tap_in` on the tap, `dev_in` on the ingress of the device |

```mermaid
flowchart LR
    subgraph guest["Guest"]
        eth0g["eth0 (virtio-net)<br/>pod IP, default via 169.254.1.1<br/>route MTU of the main plugin"]
    end
    subgraph podns["Namespace of the microVM (a Pod)"]
        tap["tap0<br/>tcx ingress: tap_in"]
        dev["eth0<br/>device of the main plugin<br/>tcx ingress: dev_in<br/>no addresses"]
    end
    subgraph host["Host, owned by the main plugin"]
        primary["netkit primary or veth<br/>its programs: policy, identity,<br/>services, source check"]
        overlay["overlay (VXLAN, Geneve)<br/>or native routing"]
    end
    eth0g <--> tap
    tap -- "redirect" --> dev
    dev -- "dev_in: redirect" --> tap
    dev <--> primary
    primary <--> overlay
```

The adapter depends on the device:

- **An L3 netkit pair** (Cilium in netkit mode) carries no Ethernet to its
  host side. The adapter answers ARP and neighbour solicitation for the
  link-local gateway and writes the MACs, as in a routed link. The guest
  gets the address of the pod and a default route through 169.254.1.1.
- **A veth pair or an L2 netkit pair** carries Ethernet. The adapter passes
  frames as they are, and the guest takes the MAC of the device and the
  routes of the main plugin, so ARP and neighbour discovery go to the main
  plugin as they would from a pod.

By default the addresses and routes of the device move to the guest: the
namespace keeps no network of its own, `Adapter.Guest` reports them, and
`Delete` gives them back. The guest also takes the MTU of each route, so a
default route that the main plugin lowered for its overlay stays lowered.

The other order does not work with Cilium: as of 1.20.5, Cilium cannot
chain onto a netkit pair that flintlock makes without a new chaining
plugin upstream, because its chaining mode takes only veth devices and
leaves routing, and so the overlay, to the plugin before it. So in chained
mode the main plugin makes the device and comes first in the chain, and
flintlock works with whatever it makes.

The adapter is in the package; the chained provider of flintlockd is not
built yet. The programs of an adapter stay attached only while the process
that called `Chain` holds their links: adapters cannot be pinned yet, as
routed links can (see [Lifecycle of a link](#lifecycle-of-a-link)).

### Compared with tc-redirect-tap

The Go SDK of Firecracker networks a microVM with a CNI chain that ends in
the `tc-redirect-tap` plugin: it makes a tap next to the device of the main
plugin and joins them with classic tc redirect filters. Firecracker itself
has no CNI support, and flintlock does not use that path of the SDK. The
adapter of this package does the same job for the chained mode of
flintlockd, for Firecracker and Cloud Hypervisor alike:

| | tc-redirect-tap | `Chain` |
| --- | --- | --- |
| Runs as | a CNI plugin in a chain for each microVM | a library in flintlockd, no plugin binary |
| Frames between the tap and the device | mirrored at L2 | redirected; on an L3 device the adapter answers for the gateway and writes the MACs |
| The guest | the MAC of the device, its address from the caller | one address and an on-link default route through 169.254.1.1, as on a routed link |
| What the guest gets told | each caller passes it its own way | `GuestConfig`, the same as for a routed link, so flintlockd writes one network-config for every mode |
| Checks | none | `Check`, VLAN and foreign MAC drops |
| After the process exits | tc filters stay without a holder | programs stay only when pinned (not yet for adapters) |
| Kernel | any with tc | 6.8 or later, as ADR 1433 requires |

The one place tc-redirect-tap is ahead, a link that outlives its process,
is what pinning the adapter closes, as it does for routed links.

### Tested with Cilium

A kind cluster (Kubernetes 1.36.4, three nodes, in Docker in Docker on
Linux 7.2) with Cilium 1.20.5 in netkit mode, a VXLAN tunnel, BPF host
routing and kube-proxy replacement. A Pod stood in for the microVM; the
adapter was chained to its `eth0`, and a guest network stack behind the
tap took its address.

| Check | Result |
| ----- | ------ |
| Device that Cilium made | L3 netkit peer, pod IP /32, default route MTU 1450 |
| Guest to a pod on another node, over VXLAN, 4 MiB | passed |
| Guest to a ClusterIP service, 4 MiB | passed; Cilium translates per packet, without a socket on the host |
| Pod on another node to the guest | passed |
| Guest sends from another address | dropped by Cilium: "Invalid source ip", with the identity of the pod |
| Ingress policy on the peer, egress policy on the pod | both drop the guest; Hubble shows it as the pod |
| Cilium endpoint with no address on the device | `ready`, health `OK` |
| Restart of the Cilium agent on the node | guest traffic and `Adapter.Check` unaffected |
| Delete of the pod | Cilium removes its endpoint, and `Adapter.Check` reports the namespace gone |

What it means and what is open:

- **The microVM is a Pod, and its host is a Kubernetes node.** `cilium-cni`
  creates its endpoint from the name and UID of a pod, and the Cilium agent
  needs Kubernetes. Chained mode with Cilium suits hosts that are already
  nodes of a cluster.
- **The tenant mark is not used.** Cilium uses most of `skb->mark` for its
  identity and its own flags; in chained mode the identity is Cilium's.
- **The namespace still sends IPv6 router solicitations** from the
  link-local address of the device, which Cilium drops. Turning IPv6 off on
  the device while the addresses are moved is a follow-up.
- **How the run differs from a CNI chain.** The adapter was chained to the
  Pod after kubelet had set it up, not called by libcni after
  `cilium-cni`. The pod was deleted before the adapter; in CNI order the
  adapter's DEL runs first and gives the addresses back to Cilium's live
  device, which only the tests in this package cover.
- **Not run with Cilium:** IPv6 and dual stack (the tests in this package
  cover IPv6 through all three kinds of device), Cilium in veth mode and
  with Geneve or WireGuard, other main plugins, a CNI `CHECK` of the main
  plugin after its addresses moved, and a real VMM.

## Kubernetes clusters on flintlock hosts

Cluster API with CAPMVM makes the nodes of a tenant's cluster as microVMs
on flintlock hosts. Two kinds of cluster can be involved, and they are easy
to confuse:

- the **tenant cluster**, whose nodes are the microVMs. Its CNI, for
  example Cilium, runs inside the guests;
- in chained mode, a **hosting cluster**, whose nodes are the flintlock
  hosts. Its CNI makes the device of each microVM, and each microVM is a
  Pod of it.

### Routed links (no hosting cluster)

```mermaid
flowchart TB
    capi["Management cluster:<br/>Cluster API and CAPMVM"]
    subgraph h1["flintlock host 1"]
        f1["flintlockd"]
        subgraph a1["VRF tenant-a"]
            cpa["microVM cp-1 of cluster A<br/>runs the CNI of cluster A"]
        end
        subgraph b1["VRF tenant-b"]
            cpb["microVM cp-1 of cluster B"]
        end
        r1["routing agent: BGP"]
    end
    subgraph h2["flintlock host 2"]
        f2["flintlockd"]
        subgraph a2["VRF tenant-a"]
            wa["microVM worker-1 of cluster A"]
        end
        r2["routing agent: BGP"]
    end
    fabric[("routed fabric: BGP, EVPN,<br/>a VNI for each tenant")]
    bm["bare-metal worker of cluster A"]
    capi -- "flintlock API" --> f1
    capi -- "flintlock API" --> f2
    a1 --- r1
    b1 --- r1
    a2 --- r2
    r1 --- fabric
    r2 --- fabric
    fabric --- bm
```

flintlock wires each microVM into the VRF of its tenant with host routes,
and the fabric carries the VRFs between hosts and to bare-metal machines.
The endpoint of a control plane is a VIP that moves by route (kube-vip in
BGP mode), and the pod network of a node is a routed prefix of its
microVM.

### Chained mode on a hosting cluster

```mermaid
flowchart TB
    capi["Management cluster:<br/>Cluster API and CAPMVM"]
    subgraph hosting["Hosting cluster: Cilium, netkit"]
        subgraph n1["flintlock host 1"]
            p1["Pod tenant-a/cp-1<br/>device by Cilium, adapter by flintlock"]
            vm1["microVM cp-1 of cluster A<br/>runs the CNI of cluster A"]
            p2["Pod tenant-b/cp-1"]
            vm2["microVM cp-1 of cluster B"]
        end
        subgraph n2["flintlock host 2"]
            p3["Pod tenant-a/worker-1"]
            vm3["microVM worker-1 of cluster A"]
        end
        api["Service tenant-a/api:<br/>endpoint of the control plane of cluster A"]
        overlay(["Cilium: VXLAN overlay, services,<br/>policy by identity, Hubble"])
    end
    capi -- "flintlock API, and the Pods" --> hosting
    p1 --- vm1
    p2 --- vm2
    p3 --- vm3
    p1 <--> overlay
    p2 <--> overlay
    p3 <--> overlay
    api -.-> p1
```

What it makes easier:

- **Wiring.** The hosting cluster's Cilium gives each microVM an address,
  routes it between hosts over its overlay, and needs no VRFs, routing
  agents or fabric configuration on the hosts.
- **Endpoints.** The endpoint of a tenant's control plane can be a Service
  of the hosting cluster in front of the control-plane microVMs, instead of
  a VIP that moves by route.
- **Policy and visibility.** Policies select microVMs by the labels and
  namespace of their Pods, and Hubble shows their flows by name.

What it costs:

- **The hosting cluster.** Every flintlock host is a node of it, and
  something must create a Pod for each microVM and bind the life of the
  microVM to it, as KubeVirt does with its launcher pods. Neither flintlock
  nor CAPMVM does that today.
- **Nesting.** The tenant cluster's CNI runs inside the guests over the
  hosting cluster's overlay, so its MTU shrinks again. Cilium's source
  check passes only the address of the microVM, so the tenant's pod
  traffic must be encapsulated or masqueraded inside the guest; routed
  prefixes, as in routed links, are not available.

### Does Cilium give tenancy in chained mode?

Partly. Cilium separates tenants by identity: a namespace for each tenant,
policies that keep each to itself, source checks, and Hubble by tenant. The
demo in `hack/demo/chained-cilium` shows a guest of one tenant denied by
the policies of the other. It does not separate their address spaces:
there is one pod network for the whole hosting cluster, so tenants cannot
use the same addresses, and there are no VRFs to carry to a fabric. The
tenant mark of flintlock is not available either, because Cilium uses the
mark for its own identity.

| | Routed links | Chained, hosting cluster |
| --- | --- | --- |
| Hosts | flintlock and a routing agent | nodes of a Kubernetes cluster with Cilium |
| Identity of a microVM | its VRF and the tenant mark | the labels and namespace of its Pod |
| Address space of a tenant | its own VRF; may overlap other tenants | one shared pod network; no overlap |
| Between hosts | routes on the fabric (BGP, EVPN) | Cilium's overlay |
| Policy | the eBPF policy of flintlock | Cilium policies |
| Endpoint of a control plane | a VIP routed to its holder | a Service of the hosting cluster |
| Pod network of the tenant | routed prefixes of the microVMs | encapsulated or masqueraded in the guest |
| Visibility | counters and host tools | Hubble |
| State | spike, tested in this package | adapter in this package; demos with Cilium 1.20.5, with and without Kubernetes |

### Cilium without Kubernetes

Cilium runs without Kubernetes too, so the flintlock hosts need not be
nodes of a hosting cluster. The agent of each host keeps its state in
etcd, and flintlockd, or an agent beside it, does for each microVM what
Kubernetes does for a pod: it runs `cilium-cni` with the name of the
microVM as the container ID, chains the adapter, and labels the endpoint
through the API of the agent, with the tenant as its namespace.
Identities are then the same on every host, and namespaced Cilium
policies, which the hosts load from files, isolate the tenants.

`hack/demo/cilium-kvstore` shows this with Cilium 1.20.5 and Cloud
Hypervisor microVMs on two hosts, and lists what the controller must do
and what Cilium needs without Kubernetes. Netreap, from Cosmonic, did the
same for Nomad with Cilium 1.13 and Consul; Cilium 1.20 has neither Consul
nor host-scope IPAM, and takes policies only from files.

## Lifecycle of a link

```mermaid
stateDiagram-v2
    [*] --> Creating: Create
    [*] --> Adopting: Adopt
    state Creating {
        direction LR
        vrf: Find the VRF
        pair: Create the pair in L3 mode, drop by default, scrubbing on
        tap: Create the tap, no IP in the namespace
        load: Load programs and fill maps
        attach: Attach tap_in, guest_out, guest_in
        join: Put the primary in the VRF, up
        routes: Add host routes, refuse overlaps
        pin: Pin the links and maps, with a PinDir
        vrf --> pair
        pair --> tap
        tap --> load
        load --> attach
        attach --> join
        join --> routes
        routes --> pin
    }
    state Adopting {
        direction LR
        find: Find the devices by name
        ending: End a replacement that stopped
        layout: Read the layout version
        loadpins: Load the pinned maps and links, each on its hook
        upgrade: Same frozen configuration, put the programs of this version in place
        replace: Or, for another layout, a new instance make before break
        checked: Check against the spec
        find --> ending
        ending --> layout
        layout --> loadpins
        layout --> replace
        loadpins --> upgrade
        upgrade --> checked
        replace --> checked
    }
    Creating --> [*]: a step fails, the steps before it are undone
    Adopting --> [*]: the link does not match, it is left as it is
    Creating --> Running
    Adopting --> Running
    Running --> Running: UpdateEgress or Check
    Running --> Released: Close of a pinned link, or the process exits
    Released --> Released: the programs keep enforcing, with their state
    Released --> Adopting: Adopt
    Running --> Closed: Close of a link that is not pinned
    Closed --> Closed: the pair drops all traffic
    Running --> [*]: Delete removes the pins, the programs and the devices
    Closed --> [*]: Delete
```

`Check` reports a link that differs from what `Create` built:

- the pair: its mode, default policy, scrubbing, VRF, or state;
- a missing route, or a route or next hop of other traffic to the guest;
- a program on a hook besides ours;
- the contents of the `sources` and `rules` maps;
- the namespace of the microVM replaced, or an address in it.

`Delete` finds the devices by index and the namespace by its cookie, so a
retried delete cannot remove a newer microVM that reuses the names or the
path of the namespace.

### Pinning and adoption

With a `PinDir` in its spec, `Create` pins the three links of the programs
and the four maps of the link there (ADR 1439):

| Pin | Object |
| --- | ------ |
| `link_tap_in` | the tcx link of `tap_in` on the tap |
| `link_guest_out` | the netkit link of `guest_out` on the peer |
| `link_guest_in` | the netkit link of `guest_in` on the primary |
| `map_sources` | the sources the guest can send from |
| `map_rules` | the egress rules |
| `map_flows` | the flows the guest started, for the replies |
| `map_counters` | the counters |
| `layout` | the layout version, pinned last, so it also marks a link that is completely pinned |

A pinned link stays attached when the process that built it closes it or
exits: the guest keeps its traffic, a spoofed source is still dropped, and
the maps keep their state. `Create` refuses a pin directory that is not in a
bpffs, or that holds a link already.

`Adopt` takes over a pinned link with the spec it was built for:

- A link **completely pinned at the layout of this version** is loaded from
  its pins, and each link is checked to be still on its device and hook. The
  frozen configuration of its programs must be the one of the spec. The
  programs of this version then take the place of those that differ, each with
  an update of its link, so the link never has no program. Two programs are
  the same when their tags are, which leave out the maps. The guest keeps its
  connections and the maps their state.
- A link **not completely pinned, or pinned at another layout** gets a new
  instance, make before break: the new programs are attached at the head of
  each hook, in front of the old ones, so they decide from then on. They are
  pinned in `next/` in the pin directory, and each pin then takes the place of
  the old one with a rename, the layout version last. The flows of the old
  instance are lost.
- A link whose **devices, routes, frozen configuration or sources** are not
  what the spec describes is refused and left as it is.

The egress rules are not the identity of a link: an adopted link gets the
policy of the spec, from whatever rules its map holds, in the order of
`UpdateEgress`, so no state on the way passes more than the old or the new
policy. A crash between an update of the link and the record of the new
policy therefore cannot strand the link.

A replacement that stopped part way, as after a crash, is ended by the next
`Adopt`: a `next/` that is completely pinned is promoted, an incomplete one
dropped. One complete instance stays attached and pinned throughout. The
kernel frees a link whose last pin is gone after a grace period, so `Adopt`
detaches released links of its programs on the hooks of the link, and waits
for those it cannot open, before it checks the link.

The link of the `peer` program names the peer, in the namespace of the
microVM, not the primary. `Delete` removes the pins before the devices.
`ListPinned` lists the pin directories of a pin root, for a caller that
removes those of microVMs that no longer exist.

The caller chooses the pin directory and decides when to adopt; flintlockd
does that in its [routed provider](../links/README.md#restarts-and-pinning).

Not yet in the spike (ADR 1439): pinning adapters. An adapter keeps the
addresses and routes it moved from the device in memory, to give them back,
which bpffs cannot hold, and no provider of flintlockd uses one yet.

## Running the tests

The tests need root, Linux 6.8 or later with netkit and VRF support, and
skip otherwise. The integration tests run in a child process in its own
network namespace and change nothing on the host.

```sh
go test -race ./infrastructure/network/chaindrive/
```

`make generate-bpf` regenerates the eBPF objects and their Go bindings in a
pinned container; `make check-generated` checks that they are up to date.
