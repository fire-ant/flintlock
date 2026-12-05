# Demo: routed microVMs between hosts over EVPN

This demo networks microVMs across hosts the way a rack does without
Kubernetes: each microVM is a routed link of
`infrastructure/network/chaindrive` in the VRF of its segment, FRR on
each host announces the routes of the microVMs in the VRF as EVPN routes,
and the route reflector of the rack spreads them to the other hosts, which
send to each other over VXLAN. It runs an etcd cluster of three Cloud
Hypervisor microVMs across two hosts on it.

flintlock places the routes of its microVMs in the VRF and FRR announces
them; neither calls the other. Any routing agent that announces the routes
of a VRF can take FRR's place.

## Topology

```mermaid
flowchart TB
    subgraph dind["Docker in Docker"]
        tor["tor: FRR, EVPN route reflector<br/>172.31.0.2"]
        subgraph h1["host1 172.31.0.11: FRR"]
            subgraph v1["VRF infra, VNI 100"]
                e1["microVM etcd-1<br/>10.100.1.2"]
                e2["microVM etcd-2<br/>10.100.1.3"]
            end
        end
        subgraph h2["host2 172.31.0.12: FRR"]
            subgraph v2["VRF infra, VNI 100"]
                e3["microVM etcd-3<br/>10.100.2.2"]
            end
        end
    end
    h1 <-- "BGP EVPN" --> tor
    h2 <-- "BGP EVPN" --> tor
    v1 <== "VXLAN, VNI 100" ==> v2
```

For each microVM, on its host:

```mermaid
sequenceDiagram
    participant C as microvm.sh (flintlockd)
    participant I as host-local (CNI IPAM)
    participant S as standin (chaindrive.Create)
    participant K as VRF infra (kernel)
    participant F as FRR
    participant V as Cloud Hypervisor
    C->>I: ADD: an address from the range of the host
    I-->>C: 10.100.1.2
    C->>S: build the routed link in VRF infra
    S->>K: 10.100.1.2/32 dev nk-etcd-1 proto 241
    K-->>F: a kernel route of the VRF
    F->>F: announce it as an EVPN route of VNI 100
    S-->>C: MAC and configuration of the guest
    C->>V: boot in the namespace, on the tap
```

## What it checks

| Check | Shows |
| ----- | ----- |
| The route reflector has an EVPN session with each host | the hosts and the rack speak BGP EVPN |
| flintlock routes etcd-1 in the VRF of host1 | the routed link adds a host route with the protocol of flintlock (241) |
| Each host learns the route of a microVM of the other over EVPN | FRR announces the routes of flintlock without being told about microVMs |
| Each microVM boots and configures eth0 from its routed link | the guest takes its address, the link-local gateway and the MTU of the overlay |
| The etcd cluster forms across the hosts | members on two hosts reach each other through the VRF and VXLAN |
| A key written on host1 is read on host2 | the cluster replicates across hosts |
| The routed links still check out | `Link.Check` finds nothing changed |

## What it leaves out

- **The tenant VRFs.** One VRF, `infra`, carries the etcd cluster; tenant
  segments are more VRFs with their own VNIs, in the same way.
- **The fabric.** The route reflector stands for the spine or top-of-rack
  switches; the hosts are on one underlay network.
- **Policy.** The routed links use the default egress policy: every
  destination but the metadata services.
- **flintlockd.** `microvm.sh` and `standin` do what flintlockd does. The
  routed provider of flintlockd
  ([`infrastructure/network/routed`](../../../infrastructure/network/routed/README.md))
  builds the same link for a microVM with a routed interface, and its e2e,
  `TestE2ERoutedNetwork`, boots Cloud Hypervisor and Firecracker microVMs on
  it. The demo keeps the stand-in for the parts that flintlockd does not do
  yet: the addresses from `host-local`, and the hosts and fabric around it.

## Running it

On a Linux host with Docker, KVM and Linux 6.8 or later with netkit:

```sh
hack/demo/routed-evpn/dind.sh            # build, start Docker in Docker, run the demo
hack/demo/routed-evpn/dind.sh teardown   # remove the container and its volume
```

It shares the driver and the downloads of `hack/demo/chained-cilium`, and
copies etcd and etcdctl from the etcd image into the guest.

## Files

| File | Purpose |
| ---- | ------- |
| `dind.sh` | builds `standin`, runs the demo in Docker in Docker, tears it down |
| `run.sh` | the underlay, the route reflector, the hosts, the microVMs, and the checks |
| `tor.sh` | FRR of the route reflector |
| `host.sh` | the VRF, the EVPN bridge and VXLAN, and FRR of a host |
| `microvm.sh` | what flintlockd does for a microVM: IPAM, routed link, boot |
| `guest/init` | the init of an etcd microVM |
| `guest/build.sh` | builds the initramfs of the etcd microVMs |
