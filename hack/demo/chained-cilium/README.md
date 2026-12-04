# Demo: a microVM behind Cilium in chained mode

This demo shows the chained mode of `infrastructure/network/microvmlink`
with Cilium as the main plugin. Cilium makes the device of a pod and owns
its address, the overlay, services, policy and identity. The adapter of
flintlock joins a guest to that device through a tap, and the guest then
behaves as the pod on the network: Cilium routes it, translates services
for it, and enforces policy on it.

The guest is a real microVM where the host has KVM: Cloud Hypervisor
v55.0 runs in the namespace of the pod, opens the adapter's tap, and boots
a small guest (the Cloud Hypervisor build of Linux 7.2.8, with an
initramfs of a static busybox and `chaindrive`). The guest configures
`eth0` from the configuration of the adapter, which reaches it as a kernel
argument, and probes its tenant, the service and the other tenant in
rounds that it writes to its serial console. `chaindrive` stands in for
flintlock: it chains the adapter and holds its links. Without KVM, or with
`GUEST=namespace`, the guest is a network stack in a namespace instead,
which `chaindrive` feeds through the tap as a VMM would.

## Topology

```mermaid
flowchart TB
    subgraph dind["Docker in Docker"]
        subgraph kind["kind: Cilium 1.20.5, netkit, VXLAN"]
            subgraph w1["chained-demo-worker"]
                subgraph vmpod["Pod tenant-a/vm-a (the microVM)"]
                    eth0["eth0: netkit peer made by Cilium,<br/>no address, tcx ingress: dev_in"]
                    tap["tap0: tcx ingress: tap_in"]
                end
                guest["microVM: guest kernel and init<br/>pod IP of vm-a,<br/>default via 169.254.1.1 mtu 1450"]
                driver["Cloud Hypervisor in the pod's namespace<br/>(chaindrive vm holds the adapter)"]
            end
            subgraph w2["chained-demo-worker2"]
                peera["Pod tenant-a/peer-a: echo"]
                peerb["Pod tenant-b/peer-b: echo"]
            end
            svc["Service tenant-a/peer (ClusterIP)"]
        end
    end
    guest <--> driver
    driver <--> tap
    tap -- tap_in --> eth0
    eth0 -- dev_in --> tap
    eth0 <== "Cilium VXLAN overlay" ==> peera
    eth0 <== "denied once tenants are isolated" ==> peerb
    svc -.-> peera
```

## What it checks

| Check | Shows |
| ----- | ----- |
| The pod's namespace keeps no IPv4 address | the address moved to the guest; the VMM has no network of its own |
| The microVM boots and configures eth0 from the adapter | the guest takes the address, gateway and route MTU of the adapter |
| Guest to a pod of its tenant on the other node | Cilium's VXLAN overlay carries the guest, at the MTU Cilium set |
| Guest to a ClusterIP service | Cilium translates services per packet for the guest |
| Pod of its tenant to the guest | traffic to the pod IP reaches the guest |
| Guest to the other tenant, before and after isolation | `tenancy.yaml` isolates the tenants by namespace, and Cilium applies it to the guest |
| The other tenant to the guest is denied | ingress policy applies to the guest too |
| Hubble shows the denial for the identity of vm-a | the guest is visible as the pod |
| A spoofed source from the guest is dropped | Cilium's source check covers the guest |
| Guest traffic after a restart of the Cilium agent | the adapter survives Cilium's regeneration of the endpoint |
| The adapter still checks out | `Adapter.Check` finds nothing changed |

## Running it

On a Linux host with Docker and Linux 6.8 or later with netkit:

```sh
hack/demo/chained-cilium/dind.sh            # build chaindrive, start Docker in Docker, run the demo
hack/demo/chained-cilium/dind.sh teardown   # remove the cluster, the container and its volume
```

`dind.sh` builds `bin/chaindrive` in a pinned Go container, starts a
`docker:29.9.2-dind` container with its own volume, installs kind v0.33.0,
kubectl v1.36.4 and helm v4.3.2 and fetches Cloud Hypervisor v55.0 and the
guest kernel, all checked against checksums, and runs `run.sh` inside it.
`run.sh` builds the initramfs of the guest with `guest/build.sh`. To run against another Docker that already has kind,
kubectl and helm, build `bin/chaindrive` and run `run.sh` directly; the
cluster's bridges are then made in that Docker's network namespace.

Cilium still loads its programs into the kernel of the host. After a
teardown the host has none of them left; the demo was checked against a
snapshot of the host's links, routes, rules, sysctls, mounts, nftables
rules and BPF programs.

## Files

| File | Purpose |
| ---- | ------- |
| `dind.sh` | builds the driver, runs the demo in Docker in Docker, and tears it down |
| `install-tools.sh` | installs kind, kubectl and helm, fetches Cloud Hypervisor and the guest kernel, and checks them all |
| `run.sh` | creates the cluster, installs Cilium, chains the adapter, runs the checks |
| `cilium-values.yaml` | Cilium in netkit mode with a VXLAN overlay |
| `workloads.yaml` | the two tenants, the pod that stands for the microVM, and the echo servers |
| `tenancy.yaml` | Cilium policies that keep each tenant to itself |
| `chaindrive/` | the driver: `Chain`, the namespace guest, the network of the microVM, and the probes |
| `guest/init` | the init of the microVM: its network, an echo server, and the rounds of probes |
| `guest/build.sh` | builds the initramfs of the microVM |
