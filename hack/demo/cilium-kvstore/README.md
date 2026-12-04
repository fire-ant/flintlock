# Demo: Cilium without Kubernetes, populated by chained microVMs

This demo runs Cilium as the network of flintlock hosts with no Kubernetes
anywhere. The Cilium agent of each host keeps its state in etcd, and the
microVMs are its endpoints: what flintlockd would do for each microVM is
in `microvm.sh`, and `standin` holds the chained adapter of
`infrastructure/network/chaindrive`. The Cilium cluster then works as it
does for pods: identities shared across hosts, a VXLAN overlay between
them, source checks, policies by tenant, and Hubble.

It has two modes of addressing:

| | `IPAM=cilium` (default) | `IPAM=cni` |
| --- | --- | --- |
| Who picks the address of a microVM | Cilium, from a fixed range of its host | the caller, as CAPMVM would, through the `static` CNI IPAM plugin |
| Between hosts | Cilium's VXLAN overlay | native routing: routes to the range of each host |
| Routes between hosts | none needed | a routing agent; here static routes stand in for it |

It is the first phase of a larger demo, in which etcd itself runs as
microVMs on routed links of flintlock, and flintlockd replaces `standin`.

## Topology

```mermaid
flowchart TB
    subgraph dind["Docker in Docker"]
        etcd[("etcd<br/>identities, nodes, endpoints")]
        subgraph h1["host1: Cilium agent, no Kubernetes"]
            a1["microVM vm-a1<br/>tenant a"]
            ctl1["microvm.sh and standin:<br/>cilium-cni, chain, labels"]
        end
        subgraph h2["host2: Cilium agent, no Kubernetes"]
            a2["microVM vm-a2<br/>tenant a"]
            b2["microVM vm-b2<br/>tenant b"]
            ctl2["microvm.sh and standin"]
        end
        policies[["policy files: one namespaced<br/>policy for each tenant"]]
    end
    h1 <-- "etcd" --> etcd
    h2 <-- "etcd" --> etcd
    a1 <== "VXLAN: allowed" ==> a2
    a1 <-. "denied once tenants are isolated" .-> b2
    policies -.-> h1
    policies -.-> h2
```

For each microVM, on its host:

```mermaid
sequenceDiagram
    participant C as microvm.sh (flintlockd)
    participant N as cilium-cni
    participant A as Cilium agent
    participant S as standin (chaindrive.Chain)
    participant V as Cloud Hypervisor
    C->>C: make the namespace of the microVM
    C->>N: ADD, container ID = name of the microVM
    N->>A: create the endpoint: netkit pair, address
    Note over A: identity reserved:init: policy denies all
    C->>S: chain the adapter to eth0
    S-->>C: MAC and configuration of the guest
    C->>A: label the endpoint by its attachment ID<br/>(tenant as namespace, cluster, microVM),<br/>remove reserved:init, turn source checks on
    Note over A: identity from etcd, the same on every host
    C->>V: boot in the namespace, on the tap
```

## What it checks

| Check | Shows |
| ----- | ----- |
| The agents are ready, and find each other through etcd | Cilium 1.20.5 runs without Kubernetes, with netkit and VXLAN |
| An endpoint is restricted until it is labelled | between CNI ADD and labelling the endpoint has `reserved:init`, which policy denies |
| The labels of vm-a1 make its identity, which host2 knows | identities come from etcd and are the same on every host |
| The microVM boots and configures eth0 from the adapter | the chained adapter works behind Cilium's netkit device |
| vm-a1 to vm-a2 on the other host | the overlay carries microVMs between hosts |
| A spoofed source is dropped | source checks, once the controller turns them on |
| Tenant isolation: allowed within, denied across, both ways | namespaced Cilium policies select microVMs by their tenant |
| Hubble shows the denial | flows of microVMs are visible by their labels |
| After a restart of the agent, labels and traffic stay | Cilium restores the endpoints from its state |

## What a controller must do

Running Cilium without Kubernetes leaves to the controller what Kubernetes
does for pods. This demo does it in `microvm.sh`; in flintlock it is the
job of flintlockd, or of the agent beside it:

- **Find the endpoint** by its attachment ID, `cni-attachment-id:NAME:eth0`,
  where NAME is the CNI container ID, the name of the microVM.
- **Label it** with `k8s:io.kubernetes.pod.namespace=TENANT` and
  `k8s:io.cilium.k8s.policy.cluster=CLUSTER`, which Cilium requires in
  every policy selector, and with labels of its own, such as
  `flintlock:tenant` and `flintlock:microvm`.
- **Remove `reserved:init`**, in a call of its own: adding labels does not
  remove it, nor does deleting it in the same call, and an endpoint that
  keeps it stays restricted. Until it is gone, the agent also refuses to
  turn on source checks.
- **Turn on source checks** with `SourceIPVerification=Enabled`. Kubernetes
  turns them on for pods; an endpoint without Kubernetes has them off.
- **Distribute policies** as files in the directory of `--static-cnp-path`
  on every host. Cilium 1.20 has no API to import policies.
- **Label before the guest boots**: until then the endpoint is restricted.

## What Cilium 1.20 needs without Kubernetes

| Setting | Why |
| ------- | --- |
| `--enable-k8s=false`, `--kvstore=etcd`, `--identity-allocation-mode=kvstore` | state in etcd |
| `--kube-proxy-replacement=true` | netkit devices require it |
| `--static-cnp-path=DIR` | policies come from files |
| `IPAM=cilium`: `--ipam=kubernetes --ipv4-range=RANGE`, tunnel mode | the range of the host |
| `IPAM=cni`: `--ipam=delegated-plugin --local-router-ipv4=ADDR`, native routing | addresses from a CNI IPAM plugin; tunnel mode refuses the router address that this mode needs |
| `IPAM=cni`: `--enable-endpoint-health-checking=false` | the health endpoint would need an address from Cilium's IPAM |

With delegated IPAM a host publishes no range in etcd, so Cilium cannot
route between hosts itself, not even with direct node routes, and its BGP
control plane, which needs Kubernetes, advertises only ranges of Cilium's
own IPAM. A routing agent on each host must announce the addresses of its
microVMs: the same agent as for routed links.

## Running it

On a Linux host with Docker, KVM and Linux 6.8 or later with netkit:

```sh
hack/demo/cilium-kvstore/dind.sh            # build, start Docker in Docker, run the demo
IPAM=cni hack/demo/cilium-kvstore/dind.sh   # the same with addresses from a CNI IPAM plugin
hack/demo/cilium-kvstore/dind.sh teardown   # remove the container and its volume
```

It shares the driver, the guest and the downloads of
`hack/demo/chained-cilium`.

## Files

| File | Purpose |
| ---- | ------- |
| `dind.sh` | builds `standin`, runs the demo in Docker in Docker, tears it down |
| `run.sh` | etcd, the hosts, the agents, the microVMs, and the checks |
| `host.sh` | starts the Cilium agent of a host without Kubernetes |
| `microvm.sh` | what flintlockd does for a microVM: CNI ADD, chain, labels, boot |
| `policies/` | the namespaced policy of each tenant |
