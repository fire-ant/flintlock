// Package chaindrive drives the network of a microVM over netkit, in one of
// two ways:
//
//   - Create builds a routed link of its own, with the eBPF policy of the
//     microVM (ADRs 1433, 1434, 1437 and 1439);
//   - Chain joins the tap of the microVM to the device that another CNI
//     plugin made, which then owns the link and its policy (chained mode).
//
// A routed link is a tap and the peer of an L3 netkit pair in the network namespace
// of the microVM, and the netkit primary on the host, in the VRF of the
// segment, with a route for each address and routed prefix of the guest.
// The pair drops all traffic while no program is attached. Three eBPF
// programs carry the traffic:
//
//   - an adapter on the tap answers ARP and neighbour solicitation for the
//     link-local gateway (GatewayIPv4, GatewayIPv6) and sends the IP frames
//     of the guest to the netkit peer;
//   - a netkit peer program checks what the guest sends: its source must be
//     an address, shared address or routed prefix of the guest, and its
//     destination must pass the egress policy, or answer a connection that a
//     peer opened. It sets the tenant mark;
//   - a netkit primary program sends what the host routes to the guest to
//     the tap, and records the connections that peers open.
//
// The netkit programs end every packet with pass, drop or redirect. The
// default policy of a netkit pair applies only while no program is
// attached, so the policy is one program for each direction, not a chain.
//
// Create refuses a route that overlaps a route of another link in the
// table of the segment. The check holds within one process: flintlockd is
// the only process that creates links on a host.
//
// The package imports nothing else from flintlock. It needs Linux 6.8 or
// later.
//
// Run hack/scripts/generate-bpf.sh to regenerate the eBPF objects and their
// Go bindings.
package chaindrive

//go:generate ../../../hack/scripts/generate-bpf.sh
