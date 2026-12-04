// Package routed attaches network interfaces of microVMs to the routed networks of the host
// (ADRs 1437 and 1440). Each microVM gets a network namespace of its own, in which a
// chaindrive link puts the tap that the VMM opens; the netkit pair of the link connects the
// namespace to the VRF of the network, with a host route to the address of the guest.
//
// Limits of the spike, which pinning and adoption (ADR 1439) are to lift:
//
//   - The eBPF programs of a link stay attached only while the service holds the link. After
//     a restart of flintlockd, the devices of a link remain and drop all traffic of the
//     microVM, which flintlockd still reports as created.
//   - A link that is gone while its microVM runs, such as one that an operator deleted, is
//     built again in a new namespace, but the VMM stays on the tap of the old one until the
//     microVM is created again.
package routed
