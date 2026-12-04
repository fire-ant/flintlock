// Package routed attaches network interfaces of microVMs to the routed networks of the host
// (ADRs 1437 and 1440). Each microVM gets a network namespace of its own, in which a
// chaindrive link puts the tap that the VMM opens; the netkit pair of the link connects the
// namespace to the VRF of the network, with a host route to the address of the guest.
//
// The eBPF programs of a link stay attached only while the service holds the link. After a
// restart of flintlockd, the devices of a link remain but drop all traffic of the microVM,
// until pinning and adoption (ADR 1439) are implemented.
package routed
