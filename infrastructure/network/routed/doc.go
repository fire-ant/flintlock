// Package routed attaches network interfaces of microVMs to the routed networks of the host
// (ADRs 1437 and 1440). Each microVM gets a network namespace of its own, in which a
// chaindrive link puts the tap that the VMM opens; the netkit pair of the link connects the
// namespace to the VRF of the network, with a host route to the address of the guest.
//
// The service pins the programs and maps of each link in a bpffs (ADR 1439), so the policy
// of a microVM stays enforced and keeps its state while flintlockd is stopped. After a
// restart, the attach step of each microVM adopts its pinned link.
//
// Limits of the spike:
//
//   - A pinned link that does not match its microVM is left as it is, with an error, and not
//     replaced make-before-break, and an upgrade does not replace the programs of adopted
//     links.
//   - Pins of microVMs that no longer exist are removed only by their delete.
//   - A link that is gone while its microVM runs is built again in a new namespace, but the
//     VMM stays on the tap of the old one until the microVM is created again.
package routed
