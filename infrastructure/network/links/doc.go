// Package links attaches network interfaces of microVMs to the networks of the host, which
// flintlockd links them to with eBPF (ADRs 1437, 1438 and 1440). Each microVM gets a network
// namespace of its own, in which a chaindrive link puts the tap that the VMM opens; the netkit
// pair of the link connects the namespace to its network.
//
// A network is of a kind, which a provider builds the link of: routed (routed_linux.go), whose
// VRF routes the addresses of the guest to its link, or bridged (bridged_linux.go), whose
// bridge the link is a port of. The rest of the life of a link is the same for every kind:
// its namespace, its pins, its adoption after a restart, its egress policy and rate limit, its
// state and drop events, and the learning of the addresses of a bridged guest.
//
// The service pins the programs and maps of each link in a bpffs (ADR 1439), so the policy
// of a microVM stays enforced and keeps its state while flintlockd is stopped. After a
// restart, the attach step of each microVM adopts its pinned link.
package links
