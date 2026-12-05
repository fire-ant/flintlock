package chaindrive_test

import (
	"net"
	"net/netip"
	"testing"

	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// bridgedSpec is the spec of a guest on a bridge, with an address of each family and a
// shared address.
func bridgedSpec() chaindrive.Spec {
	return chaindrive.Spec{
		HostName:  "nkvm1",
		Namespace: "/run/netns/vm1",
		Bridge:    "br0",
		GuestMAC:  guestMAC,
		Addresses: []netip.Addr{netip.MustParseAddr("10.2.0.5"), netip.MustParseAddr("2001:db8:2::5")},
		Shared:    []netip.Addr{netip.MustParseAddr("10.2.0.100")},
		Mark:      chaindrive.Mark{Value: 0x00120000, Mask: 0x00ff0000},
	}
}

var allNodes = net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}

// neighbourAdvertisement returns the ICMPv6 part of an advertisement for target. A nil tlla
// leaves out the target link-layer address option.
func neighbourAdvertisement(target string, tlla net.HardwareAddr) []byte {
	message := neighbourSolicitation(target, nil)
	message[0] = 136

	if tlla != nil {
		message = append(message, 2, 1)
		message = append(message, tlla...)
	}

	return message
}

// icmpv6Message returns an ICMPv6 message of a type with a body of zeros.
func icmpv6Message(icmpType byte, body int) []byte {
	message := make([]byte, 4+body)
	message[0] = icmpType

	return message
}

func ip6Frame(src, dst string, message []byte) []byte {
	return ethFrame(allNodes, guestMAC, etherTypeIPv6, ipv6Packet(src, dst, protoICMPv6, 255, message))
}

// TestGuestOutL2 runs what the guest of a bridged link sends through guest_out_l2: ARP and
// neighbour discovery pass when they claim the MAC and the addresses of the guest only, what
// only the routers and DHCP servers of the segment send is dropped, and IP goes through the
// sources and rules as on a routed link.
func TestGuestOutL2(t *testing.T) {
	programs := loadPrograms(t, bridgedSpec())

	for _, tc := range []struct {
		name    string
		frame   []byte
		verdict uint32
		counter string
	}{
		{"an ARP request from the guest", ethFrame(broadcastMAC, guestMAC, etherTypeARP,
			arpPacket(1, guestMAC, "10.2.0.5", "10.2.0.1")), netkitPass, "out_pass_neighbour"},
		{"an ARP probe from no address", ethFrame(broadcastMAC, guestMAC, etherTypeARP,
			arpPacket(1, guestMAC, "0.0.0.0", "10.2.0.5")), netkitPass, "out_pass_neighbour"},
		{"a gratuitous ARP of the shared address", ethFrame(broadcastMAC, guestMAC, etherTypeARP,
			arpPacket(2, guestMAC, "10.2.0.100", "10.2.0.100")), netkitPass, "out_pass_neighbour"},
		{"an ARP reply for another address", ethFrame(otherMAC, guestMAC, etherTypeARP,
			arpPacket(2, guestMAC, "10.2.0.6", "10.2.0.1")), netkitDrop, "out_drop_neighbour"},
		{"an ARP reply from no address", ethFrame(otherMAC, guestMAC, etherTypeARP,
			arpPacket(2, guestMAC, "0.0.0.0", "10.2.0.1")), netkitDrop, "out_drop_neighbour"},
		{"an ARP request with another MAC", ethFrame(broadcastMAC, guestMAC, etherTypeARP,
			arpPacket(1, otherMAC, "10.2.0.5", "10.2.0.1")), netkitDrop, "out_drop_neighbour"},
		{"ARP that is not for IPv4 over Ethernet", ethFrame(broadcastMAC, guestMAC, etherTypeARP,
			arpWithHardwareLength(8)), netkitDrop, "out_drop_l2"},
		{"a frame from another MAC", ethFrame(otherMAC, otherMAC, etherTypeIPv4,
			ipv4Packet("10.2.0.5", "10.2.0.1", protoUDP, udpDatagram(1, 2))), netkitDrop, "out_drop_l2"},
		{"LLDP", ethFrame(broadcastMAC, guestMAC, etherTypeLLDP, make([]byte, 46)), netkitDrop, "out_drop_l2"},
		{"a VLAN tag in the frame", ethFrame(otherMAC, guestMAC, etherTypeVLAN, append([]byte{0, 10, 0x08, 0x00},
			ipv4Packet("10.2.0.5", "10.2.0.1", protoUDP, udpDatagram(1, 2))...)), netkitDrop, "out_drop_l2"},

		{"a solicitation from a link-local address", ip6Frame("fe80::5", "ff02::1:ff00:1",
			neighbourSolicitation("2001:db8:2::1", guestMAC)), netkitPass, "out_pass_neighbour"},
		{"a solicitation that detects a duplicate", ip6Frame("::", "ff02::1:ff00:5",
			neighbourSolicitation("2001:db8:2::5", nil)), netkitPass, "out_pass_neighbour"},
		{"a solicitation from no address with a link-layer address", ip6Frame("::", "ff02::1:ff00:5",
			neighbourSolicitation("2001:db8:2::5", guestMAC)), netkitDrop, "out_drop_neighbour"},
		{"a solicitation with another MAC", ip6Frame("2001:db8:2::5", "ff02::1:ff00:1",
			neighbourSolicitation("2001:db8:2::1", otherMAC)), netkitDrop, "out_drop_neighbour"},
		{"a solicitation from another address", ip6Frame("2001:db8:2::6", "ff02::1:ff00:1",
			neighbourSolicitation("2001:db8:2::1", guestMAC)), netkitDrop, "out_drop_neighbour"},
		{"an advertisement of the guest", ip6Frame("2001:db8:2::5", "ff02::1",
			neighbourAdvertisement("2001:db8:2::5", guestMAC)), netkitPass, "out_pass_neighbour"},
		{"an advertisement of a link-local address", ip6Frame("fe80::5", "ff02::1",
			neighbourAdvertisement("fe80::5", guestMAC)), netkitPass, "out_pass_neighbour"},
		{"an advertisement of another address", ip6Frame("fe80::5", "ff02::1",
			neighbourAdvertisement("2001:db8:2::6", guestMAC)), netkitDrop, "out_drop_neighbour"},
		{"an advertisement with another MAC", ip6Frame("2001:db8:2::5", "ff02::1",
			neighbourAdvertisement("2001:db8:2::5", otherMAC)), netkitDrop, "out_drop_neighbour"},
		{"an advertisement from no address", ip6Frame("::", "ff02::1",
			neighbourAdvertisement("2001:db8:2::5", nil)), netkitDrop, "out_drop_neighbour"},
		{"a router solicitation", ip6Frame("fe80::5", "ff02::2",
			icmpv6Message(133, 4)), netkitPass, "out_pass_neighbour"},
		{"an MLD report from no address", ethFrame(allNodes, guestMAC, etherTypeIPv6,
			ipv6Packet("::", "ff02::16", protoHop, 1, extensionHeader(protoICMPv6, icmpv6Message(143, 4)))),
			netkitPass, "out_pass_neighbour"},
		{"an MLD report from another address", ethFrame(allNodes, guestMAC, etherTypeIPv6,
			ipv6Packet("2001:db8:2::6", "ff02::16", protoHop, 1, extensionHeader(protoICMPv6, icmpv6Message(143, 4)))),
			netkitDrop, "out_drop_neighbour"},

		{"a router advertisement", ip6Frame("fe80::5", "ff02::1", icmpv6Message(134, 12)), netkitDrop, "out_drop_router"},
		{"a router advertisement behind an extension header", ethFrame(allNodes, guestMAC, etherTypeIPv6,
			ipv6Packet("fe80::5", "ff02::1", protoDstOpt, 255, extensionHeader(protoICMPv6, icmpv6Message(134, 12)))),
			netkitDrop, "out_drop_router"},
		{"a redirect", ip6Frame("fe80::5", "2001:db8:2::7", icmpv6Message(137, 36)), netkitDrop, "out_drop_router"},
		{"an MLD query", ip6Frame("fe80::5", "ff02::1", icmpv6Message(130, 20)), netkitDrop, "out_drop_router"},
		{"a DHCP answer", ethFrame(broadcastMAC, guestMAC, etherTypeIPv4,
			ipv4Packet("10.2.0.5", "255.255.255.255", protoUDP, udpDatagram(67, 68))), netkitDrop, "out_drop_router"},
		{"a DHCPv6 answer", ip6FrameUDP("2001:db8:2::5", "fe80::7", udpDatagram(547, 546)), netkitDrop, "out_drop_router"},

		{"a DHCP discover", dhcpFrame(broadcastMAC, "0.0.0.0", "255.255.255.255", dhcpMessage(1, "", "", false)),
			netkitPass, "out_pass_neighbour"},
		{"a DHCP renewal from the address of the guest", dhcpFrame(otherMAC, "10.2.0.5", "10.2.0.1",
			dhcpMessage(3, "", "10.2.0.5", false)), netkitPass, "out_pass_neighbour"},
		{"a DHCP discover for another MAC", dhcpFrame(broadcastMAC, "0.0.0.0", "255.255.255.255",
			dhcpForMAC(otherMAC)), netkitDrop, "out_drop_neighbour"},
		{"a DHCP request from another address", dhcpFrame(otherMAC, "10.2.0.6", "10.2.0.1",
			dhcpMessage(3, "", "10.2.0.6", false)), netkitDrop, "out_drop_neighbour"},
		{"a DHCPv6 solicit", ip6FrameUDP("fe80::5", "ff02::1:2", udpDatagram(546, 547)), netkitPass,
			"out_pass_neighbour"},
		{"a DHCPv6 solicit from another address", ip6FrameUDP("2001:db8:2::6", "ff02::1:2", udpDatagram(546, 547)),
			netkitDrop, "out_drop_neighbour"},

		{"IPv4 from the guest", ethFrame(otherMAC, guestMAC, etherTypeIPv4,
			ipv4Packet("10.2.0.5", "10.2.0.1", protoTCP, tcpSegment(40000, 443, tcpSYN))), netkitPass, "out_pass"},
		{"IPv4 from another address", ethFrame(otherMAC, guestMAC, etherTypeIPv4,
			ipv4Packet("10.2.0.6", "10.2.0.1", protoTCP, tcpSegment(40000, 443, tcpSYN))), netkitDrop, "out_drop_source"},
		{"IPv6 from a link-local address", ethFrame(otherMAC, guestMAC, etherTypeIPv6,
			ipv6Packet("fe80::5", "fe80::1", protoTCP, 64, tcpSegment(40000, 443, tcpSYN))), netkitDrop, "out_drop_source"},
		{"an echo request from a link-local address", ip6Frame("fe80::5", "fe80::1", icmpEcho(128, 1)),
			netkitDrop, "out_drop_source"},
		{"a metadata service", ethFrame(otherMAC, guestMAC, etherTypeIPv4,
			ipv4Packet("10.2.0.5", "169.254.169.254", protoTCP, tcpSegment(40000, 80, tcpSYN))), netkitDrop,
			"out_drop_blocked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gt := g.NewWithT(t)

			before, err := programs.Counters()
			gt.Expect(err).NotTo(g.HaveOccurred())

			verdict, _, err := programs.Run(chaindrive.GuestOut, tc.frame)
			gt.Expect(err).NotTo(g.HaveOccurred())

			gt.Expect(verdict).To(g.BeEquivalentTo(tc.verdict))

			after, err := programs.Counters()
			gt.Expect(err).NotTo(g.HaveOccurred())
			gt.Expect(after.ByName()[tc.counter]).To(g.Equal(before.ByName()[tc.counter]+1), tc.counter)

			// One verdict: a frame that passes as neighbour traffic is not also IP.
			verdicts := 0
			for name, value := range after.ByName() {
				if name != "out_bytes" && value != before.ByName()[name] {
					verdicts++
				}
			}
			gt.Expect(verdicts).To(g.Equal(1), "counters that moved")
		})
	}
}

// arpWithHardwareLength is an ARP request of the guest that gives another length of its
// hardware address.
func arpWithHardwareLength(length byte) []byte {
	arp := arpPacket(1, guestMAC, "10.2.0.5", "10.2.0.1")
	arp[4] = length

	return arp
}

// dhcpForMAC is a DHCP discover of the guest that asks for the lease of mac.
func dhcpForMAC(mac net.HardwareAddr) []byte {
	msg := dhcpMessage(1, "", "", false)
	copy(msg[28:34], mac)

	return msg
}

func ip6FrameUDP(src, dst string, datagram []byte) []byte {
	return ethFrame(otherMAC, guestMAC, etherTypeIPv6, ipv6Packet(src, dst, protoUDP, 64, datagram))
}

// TestGuestInL2 runs what the bridge sends to the guest through guest_in_l2: the frames for
// the MAC of the guest, broadcast and multicast reach it, and a flood of a frame for another
// MAC does not; a guest that gets replies only still gets ARP and neighbour discovery.
func TestGuestInL2(t *testing.T) {
	spec := bridgedSpec()
	spec.IngressRepliesOnly = true
	programs := loadPrograms(t, spec)

	syn := ipv4Packet("10.2.0.1", "10.2.0.5", protoTCP, tcpSegment(40000, 22, tcpSYN))

	for _, tc := range []struct {
		name    string
		frame   []byte
		verdict uint32
		counter string
	}{
		{"an ARP request", ethFrame(broadcastMAC, otherMAC, etherTypeARP,
			arpPacket(1, otherMAC, "10.2.0.1", "10.2.0.5")), tcActRedirect, "in_forward"},
		{"a solicitation", ethFrame(allNodes, otherMAC, etherTypeIPv6, ipv6Packet("fe80::1", "ff02::1:ff00:5",
			protoICMPv6, 255, neighbourSolicitation("2001:db8:2::5", otherMAC))), tcActRedirect, "in_forward"},
		{"a router advertisement", ethFrame(allNodes, otherMAC, etherTypeIPv6, ipv6Packet("fe80::1", "ff02::1",
			protoICMPv6, 255, icmpv6Message(134, 12))), tcActRedirect, "in_forward"},
		{"a frame for another MAC", ethFrame(otherMAC, otherMAC, etherTypeARP,
			arpPacket(2, otherMAC, "10.2.0.1", "10.2.0.6")), netkitDrop, "in_drop_l2"},
		{"LLDP", ethFrame(broadcastMAC, otherMAC, etherTypeLLDP, make([]byte, 46)), netkitDrop, "in_drop_l2"},
		{"a connection that the guest did not open", ethFrame(guestMAC, otherMAC, etherTypeIPv4, syn),
			netkitDrop, "in_drop_unsolicited"},
		{"a DHCP offer", ethFrame(broadcastMAC, otherMAC, etherTypeIPv4,
			ipv4Packet("10.2.0.1", "255.255.255.255", protoUDP, udpDatagram(67, 68))), tcActRedirect, "in_forward"},
		{"a DHCPv6 advertise", ethFrame(guestMAC, otherMAC, etherTypeIPv6,
			ipv6Packet("fe80::1", "fe80::5", protoUDP, 64, udpDatagram(547, 546))), tcActRedirect, "in_forward"},
		{"a datagram to the port of a DHCP client from another port", ethFrame(guestMAC, otherMAC, etherTypeIPv4,
			ipv4Packet("10.2.0.1", "10.2.0.5", protoUDP, udpDatagram(1067, 68))), netkitDrop, "in_drop_unsolicited"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gt := g.NewWithT(t)

			before, err := programs.Counters()
			gt.Expect(err).NotTo(g.HaveOccurred())

			verdict, out, err := programs.Run(chaindrive.GuestIn, tc.frame)
			gt.Expect(err).NotTo(g.HaveOccurred())
			gt.Expect(verdict).To(g.BeEquivalentTo(tc.verdict))

			if tc.verdict == tcActRedirect {
				gt.Expect(out[:len(tc.frame)]).To(g.Equal(tc.frame), "the frame reaches the guest as it is")
			}

			after, err := programs.Counters()
			gt.Expect(err).NotTo(g.HaveOccurred())
			gt.Expect(after.ByName()[tc.counter]).To(g.Equal(before.ByName()[tc.counter]+1), tc.counter)
		})
	}
}

// TestBridgedSpec refuses what a bridged link does not have.
func TestBridgedSpec(t *testing.T) {
	for name, change := range map[string]func(*chaindrive.Spec){
		"a VRF as well": func(s *chaindrive.Spec) { s.VRF = "vrf-a" },
		"a gateway":     func(s *chaindrive.Spec) { s.Gateway = prefix("10.2.0.1/24") },
		"DHCP":          func(s *chaindrive.Spec) { s.DHCP = true },
	} {
		t.Run(name, func(t *testing.T) {
			spec := bridgedSpec()
			change(&spec)

			_, err := chaindrive.LoadPrograms(spec, testTapIndex, testPeerIndex)
			g.NewWithT(t).Expect(err).To(g.MatchError(g.ContainSubstring("bridged")))
		})
	}
}

// TestBridgedRepliesOnly lets the reply to a connection that the guest opened reach a guest
// that gets replies only.
func TestBridgedRepliesOnly(t *testing.T) {
	spec := bridgedSpec()
	spec.IngressRepliesOnly = true
	programs := loadPrograms(t, spec)
	gt := g.NewWithT(t)

	syn := ethFrame(otherMAC, guestMAC, etherTypeIPv4, ipv4Packet("10.2.0.5", "10.2.0.1", protoTCP, tcpSegment(40000, 443, tcpSYN)))
	verdict, _, err := programs.Run(chaindrive.GuestOut, syn)
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(verdict).To(g.BeEquivalentTo(netkitPass))

	synAck := ethFrame(guestMAC, otherMAC, etherTypeIPv4,
		ipv4Packet("10.2.0.1", "10.2.0.5", protoTCP, tcpSegment(443, 40000, tcpSYN|tcpACK)))
	verdict, _, err = programs.Run(chaindrive.GuestIn, synAck)
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(verdict).To(g.BeEquivalentTo(tcActRedirect), "the reply to the connection of the guest")
}

// TestGuestOutL2LimitsNeighbours counts ARP against the packets a second of the guest, so that
// a guest cannot flood its segment with it.
func TestGuestOutL2LimitsNeighbours(t *testing.T) {
	spec := bridgedSpec()
	spec.Limits = &chaindrive.Limits{PacketsPerSecond: 5}
	programs := loadPrograms(t, spec)
	gt := g.NewWithT(t)

	arp := ethFrame(broadcastMAC, guestMAC, etherTypeARP, arpPacket(1, guestMAC, "10.2.0.5", "10.2.0.1"))
	passed := 0

	for range 50 {
		verdict, _, err := programs.Run(chaindrive.GuestOut, arp)
		gt.Expect(err).NotTo(g.HaveOccurred())

		if verdict == netkitPass {
			passed++
		}
	}

	gt.Expect(passed).To(g.BeNumerically("<=", 6), "about a second of packets")
	gt.Expect(passed).To(g.BeNumerically(">=", 5))

	counters, err := programs.Counters()
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(counters.RateDropPackets).To(g.BeNumerically(">=", 44))
}
