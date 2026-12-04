package microvmlink_test

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	g "github.com/onsi/gomega"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/microvmlink"
)

// These tests run single frames through the programs with BPF_PROG_TEST_RUN.
// They need root and Linux 6.8 or later, and skip otherwise.
//
// BPF_PROG_TEST_RUN refuses frames shorter than an Ethernet or an IPv4
// header, so truncated frames are tested through a real tap in
// TestLink_rawFrames.

const (
	tcActShot     = 2
	tcActRedirect = 7
	netkitPass    = 0
	netkitDrop    = 2

	testTapIndex  = 41
	testPeerIndex = 42
)

func loadPrograms(t *testing.T, spec microvmlink.Spec) *microvmlink.Programs {
	t.Helper()

	if os.Geteuid() != 0 {
		t.Skip("loading eBPF programs needs root")
	}

	programs, err := microvmlink.LoadPrograms(spec, testTapIndex, testPeerIndex)
	if errors.Is(err, ebpf.ErrNotSupported) {
		t.Skipf("the kernel does not support the programs: %v", err)
	}

	if errors.Is(err, os.ErrPermission) {
		t.Skipf("loading eBPF programs needs CAP_BPF: %v", err)
	}

	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = programs.Close() })

	return programs
}

type frameCase struct {
	name    string
	frame   []byte
	verdict uint32
}

func runCases(t *testing.T, programs *microvmlink.Programs, program string, cases []frameCase) {
	t.Helper()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			verdict, _, err := programs.Run(program, tc.frame)
			g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())
			g.NewWithT(t).Expect(verdict).To(g.Equal(tc.verdict))
		})
	}
}

func fromGuest(etherType uint16, payload []byte) []byte {
	return ethFrame(microvmlink.GatewayMAC, guestMAC, etherType, payload)
}

// After the adapter, a frame of the guest reaches the netkit peer with the
// all-zero MAC of the primary.
func toPeer(etherType uint16, payload []byte) []byte {
	return ethFrame(zeroMAC, guestMAC, etherType, payload)
}

func TestTapIn(t *testing.T) {
	programs := loadPrograms(t, validSpec())

	runCases(t, programs, microvmlink.TapIn, []frameCase{
		{"ARP for another address", ethFrame(broadcastMAC, guestMAC, etherTypeARP,
			arpPacket(1, guestMAC, "10.1.0.5", "10.1.0.1")), tcActShot},
		{"ARP reply for the gateway", ethFrame(broadcastMAC, guestMAC, etherTypeARP,
			arpPacket(2, guestMAC, "10.1.0.5", "169.254.1.1")), tcActShot},
		{"ARP with another sender MAC", ethFrame(broadcastMAC, guestMAC, etherTypeARP,
			arpPacket(1, otherMAC, "10.1.0.5", "169.254.1.1")), tcActShot},
		{"frame from another MAC", ethFrame(microvmlink.GatewayMAC, otherMAC, etherTypeIPv4,
			ipv4Packet("10.1.0.5", "192.0.2.10", protoUDP, udpDatagram(1, 2))), tcActShot},
		{"VLAN tag", fromGuest(etherTypeVLAN, []byte{0, 10, 0x08, 0x00}), tcActShot},
		{"other EtherType", fromGuest(etherTypeLLDP, make([]byte, 46)), tcActShot},
		{"IPv4 broadcast", ethFrame(broadcastMAC, guestMAC, etherTypeIPv4,
			ipv4Packet("10.1.0.5", "255.255.255.255", protoUDP, udpDatagram(68, 67))), tcActShot},
		{"IPv6 multicast", ethFrame([]byte{0x33, 0x33, 0, 0, 0, 0x16}, guestMAC, etherTypeIPv6,
			ipv6Packet("fe80::5", "ff02::16", protoICMPv6, 1, []byte{143, 0, 0, 0})), tcActShot},
		{"solicitation with hop limit 64", fromGuest(etherTypeIPv6,
			ipv6Packet("fe80::5", "fe80::1", protoICMPv6, 64, neighbourSolicitation("fe80::1", guestMAC))), tcActShot},
		{"duplicate address detection", ethFrame([]byte{0x33, 0x33, 0xff, 0, 0, 5}, guestMAC, etherTypeIPv6,
			ipv6Packet("::", "ff02::1:ff00:5", protoICMPv6, 255, neighbourSolicitation("2001:db8:1::5", nil))), tcActShot},
		{"solicitation for another target", fromGuest(etherTypeIPv6,
			ipv6Packet("fe80::5", "fe80::9", protoICMPv6, 255, neighbourSolicitation("fe80::9", guestMAC))), tcActShot},
		{"solicitation with another MAC in the option", fromGuest(etherTypeIPv6,
			ipv6Packet("fe80::5", "fe80::1", protoICMPv6, 255, neighbourSolicitation("fe80::1", otherMAC))), tcActShot},
		{"multicast solicitation without the option", ethFrame([]byte{0x33, 0x33, 0xff, 0, 0, 1}, guestMAC,
			etherTypeIPv6, ipv6Packet("fe80::5", "ff02::1:ff00:1", protoICMPv6, 255,
				neighbourSolicitation("fe80::1", nil))), tcActShot},
		{"solicitation for the gateway from the unspecified address", fromGuest(etherTypeIPv6,
			ipv6Packet("::", "fe80::1", protoICMPv6, 255, neighbourSolicitation("fe80::1", nil))), tcActShot},
	})

	counters, err := programs.Counters()
	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())
	g.NewWithT(t).Expect(counters.TapDropMAC).To(g.Equal(uint64(1)))
	g.NewWithT(t).Expect(counters.TapDropVLAN).To(g.Equal(uint64(1)))
	g.NewWithT(t).Expect(counters.TapForward).To(g.BeZero())
}

func TestTapIn_answersARPForTheGateway(t *testing.T) {
	gt := g.NewWithT(t)
	programs := loadPrograms(t, validSpec())

	verdict, out, err := programs.Run(microvmlink.TapIn, ethFrame(broadcastMAC, guestMAC, etherTypeARP,
		arpPacket(1, guestMAC, "10.1.0.5", "169.254.1.1")))
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(verdict).To(g.BeEquivalentTo(tcActRedirect), "the reply goes back to the tap")

	gt.Expect(out[0:6]).To(g.BeEquivalentTo(guestMAC))
	gt.Expect(out[6:12]).To(g.BeEquivalentTo(microvmlink.GatewayMAC))
	arp := out[14:42]
	gt.Expect(binary.BigEndian.Uint16(arp[6:8])).To(g.Equal(uint16(2)), "an ARP reply")
	gt.Expect(arp[8:14]).To(g.BeEquivalentTo(microvmlink.GatewayMAC))
	gt.Expect(arp[14:18]).To(g.Equal([]byte{169, 254, 1, 1}))
	gt.Expect(arp[18:24]).To(g.BeEquivalentTo(guestMAC))
	gt.Expect(arp[24:28]).To(g.Equal([]byte{10, 1, 0, 5}))
}

func TestTapIn_answersNeighbourSolicitationForTheGateway(t *testing.T) {
	tests := map[string]struct {
		dstMAC net.HardwareAddr
		dst    string
		slla   net.HardwareAddr
	}{
		// What Linux sends to resolve the gateway.
		"multicast with the option": {[]byte{0x33, 0x33, 0xff, 0, 0, 1}, "ff02::1:ff00:1", guestMAC},
		// A unicast probe can leave out the option (RFC 4861, 4.3).
		"unicast without the option": {microvmlink.GatewayMAC, "fe80::1", nil},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			gt := g.NewWithT(t)
			programs := loadPrograms(t, validSpec())

			solicitation := neighbourSolicitation("fe80::1", tc.slla)

			verdict, out, err := programs.Run(microvmlink.TapIn, ethFrame(tc.dstMAC, guestMAC,
				etherTypeIPv6, ipv6Packet("fe80::5", tc.dst, protoICMPv6, 255, solicitation)))
			gt.Expect(err).NotTo(g.HaveOccurred())
			gt.Expect(verdict).To(g.BeEquivalentTo(tcActRedirect))

			gt.Expect(out[0:6]).To(g.BeEquivalentTo(guestMAC))
			gt.Expect(out[6:12]).To(g.BeEquivalentTo(microvmlink.GatewayMAC))

			ip := out[14:54]
			gt.Expect(binary.BigEndian.Uint16(ip[4:6])).To(g.BeEquivalentTo(len(solicitation)), "payload length")
			gt.Expect(ip[7]).To(g.Equal(byte(255)), "hop limit")
			gt.Expect(ip[8:24]).To(g.Equal(netip.MustParseAddr("fe80::1").AsSlice()), "from the gateway")
			gt.Expect(ip[24:40]).To(g.Equal(netip.MustParseAddr("fe80::5").AsSlice()), "to the guest")

			message := out[54 : 54+len(solicitation)]
			gt.Expect(message[0]).To(g.Equal(byte(136)), "a neighbour advertisement")
			gt.Expect(message[4]).To(g.Equal(byte(0xe0)), "router, solicited and override")
			gt.Expect(message[8:24]).To(g.Equal(netip.MustParseAddr("fe80::1").AsSlice()), "for the gateway")

			if tc.slla != nil {
				gt.Expect(message[24:26]).To(g.Equal([]byte{2, 1}), "a target link-layer address option")
				gt.Expect(message[26:32]).To(g.BeEquivalentTo(microvmlink.GatewayMAC))
			}

			var src, dst [16]byte
			copy(src[:], ip[8:24])
			copy(dst[:], ip[24:40])
			gt.Expect(icmpv6Sum(src, dst, message)).To(g.Equal(uint16(0xffff)), "the checksum is correct")
		})
	}
}

func TestTapIn_forwardsIPWithThePrimaryMAC(t *testing.T) {
	gt := g.NewWithT(t)
	programs := loadPrograms(t, validSpec())

	frame := fromGuest(etherTypeIPv4, ipv4Packet("10.1.0.5", "192.0.2.10", protoTCP, tcpSegment(40000, 443, tcpSYN)))

	verdict, out, err := programs.Run(microvmlink.TapIn, frame)
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(verdict).To(g.BeEquivalentTo(tcActRedirect))
	gt.Expect(out[0:6]).To(g.BeEquivalentTo(zeroMAC))
	gt.Expect(out[6:len(frame)]).To(g.Equal(frame[6:]), "nothing else changes")
}

func egressSpec() microvmlink.Spec {
	spec := validSpec()
	spec.Egress = &microvmlink.EgressPolicy{
		Mode: microvmlink.EgressAllowList,
		Allow: []microvmlink.EgressRule{
			{Prefix: prefix("192.0.2.10/32"), Ports: []microvmlink.PortRange{tcp(443, 443)}},
			{Prefix: prefix("198.51.100.0/24")},
			{Prefix: prefix("2001:db8:ff::/64"), Ports: []microvmlink.PortRange{tcp(443, 443)}},
		},
		Deny: []netip.Prefix{prefix("198.51.100.66/32")},
	}

	return spec
}

func TestGuestOut(t *testing.T) {
	programs := loadPrograms(t, egressSpec())

	sixExtensions := extensionHeader(protoDstOpt, extensionHeader(protoDstOpt, extensionHeader(protoDstOpt,
		extensionHeader(protoDstOpt, extensionHeader(protoTCP, tcpSegment(40000, 443, tcpSYN))))))

	runCases(t, programs, microvmlink.GuestOut, []frameCase{
		{"allowed port", toPeer(etherTypeIPv4, ipv4Packet("10.1.0.5", "192.0.2.10", protoTCP,
			tcpSegment(40000, 443, tcpSYN))), netkitPass},
		{"other port", toPeer(etherTypeIPv4, ipv4Packet("10.1.0.5", "192.0.2.10", protoTCP,
			tcpSegment(40000, 80, tcpSYN))), netkitDrop},
		{"ICMP to a port rule", toPeer(etherTypeIPv4, ipv4Packet("10.1.0.5", "192.0.2.10", protoICMP,
			icmpEcho(8, 1))), netkitDrop},
		{"source not of the guest", toPeer(etherTypeIPv4, ipv4Packet("10.1.0.9", "198.51.100.7", protoUDP,
			udpDatagram(1, 2))), netkitDrop},
		{"routed source", toPeer(etherTypeIPv4, ipv4Packet("10.244.1.7", "198.51.100.7", protoUDP,
			udpDatagram(1, 2))), netkitPass},
		{"shared source", toPeer(etherTypeIPv4, ipv4Packet("10.1.0.100", "198.51.100.7", protoICMP,
			icmpEcho(8, 1))), netkitPass},
		{"denied destination", toPeer(etherTypeIPv4, ipv4Packet("10.1.0.5", "8.8.8.8", protoUDP,
			udpDatagram(1, 53))), netkitDrop},
		{"blocked destination", toPeer(etherTypeIPv4, ipv4Packet("10.1.0.5", "198.51.100.66", protoUDP,
			udpDatagram(1, 2))), netkitDrop},
		{"metadata service", toPeer(etherTypeIPv4, ipv4Packet("10.1.0.5", "169.254.169.254", protoTCP,
			tcpSegment(40000, 80, tcpSYN))), netkitDrop},
		{"header length below 5", toPeer(etherTypeIPv4, func() []byte {
			ip := ipv4Packet("10.1.0.5", "198.51.100.7", protoUDP, udpDatagram(1, 2))
			ip[0] = 0x44

			return ip
		}()), netkitDrop},
		{"truncated TCP", toPeer(etherTypeIPv4, ipv4Packet("10.1.0.5", "198.51.100.7", protoTCP, []byte{1})), netkitDrop},
		{"later fragment to a port rule", toPeer(etherTypeIPv4, laterFragment(ipv4Packet("10.1.0.5", "192.0.2.10",
			protoTCP, make([]byte, 8)))), netkitDrop},
		{"later fragment to an allow of all", toPeer(etherTypeIPv4, laterFragment(ipv4Packet("10.1.0.5",
			"198.51.100.7", protoUDP, make([]byte, 8)))), netkitPass},
		{"IPv6 allowed port", toPeer(etherTypeIPv6, ipv6Packet("2001:db8:1::5", "2001:db8:ff::1", protoTCP, 64,
			tcpSegment(40000, 443, tcpSYN))), netkitPass},
		{"IPv6 other port", toPeer(etherTypeIPv6, ipv6Packet("2001:db8:1::5", "2001:db8:ff::1", protoTCP, 64,
			tcpSegment(40000, 80, tcpSYN))), netkitDrop},
		{"IPv6 first fragment", toPeer(etherTypeIPv6, ipv6Packet("2001:db8:1::5", "2001:db8:ff::1", protoFrag, 64,
			fragmentHeader(protoTCP, 0, tcpSegment(40000, 443, tcpSYN)))), netkitPass},
		{"IPv6 later fragment", toPeer(etherTypeIPv6, ipv6Packet("2001:db8:1::5", "2001:db8:ff::1", protoFrag, 64,
			fragmentHeader(protoTCP, 8, make([]byte, 8)))), netkitDrop},
		{"IPv6 behind a hop-by-hop header", toPeer(etherTypeIPv6, ipv6Packet("2001:db8:1::5", "2001:db8:ff::1",
			protoHop, 64, extensionHeader(protoTCP, tcpSegment(40000, 443, tcpSYN)))), netkitPass},
		{"IPv6 behind too many extension headers", toPeer(etherTypeIPv6, ipv6Packet("2001:db8:1::5",
			"2001:db8:ff::1", protoDstOpt, 64, sixExtensions)), netkitDrop},
		{"IPv4-mapped IPv6 source", toPeer(etherTypeIPv6, ipv6Packet("::ffff:10.1.0.5", "2001:db8:ff::1", protoTCP,
			64, tcpSegment(40000, 443, tcpSYN))), netkitDrop},
		{"link-local IPv6 source", toPeer(etherTypeIPv6, ipv6Packet("fe80::5", "2001:db8:ff::1", protoTCP,
			64, tcpSegment(40000, 443, tcpSYN))), netkitDrop},
		{"ARP", toPeer(etherTypeARP, arpPacket(1, guestMAC, "10.1.0.5", "169.254.1.1")), netkitDrop},
		{"IPv4 options", toPeer(etherTypeIPv4, withOptions(ipv4Packet("10.1.0.5", "198.51.100.7", protoUDP,
			udpDatagram(1, 2)))), netkitDrop},
		{"IPv6 routing header with segments left", toPeer(etherTypeIPv6, ipv6Packet("2001:db8:1::5",
			"2001:db8:ff::1", protoRouting, 64, routingHeader(protoTCP, 1, tcpSegment(40000, 443, tcpSYN)))), netkitDrop},
		{"IPv6 routing header without segments left", toPeer(etherTypeIPv6, ipv6Packet("2001:db8:1::5",
			"2001:db8:ff::1", protoRouting, 64, routingHeader(protoTCP, 0, tcpSegment(40000, 443, tcpSYN)))), netkitPass},
	})
}

// An ICMP error of the guest passes where an answer to the packet that it
// quotes passes, so that path MTU discovery works for connections of the
// guest and of the prefixes that it routes.
func TestGuestOut_icmpErrors(t *testing.T) {
	gt := g.NewWithT(t)
	programs := loadPrograms(t, egressSpec())

	now := monotonicNs(t)
	peer := netip.MustParseAddr("8.8.8.8")

	for _, flow := range []microvmlink.Flow{
		{Protocol: protoTCP, Guest: netip.MustParseAddr("10.1.0.5"), GuestPort: 7000, Peer: peer, PeerPort: 40000},
		{Protocol: protoTCP, Guest: netip.MustParseAddr("10.244.1.7"), GuestPort: 7000, Peer: peer, PeerPort: 40000},
		{Protocol: protoICMP, Guest: netip.MustParseAddr("10.1.0.5"), GuestPort: 7, Peer: peer, PeerPort: 7},
		{Protocol: protoTCP, Guest: netip.MustParseAddr("10.1.0.5"), GuestPort: 7000,
			Peer: netip.MustParseAddr("169.254.169.254"), PeerPort: 80},
	} {
		gt.Expect(programs.SetFlow(flow, now)).To(g.Succeed())
	}

	const fragmentationNeeded, packetTooBig = 3, 2

	quote := func(src, dst string, sport, dport uint16) []byte {
		return ipv4Packet(src, dst, protoTCP, tcpSegment(sport, dport, tcpACK))
	}
	errorFrom := func(guest, peer string, quoted []byte) []byte {
		return toPeer(etherTypeIPv4, ipv4Packet(guest, peer, protoICMP, icmpError(fragmentationNeeded, 4, quoted)))
	}

	runCases(t, programs, microvmlink.GuestOut, []frameCase{
		{"to an allowed port of the peer", errorFrom("10.1.0.5", "192.0.2.10",
			quote("192.0.2.10", "10.1.0.5", 443, 40000)), netkitPass},
		{"to another port of the peer", errorFrom("10.1.0.5", "192.0.2.10",
			quote("192.0.2.10", "10.1.0.5", 80, 40000)), netkitDrop},
		{"for a connection that the peer opened", errorFrom("10.1.0.5", "8.8.8.8",
			quote("8.8.8.8", "10.1.0.5", 40000, 7000)), netkitPass},
		{"for a connection that the peer opened to a routed prefix", errorFrom("10.1.0.5", "8.8.8.8",
			quote("8.8.8.8", "10.244.1.7", 40000, 7000)), netkitPass},
		{"for an echo request of the peer", errorFrom("10.1.0.5", "8.8.8.8",
			ipv4Packet("8.8.8.8", "10.1.0.5", protoICMP, icmpEcho(8, 7))), netkitPass},
		{"for an unknown connection", errorFrom("10.1.0.5", "8.8.8.8",
			quote("8.8.8.8", "10.1.0.5", 40001, 7000)), netkitDrop},
		{"quoting a packet of another sender", errorFrom("10.1.0.5", "8.8.8.8",
			quote("9.9.9.9", "10.1.0.5", 40000, 7000)), netkitDrop},
		{"quoting a packet to another address", errorFrom("10.1.0.5", "8.8.8.8",
			quote("8.8.8.8", "10.1.0.9", 40000, 7000)), netkitDrop},
		{"to an allowed port, quoting a packet to another address", errorFrom("10.1.0.5", "192.0.2.10",
			quote("192.0.2.10", "10.1.0.9", 443, 40000)), netkitDrop},
		{"quoting another protocol, to an allow of all", errorFrom("10.1.0.5", "198.51.100.7",
			ipv4Packet("198.51.100.7", "10.1.0.5", 50, make([]byte, 8))), netkitPass},
		{"quoting a later fragment, to an allow of all", errorFrom("10.1.0.5", "198.51.100.7",
			laterFragment(quote("198.51.100.7", "10.1.0.5", 443, 40000))), netkitPass},
		{"quoting another protocol, to an allowed port", errorFrom("10.1.0.5", "192.0.2.10",
			ipv4Packet("192.0.2.10", "10.1.0.5", 50, make([]byte, 8))), netkitDrop},
		{"quoting another protocol, to a denied destination", errorFrom("10.1.0.5", "8.8.8.8",
			ipv4Packet("8.8.8.8", "10.1.0.5", 50, make([]byte, 8))), netkitDrop},
		{"quoting an echo reply", errorFrom("10.1.0.5", "8.8.8.8",
			ipv4Packet("8.8.8.8", "10.1.0.5", protoICMP, icmpEcho(0, 7))), netkitDrop},
		{"to a blocked destination", errorFrom("10.1.0.5", "169.254.169.254",
			quote("169.254.169.254", "10.1.0.5", 80, 7000)), netkitDrop},
		{"quoting a truncated packet", errorFrom("10.1.0.5", "192.0.2.10",
			quote("192.0.2.10", "10.1.0.5", 443, 40000)[:22]), netkitDrop},
		{"IPv6 to an allowed port of the peer", toPeer(etherTypeIPv6, ipv6Packet("2001:db8:1::5", "2001:db8:ff::1",
			protoICMPv6, 64, icmpError(packetTooBig, 0, ipv6Packet("2001:db8:ff::1", "2001:db8:1::5", protoTCP, 60,
				tcpSegment(443, 40000, tcpACK))))), netkitPass},
		{"IPv6 quoting a packet with extension headers", toPeer(etherTypeIPv6, ipv6Packet("2001:db8:1::5",
			"2001:db8:ff::1", protoICMPv6, 64, icmpError(packetTooBig, 0, ipv6Packet("2001:db8:ff::1",
				"2001:db8:1::5", protoDstOpt, 60, extensionHeader(protoTCP, tcpSegment(443, 40000, tcpACK)))))), netkitDrop},
	})
}

func monotonicNs(t *testing.T) uint64 {
	t.Helper()

	var now unix.Timespec
	g.NewWithT(t).Expect(unix.ClockGettime(unix.CLOCK_MONOTONIC, &now)).To(g.Succeed())

	return uint64(now.Nano())
}

// A packet to a denied destination passes when it answers a connection that
// the peer opened, and only then.
func TestGuestOut_replies(t *testing.T) {
	gt := g.NewWithT(t)
	programs := loadPrograms(t, egressSpec())

	guest, peer := netip.MustParseAddr("10.1.0.5"), netip.MustParseAddr("8.8.8.8")
	now := monotonicNs(t)

	tcpFlow := microvmlink.Flow{Protocol: protoTCP, Guest: guest, GuestPort: 7000, Peer: peer, PeerPort: 40000}
	udpFlow := microvmlink.Flow{Protocol: protoUDP, Guest: guest, GuestPort: 53, Peer: peer, PeerPort: 40001}
	echoFlow := microvmlink.Flow{Protocol: protoICMP, Guest: guest, GuestPort: 7, Peer: peer, PeerPort: 7}
	metadataFlow := microvmlink.Flow{Protocol: protoTCP, Guest: guest, GuestPort: 7000,
		Peer: netip.MustParseAddr("169.254.169.254"), PeerPort: 80}

	for _, flow := range []microvmlink.Flow{tcpFlow, udpFlow, echoFlow, metadataFlow} {
		gt.Expect(programs.SetFlow(flow, now)).To(g.Succeed())
	}

	runCases(t, programs, microvmlink.GuestOut, []frameCase{
		{"TCP reply", toPeer(etherTypeIPv4, ipv4Packet("10.1.0.5", "8.8.8.8", protoTCP,
			tcpSegment(7000, 40000, tcpSYN|tcpACK))), netkitPass},
		{"TCP SYN from the service port", toPeer(etherTypeIPv4, ipv4Packet("10.1.0.5", "8.8.8.8", protoTCP,
			tcpSegment(7000, 40000, tcpSYN))), netkitDrop},
		{"TCP to another port of the peer", toPeer(etherTypeIPv4, ipv4Packet("10.1.0.5", "8.8.8.8", protoTCP,
			tcpSegment(7000, 40002, tcpACK))), netkitDrop},
		{"UDP reply", toPeer(etherTypeIPv4, ipv4Packet("10.1.0.5", "8.8.8.8", protoUDP,
			udpDatagram(53, 40001))), netkitPass},
		{"echo reply", toPeer(etherTypeIPv4, ipv4Packet("10.1.0.5", "8.8.8.8", protoICMP,
			icmpEcho(0, 7))), netkitPass},
		{"echo request with the id of a flow", toPeer(etherTypeIPv4, ipv4Packet("10.1.0.5", "8.8.8.8", protoICMP,
			icmpEcho(8, 7))), netkitDrop},
		{"reply to a blocked destination", toPeer(etherTypeIPv4, ipv4Packet("10.1.0.5", "169.254.169.254", protoTCP,
			tcpSegment(7000, 80, tcpACK))), netkitDrop},
		{"reply from another source", toPeer(etherTypeIPv4, ipv4Packet("10.1.0.100", "8.8.8.8", protoTCP,
			tcpSegment(7000, 40000, tcpACK))), netkitDrop},
	})

	const udpTimeout = 120 * time.Second
	if now < uint64(2*udpTimeout) {
		t.Skip("the host has been up for less than the UDP flow timeout")
	}

	gt.Expect(programs.SetFlow(udpFlow, now-uint64(udpTimeout+10*time.Second))).To(g.Succeed())
	runCases(t, programs, microvmlink.GuestOut, []frameCase{
		{"UDP reply after the flow expired", toPeer(etherTypeIPv4, ipv4Packet("10.1.0.5", "8.8.8.8", protoUDP,
			udpDatagram(53, 40001))), netkitDrop},
	})
}

func TestGuestIn(t *testing.T) {
	gt := g.NewWithT(t)
	programs := loadPrograms(t, egressSpec())

	host := func(payload []byte) []byte { return ethFrame(zeroMAC, zeroMAC, etherTypeIPv4, payload) }

	verdict, out, err := programs.Run(microvmlink.GuestIn,
		host(ipv4Packet("8.8.8.8", "10.1.0.5", protoTCP, tcpSegment(40000, 7000, tcpSYN))))
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(verdict).To(g.BeEquivalentTo(tcActRedirect), "to the tap")
	gt.Expect(out[0:6]).To(g.BeEquivalentTo(guestMAC))
	gt.Expect(out[6:12]).To(g.BeEquivalentTo(microvmlink.GatewayMAC))

	guest, peer := netip.MustParseAddr("10.1.0.5"), netip.MustParseAddr("8.8.8.8")
	gt.Expect(programs.HasFlow(microvmlink.Flow{Protocol: protoTCP, Guest: guest, GuestPort: 7000,
		Peer: peer, PeerPort: 40000})).To(g.BeTrue(), "a SYN opens a flow")

	runCases(t, programs, microvmlink.GuestIn, []frameCase{
		{"TCP ACK of an unknown connection", host(ipv4Packet("8.8.8.8", "10.1.0.5", protoTCP,
			tcpSegment(40005, 7000, tcpACK))), tcActRedirect},
		{"UDP", host(ipv4Packet("8.8.8.8", "10.1.0.5", protoUDP, udpDatagram(40001, 53))), tcActRedirect},
		{"echo request", host(ipv4Packet("8.8.8.8", "10.1.0.5", protoICMP, icmpEcho(8, 9))), tcActRedirect},
		{"echo reply", host(ipv4Packet("8.8.8.8", "10.1.0.5", protoICMP, icmpEcho(0, 11))), tcActRedirect},
		{"ARP", ethFrame(zeroMAC, zeroMAC, etherTypeARP, arpPacket(1, zeroMAC, "10.1.0.1", "10.1.0.5")), netkitDrop},
	})

	gt.Expect(programs.HasFlow(microvmlink.Flow{Protocol: protoTCP, Guest: guest, GuestPort: 7000,
		Peer: peer, PeerPort: 40005})).To(g.BeFalse(), "an ACK does not open a flow")
	gt.Expect(programs.HasFlow(microvmlink.Flow{Protocol: protoUDP, Guest: guest, GuestPort: 53,
		Peer: peer, PeerPort: 40001})).To(g.BeTrue(), "a datagram opens a flow")
	gt.Expect(programs.HasFlow(microvmlink.Flow{Protocol: protoICMP, Guest: guest, GuestPort: 9,
		Peer: peer, PeerPort: 9})).To(g.BeTrue(), "an echo request opens a flow")
	gt.Expect(programs.HasFlow(microvmlink.Flow{Protocol: protoICMP, Guest: guest, GuestPort: 11,
		Peer: peer, PeerPort: 11})).To(g.BeFalse(), "an echo reply does not open a flow")
}

// An update that fails part of the way leaves the old rules, and the next
// update starts from them.
func TestUpdateEgress_rollsBackAFailedUpdate(t *testing.T) {
	gt := g.NewWithT(t)

	spec := validSpec()
	spec.Egress = &microvmlink.EgressPolicy{Mode: microvmlink.EgressAllowList}
	programs := loadPrograms(t, spec)

	// Room for the first new rule only.
	gt.Expect(programs.LimitRules(1)).To(g.Succeed())

	err := programs.UpdateEgress(&microvmlink.EgressPolicy{Mode: microvmlink.EgressAllowList,
		Allow: []microvmlink.EgressRule{{Prefix: prefix("192.0.2.0/24")}, {Prefix: prefix("198.51.100.0/24")}}})
	gt.Expect(err).To(g.HaveOccurred())
	gt.Expect(programs.CheckMaps()).To(g.Succeed(), "the map holds the old rules")

	gt.Expect(programs.UpdateEgress(&microvmlink.EgressPolicy{Mode: microvmlink.EgressAllowList,
		Allow: []microvmlink.EgressRule{{Prefix: prefix("203.0.113.0/24")}}})).To(g.Succeed())
	gt.Expect(programs.CheckMaps()).To(g.Succeed(), "the next update starts from the old rules")
}

// When the rollback of a failed update fails too, Check reports the rule
// map until an update succeeds.
func TestUpdateEgress_failedRollbackFailsCheck(t *testing.T) {
	gt := g.NewWithT(t)

	spec := validSpec()
	spec.Egress = &microvmlink.EgressPolicy{Mode: microvmlink.EgressAllowList}
	programs := loadPrograms(t, spec)

	// The update writes one rule, and the rollback cannot remove it.
	programs.FailRuleWrites(1)
	err := programs.UpdateEgress(&microvmlink.EgressPolicy{Mode: microvmlink.EgressAllowList,
		Allow: []microvmlink.EgressRule{{Prefix: prefix("192.0.2.0/24")}, {Prefix: prefix("198.51.100.0/24")}}})
	gt.Expect(err).To(g.HaveOccurred())
	gt.Expect(programs.CheckMaps()).To(g.MatchError(microvmlink.ErrCheck))

	programs.RestoreRuleWrites()
	gt.Expect(programs.UpdateEgress(&microvmlink.EgressPolicy{Mode: microvmlink.EgressAllowList})).To(g.Succeed())
	gt.Expect(programs.CheckMaps()).To(g.Succeed(), "an update from the state reached restores the map")
}

// An update writes the new rules before it removes the old ones, so the
// rule map must hold two policies of the most rules at once.
func TestUpdateEgress_largestPoliciesFit(t *testing.T) {
	gt := g.NewWithT(t)

	policy := func(second byte) *microvmlink.EgressPolicy {
		rules, err := microvmlink.CompileEgress(&microvmlink.EgressPolicy{Mode: microvmlink.EgressInternet})
		gt.Expect(err).NotTo(g.HaveOccurred())

		allow := make([]microvmlink.EgressRule, microvmlink.MaxEgressRules-len(rules))
		for i := range allow {
			allow[i] = microvmlink.EgressRule{
				Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{11, second, byte(i >> 8), byte(i)}), 32),
				Ports:  []microvmlink.PortRange{tcp(443, 443)},
			}
		}

		return &microvmlink.EgressPolicy{Mode: microvmlink.EgressInternet, Allow: allow}
	}

	spec := validSpec()
	spec.Egress = policy(1)
	programs := loadPrograms(t, spec)

	gt.Expect(programs.UpdateEgress(policy(2))).To(g.Succeed())
	gt.Expect(programs.CheckMaps()).To(g.Succeed())
}
