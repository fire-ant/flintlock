package chaindrive_test

import (
	"encoding/binary"
	"net/netip"
	"testing"

	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// gatewaySpec is the spec of a guest with an ordinary address, prefix and gateway, and DHCP.
func gatewaySpec() chaindrive.Spec {
	spec := validSpec()
	spec.Gateway = prefix("10.1.0.1/24")
	spec.DHCP = true
	spec.MTU = 1450
	spec.Nameservers = []netip.Addr{netip.MustParseAddr("10.1.0.53")}

	return spec
}

func arpRequest(spa, tpa string) []byte {
	return ethFrame(broadcastMAC, guestMAC, etherTypeARP, arpPacket(1, guestMAC, spa, tpa))
}

// TestTapIn_answersARPForTheOnLinkPrefix checks the ARP answers of a link with a gateway in
// the prefix of the guest: for the gateway and any other address of the prefix, with the MAC
// of the gateway, and not for what the guest owns, such as its own address in a probe. A
// shared address of its group is answered for an ordinary request, since another guest may
// hold it, and not for a probe or a gratuitous ARP of a guest that takes it.
func TestTapIn_answersARPForTheOnLinkPrefix(t *testing.T) {
	programs := loadPrograms(t, gatewaySpec())

	for _, tc := range []struct {
		name, spa, tpa string
	}{
		{"the gateway", "10.1.0.5", "10.1.0.1"},
		{"another guest of the prefix", "10.1.0.5", "10.1.0.9"},
		{"the broadcast address of the prefix", "10.1.0.5", "10.1.0.255"},
		{"a shared address that another guest holds", "10.1.0.5", "10.1.0.100"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gt := g.NewWithT(t)

			verdict, out, err := programs.Run(chaindrive.TapIn, arpRequest(tc.spa, tc.tpa))
			gt.Expect(err).NotTo(g.HaveOccurred())
			gt.Expect(verdict).To(g.BeEquivalentTo(tcActRedirect))

			arp := out[14:42]
			target := netip.MustParseAddr(tc.tpa).As4()
			sender := netip.MustParseAddr(tc.spa).As4()
			gt.Expect(binary.BigEndian.Uint16(arp[6:8])).To(g.Equal(uint16(2)), "an ARP reply")
			gt.Expect(arp[8:14]).To(g.BeEquivalentTo(chaindrive.GatewayMAC))
			gt.Expect(arp[14:18]).To(g.Equal(target[:]), "the reply is from the address asked for")
			gt.Expect(arp[24:28]).To(g.Equal(sender[:]))
		})
	}

	runCases(t, programs, chaindrive.TapIn, []frameCase{
		{"probe for the address of the guest", arpRequest("0.0.0.0", "10.1.0.5"), tcActShot},
		{"the address of the guest", arpRequest("10.1.0.5", "10.1.0.5"), tcActShot},
		{"a probe for a shared address", arpRequest("0.0.0.0", "10.1.0.100"), tcActShot},
		{"a gratuitous ARP for a shared address", arpRequest("10.1.0.100", "10.1.0.100"), tcActShot},
		{"an address outside the prefix", arpRequest("10.1.0.5", "10.2.0.9"), tcActShot},
		{"the link-local gateway, which this link does not have", arpRequest("10.1.0.5", "169.254.1.1"), tcActShot},
	})
}

// TestTapIn_linkLocalGatewayIsUnchanged checks a link without a gateway in the prefix of the
// guest, as before and as the adapter of a chained link: ARP for the link-local gateway only,
// and no DHCP.
func TestTapIn_linkLocalGatewayIsUnchanged(t *testing.T) {
	programs := loadPrograms(t, validSpec())

	runCases(t, programs, chaindrive.TapIn, []frameCase{
		{"another address of the prefix", arpRequest("10.1.0.5", "10.1.0.9"), tcActShot},
		{"a DHCP discover", dhcpFrame(broadcastMAC, "0.0.0.0", "255.255.255.255", dhcpMessage(1, "", "", false)), tcActShot},
	})

	verdict, _, err := programs.Run(chaindrive.TapIn, arpRequest("10.1.0.5", "169.254.1.1"))
	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())
	g.NewWithT(t).Expect(verdict).To(g.BeEquivalentTo(tcActRedirect))
}

// dhcpMessage builds a DHCP message of the guest: its type, the address it requests, its
// client address, and, with clientIDFirst, a client identifier in front of the message type.
func dhcpMessage(msgType byte, requested, ciaddr string, clientIDFirst bool) []byte {
	msg := make([]byte, 236)
	msg[0], msg[1], msg[2] = 1, 1, 6
	binary.BigEndian.PutUint32(msg[4:8], 0x12345678)
	binary.BigEndian.PutUint16(msg[10:12], 0x8000)
	copy(msg[28:34], guestMAC)

	if ciaddr != "" {
		addr := netip.MustParseAddr(ciaddr).As4()
		copy(msg[12:16], addr[:])
	}

	msg = binary.BigEndian.AppendUint32(msg, 0x63825363)

	if clientIDFirst {
		msg = append(msg, 61, 7, 1)
		msg = append(msg, guestMAC...)
		msg = append(msg, 0) // a pad option
	}

	msg = append(msg, 53, 1, msgType)

	if requested != "" {
		addr := netip.MustParseAddr(requested).As4()
		msg = append(msg, 50, 4)
		msg = append(msg, addr[:]...)
	}

	msg = append(msg, 55, 3, 1, 3, 6, 255)

	return append(msg, make([]byte, 300-len(msg))...)
}

func dhcpFrame(dst []byte, src, dstIP string, msg []byte) []byte {
	udp := make([]byte, 8, 8+len(msg))
	binary.BigEndian.PutUint16(udp[0:2], 68)
	binary.BigEndian.PutUint16(udp[2:4], 67)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(msg)))

	return ethFrame(dst, guestMAC, etherTypeIPv4, withChecksum(ipv4Packet(src, dstIP, protoUDP, append(udp, msg...))))
}

// dhcpReply is a reply of the adapter, read from the frame it left.
type dhcpReply struct {
	dstMAC, srcMAC []byte
	ip             []byte
	sport, dport   uint16
	op             byte
	xid            uint32
	yiaddr         [4]byte
	chaddr         []byte
	options        map[byte][]byte
}

func parseReply(t *testing.T, out []byte) dhcpReply {
	t.Helper()

	gt := g.NewWithT(t)
	gt.Expect(len(out)).To(g.BeNumerically(">=", 14+20+8+240))

	reply := dhcpReply{dstMAC: out[0:6], srcMAC: out[6:12], ip: out[14:34], options: map[byte][]byte{}}
	gt.Expect(binary.BigEndian.Uint16(out[12:14])).To(g.Equal(uint16(etherTypeIPv4)))

	reply.sport = binary.BigEndian.Uint16(out[34:36])
	reply.dport = binary.BigEndian.Uint16(out[36:38])
	bootp := out[42:]
	reply.op = bootp[0]
	reply.xid = binary.BigEndian.Uint32(bootp[4:8])
	copy(reply.yiaddr[:], bootp[16:20])
	reply.chaddr = bootp[28:34]
	gt.Expect(binary.BigEndian.Uint32(bootp[236:240])).To(g.Equal(uint32(0x63825363)))

	for i := 240; i < len(bootp) && bootp[i] != 255; {
		if bootp[i] == 0 {
			i++

			continue
		}

		reply.options[bootp[i]] = bootp[i+2 : i+2+int(bootp[i+1])]
		i += 2 + int(bootp[i+1])
	}

	return reply
}

func ipChecksumValid(ip []byte) bool {
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i : i+2]))
	}

	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}

	return sum == 0xffff
}

// TestTapIn_answersDHCP runs the messages of a DHCP client through the adapter: an offer
// for a discover, an ack for a request of the address of the guest, as a broadcast or as a
// renewal by unicast to the gateway, and a nak for a request of another address.
func TestTapIn_answersDHCP(t *testing.T) {
	programs := loadPrograms(t, gatewaySpec())

	broadcast := func(msg []byte) []byte { return dhcpFrame(broadcastMAC, "0.0.0.0", "255.255.255.255", msg) }

	for _, tc := range []struct {
		name   string
		frame  []byte
		msg    byte
		yiaddr string
	}{
		{"discover", broadcast(dhcpMessage(1, "", "", false)), 2, "10.1.0.5"},
		{"discover with the message type after other options", broadcast(dhcpMessage(1, "", "", true)), 2, "10.1.0.5"},
		{"request of the address of the guest", broadcast(dhcpMessage(3, "10.1.0.5", "", false)), 5, "10.1.0.5"},
		{"renewal by unicast to the gateway", dhcpFrame(chaindrive.GatewayMAC, "10.1.0.5", "10.1.0.1",
			dhcpMessage(3, "", "10.1.0.5", false)), 5, "10.1.0.5"},
		{"request of another address", broadcast(dhcpMessage(3, "10.1.0.77", "", false)), 6, "0.0.0.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gt := g.NewWithT(t)

			verdict, out, err := programs.Run(chaindrive.TapIn, tc.frame)
			gt.Expect(err).NotTo(g.HaveOccurred())
			gt.Expect(verdict).To(g.BeEquivalentTo(tcActRedirect), "the reply goes back to the tap")

			reply := parseReply(t, out)
			gt.Expect(reply.dstMAC).To(g.BeEquivalentTo(broadcastMAC))
			gt.Expect(reply.srcMAC).To(g.BeEquivalentTo(chaindrive.GatewayMAC))
			gt.Expect(ipChecksumValid(reply.ip)).To(g.BeTrue(), "the IPv4 header checksum")
			gt.Expect(reply.ip[12:16]).To(g.Equal([]byte{10, 1, 0, 1}), "from the gateway")
			gt.Expect(reply.sport).To(g.Equal(uint16(67)))
			gt.Expect(reply.dport).To(g.Equal(uint16(68)))
			gt.Expect(reply.op).To(g.Equal(byte(2)))
			gt.Expect(reply.xid).To(g.Equal(uint32(0x12345678)))
			gt.Expect(reply.chaddr).To(g.BeEquivalentTo(guestMAC))
			gt.Expect(reply.yiaddr).To(g.Equal(netip.MustParseAddr(tc.yiaddr).As4()))
			gt.Expect(reply.options[53]).To(g.Equal([]byte{tc.msg}))
			gt.Expect(reply.options[54]).To(g.Equal([]byte{10, 1, 0, 1}))

			if tc.msg == 6 {
				gt.Expect(reply.options).To(g.HaveLen(2), "a nak has the type and the server only")

				return
			}

			gt.Expect(reply.options[1]).To(g.Equal([]byte{255, 255, 255, 0}))
			gt.Expect(reply.options[3]).To(g.Equal([]byte{10, 1, 0, 1}))
			gt.Expect(reply.options[6]).To(g.Equal([]byte{10, 1, 0, 53}))
			gt.Expect(reply.options[26]).To(g.Equal([]byte{0x05, 0xaa}))
			gt.Expect(reply.options).To(g.HaveKey(byte(51)))
		})
	}

	runCases(t, programs, chaindrive.TapIn, []frameCase{
		{"release", broadcast(dhcpMessage(7, "", "10.1.0.5", false)), tcActShot},
		{"decline", broadcast(dhcpMessage(4, "10.1.0.5", "", false)), tcActShot},
		{"a reply that a guest sends", broadcast(append([]byte{2}, dhcpMessage(2, "", "", false)[1:]...)), tcActShot},
	})

	counters, err := programs.Counters()
	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())
	g.NewWithT(t).Expect(counters.DHCPReply).To(g.Equal(uint64(5)))
	g.NewWithT(t).Expect(counters.DHCPDrop).To(g.Equal(uint64(3)))
}
