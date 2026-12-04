package chaindrive_test

import (
	"encoding/binary"
	"net"
	"net/netip"
)

// Frame builders for the tests: what a guest sends into its tap, and what
// the host sends towards a guest.

const (
	etherTypeIPv4 = 0x0800
	etherTypeARP  = 0x0806
	etherTypeIPv6 = 0x86dd
	etherTypeVLAN = 0x8100
	etherTypeLLDP = 0x88cc

	protoICMP    = 1
	protoTCP     = 6
	protoUDP     = 17
	protoICMPv6  = 58
	protoHop     = 0
	protoDstOpt  = 60
	protoFrag    = 44
	protoRouting = 43

	tcpSYN = 0x02
	tcpACK = 0x10
)

var (
	broadcastMAC = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	zeroMAC      = net.HardwareAddr{0, 0, 0, 0, 0, 0}
	otherMAC     = net.HardwareAddr{0x02, 0xbb, 0, 0, 0, 0x09}
)

func ethFrame(dst, src net.HardwareAddr, etherType uint16, payload []byte) []byte {
	frame := make([]byte, 14, 14+len(payload))
	copy(frame[0:6], dst)
	copy(frame[6:12], src)
	binary.BigEndian.PutUint16(frame[12:14], etherType)

	return append(frame, payload...)
}

func arpPacket(oper uint16, sha net.HardwareAddr, spa, tpa string) []byte {
	arp := make([]byte, 28)
	binary.BigEndian.PutUint16(arp[0:2], 1)
	binary.BigEndian.PutUint16(arp[2:4], etherTypeIPv4)
	arp[4], arp[5] = 6, 4
	binary.BigEndian.PutUint16(arp[6:8], oper)
	copy(arp[8:14], sha)
	sender, target := netip.MustParseAddr(spa).As4(), netip.MustParseAddr(tpa).As4()
	copy(arp[14:18], sender[:])
	copy(arp[24:28], target[:])

	return arp
}

func ipv4Packet(src, dst string, protocol byte, payload []byte) []byte {
	ip := make([]byte, 20, 20+len(payload))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(payload)))
	ip[8] = 64
	ip[9] = protocol
	source, destination := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(ip[12:16], source[:])
	copy(ip[16:20], destination[:])

	return append(ip, payload...)
}

// withChecksum sets the header checksum of an IPv4 packet, for packets that
// reach a kernel stack.
func withChecksum(ip []byte) []byte {
	ip[10], ip[11] = 0, 0

	var sum uint32
	for i := 0; i < int(ip[0]&0xf)*4; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i : i+2]))
	}

	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}

	binary.BigEndian.PutUint16(ip[10:12], ^uint16(sum))

	return ip
}

// laterFragment marks an IPv4 packet as a fragment at offset 64.
func laterFragment(ip []byte) []byte {
	binary.BigEndian.PutUint16(ip[6:8], 8)

	return ip
}

func ipv6Packet(src, dst string, next, hopLimit byte, payload []byte) []byte {
	ip := make([]byte, 40, 40+len(payload))
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(len(payload)))
	ip[6], ip[7] = next, hopLimit
	source, destination := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(ip[8:24], source[:])
	copy(ip[24:40], destination[:])

	return append(ip, payload...)
}

func tcpSegment(sport, dport uint16, flags byte) []byte {
	segment := make([]byte, 20)
	binary.BigEndian.PutUint16(segment[0:2], sport)
	binary.BigEndian.PutUint16(segment[2:4], dport)
	segment[12] = 5 << 4
	segment[13] = flags

	return segment
}

func udpDatagram(sport, dport uint16) []byte {
	datagram := make([]byte, 8)
	binary.BigEndian.PutUint16(datagram[0:2], sport)
	binary.BigEndian.PutUint16(datagram[2:4], dport)
	binary.BigEndian.PutUint16(datagram[4:6], 8)

	return datagram
}

func icmpEcho(icmpType byte, id uint16) []byte {
	echo := make([]byte, 8)
	echo[0] = icmpType
	binary.BigEndian.PutUint16(echo[4:6], id)

	return echo
}

// neighbourSolicitation returns the ICMPv6 part of a solicitation. A nil
// slla leaves out the source link-layer address option.
func neighbourSolicitation(target string, slla net.HardwareAddr) []byte {
	message := make([]byte, 24, 32)
	message[0] = 135
	addr := netip.MustParseAddr(target).As16()
	copy(message[8:24], addr[:])

	if slla != nil {
		message = append(message, 1, 1)
		message = append(message, slla...)
	}

	return message
}

// extensionHeader wraps a payload in an 8-byte extension header.
func extensionHeader(next byte, payload []byte) []byte {
	return append([]byte{next, 0, 1, 4, 0, 0, 0, 0}, payload...)
}

// fragmentHeader wraps a payload in a fragment header at an offset in
// 8-byte units.
func fragmentHeader(next byte, offset uint16, payload []byte) []byte {
	header := []byte{next, 0, byte(offset >> 5), byte(offset << 3), 0, 0, 0, 1}

	return append(header, payload...)
}

// icmpv6Sum returns the one's complement sum of an ICMPv6 message with its
// pseudo-header. A message with a correct checksum sums to 0xffff.
func icmpv6Sum(src, dst [16]byte, message []byte) uint16 {
	var sum uint32

	add := func(data []byte) {
		for i := 0; i+1 < len(data); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
		}

		if len(data)%2 == 1 {
			sum += uint32(data[len(data)-1]) << 8
		}
	}

	add(src[:])
	add(dst[:])

	var lengths [8]byte
	binary.BigEndian.PutUint32(lengths[0:4], uint32(len(message)))
	lengths[7] = protoICMPv6
	add(lengths[:])
	add(message)

	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}

	return uint16(sum)
}

// withOptions gives an IPv4 packet 4 bytes of options (a no-op and an end of
// options list).
func withOptions(ip []byte) []byte {
	out := make([]byte, 0, len(ip)+4)
	out = append(out, ip[:20]...)
	out = append(out, 1, 0, 0, 0)
	out = append(out, ip[20:]...)
	out[0] = 0x46
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))

	return out
}

// routingHeader wraps a payload in an IPv6 routing header with one segment.
func routingHeader(next, segmentsLeft byte, payload []byte) []byte {
	header := make([]byte, 24, 24+len(payload))
	header[0], header[1], header[2], header[3] = next, 2, 4, segmentsLeft

	return append(header, payload...)
}

// icmpError returns an ICMP or ICMPv6 error that quotes a packet.
func icmpError(icmpType, code byte, quoted []byte) []byte {
	return append([]byte{icmpType, code, 0, 0, 0, 0, 0x05, 0xdc}, quoted...)
}
