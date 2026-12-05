package chaindrive_test

import (
	"errors"
	"net/netip"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

const (
	xdpDrop = 1
	xdpPass = 2
)

func loadFilter(t *testing.T, spec chaindrive.FilterSpec) *chaindrive.FilterProgram {
	t.Helper()

	if os.Geteuid() != 0 {
		t.Skip("loading eBPF programs needs root")
	}

	spec.Uplink, spec.PinDir = "up0", "/sys/fs/bpf/unused"

	program, err := chaindrive.LoadFilterProgram(spec)
	if errors.Is(err, ebpf.ErrNotSupported) {
		t.Skipf("the kernel does not support the program: %v", err)
	}

	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = program.Close() })

	return program
}

func vlanTagged(frame []byte, tags int) []byte {
	tagged := append([]byte(nil), frame[:12]...)

	for range tags {
		tagged = append(tagged, 0x81, 0x00, 0, 10)
	}

	return append(tagged, frame[12:]...)
}

func ipv4Syn(src, dst string, dport uint16) []byte {
	return ethFrame(otherMAC, guestMAC, etherTypeIPv4, ipv4Packet(src, dst, protoTCP, tcpSegment(40000, dport, tcpSYN)))
}

func ipv6Syn(src, dst string, dport uint16) []byte {
	return ethFrame(otherMAC, guestMAC, etherTypeIPv6, ipv6Packet(src, dst, protoTCP, 64, tcpSegment(40000, dport, tcpSYN)))
}

func expectVerdict(t *testing.T, program *chaindrive.FilterProgram, frame []byte, want uint32, what string) {
	t.Helper()

	verdict, err := program.Run(frame)
	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())
	g.NewWithT(t).Expect(verdict).To(g.BeEquivalentTo(want), what)
}

// TestFilterBlocks drops what comes from a blocked source, IPv4 or IPv6, behind up to two VLAN
// tags and in a later fragment too, and passes the rest; a frame that it cannot parse passes.
func TestFilterBlocks(t *testing.T) {
	program := loadFilter(t, chaindrive.FilterSpec{Blocked: []netip.Prefix{
		netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:bad::/48"),
	}})

	blocked := ipv4Syn("198.51.100.7", "192.0.2.1", 22)
	expectVerdict(t, program, blocked, xdpDrop, "a blocked IPv4 source")
	expectVerdict(t, program, ipv6Syn("2001:db8:bad:1::7", "2001:db8:1::1", 22), xdpDrop, "a blocked IPv6 source")
	expectVerdict(t, program, vlanTagged(blocked, 1), xdpDrop, "behind a VLAN tag")
	expectVerdict(t, program, vlanTagged(blocked, 2), xdpDrop, "behind two VLAN tags")
	expectVerdict(t, program, vlanTagged(blocked, 3), xdpPass, "behind three tags, which it does not parse")
	expectVerdict(t, program, ethFrame(otherMAC, guestMAC, etherTypeIPv4,
		laterFragment(ipv4Packet("198.51.100.7", "192.0.2.1", protoUDP, make([]byte, 16)))), xdpDrop, "a later fragment")
	expectVerdict(t, program, ipv4Syn("203.0.113.7", "192.0.2.1", 22), xdpPass, "another source")
	expectVerdict(t, program, ethFrame(broadcastMAC, guestMAC, etherTypeARP,
		arpPacket(1, guestMAC, "198.51.100.7", "192.0.2.1")), xdpPass, "ARP, which it does not parse")

	counters, err := program.Counters()
	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())
	g.NewWithT(t).Expect(counters).To(g.Equal(chaindrive.FilterCounters{
		Pass: 1, DropBlocked: 5, PassUnparsed: 2,
	}))
}

// TestFilterLimitsSYNs limits the TCP SYNs of a source, an IPv4 address or an IPv6 /64, and of
// all the sources of a destination address and port; other TCP passes, and a SYN behind an
// IPv6 extension header or in the first fragment counts, while a later fragment does not.
func TestFilterLimitsSYNs(t *testing.T) {
	t.Run("of a source", func(t *testing.T) {
		program := loadFilter(t, chaindrive.FilterSpec{SYNPerSource: 3})

		for range 3 {
			expectVerdict(t, program, ipv4Syn("198.51.100.7", "192.0.2.1", 22), xdpPass, "within the rate")
		}

		expectVerdict(t, program, ipv4Syn("198.51.100.7", "192.0.2.1", 22), xdpDrop, "over the rate of the source")
		expectVerdict(t, program, ipv4Syn("198.51.100.8", "192.0.2.1", 22), xdpPass, "another source")

		ack := ethFrame(otherMAC, guestMAC, etherTypeIPv4, ipv4Packet("198.51.100.7", "192.0.2.1", protoTCP,
			tcpSegment(40000, 22, tcpSYN|tcpACK)))
		expectVerdict(t, program, ack, xdpPass, "a SYN-ACK is no new connection")

		// One /64 shares a bucket.
		for _, src := range []string{"2001:db8:1::1", "2001:db8:1::2", "2001:db8:1::3"} {
			expectVerdict(t, program, ipv6Syn(src, "2001:db8:9::1", 22), xdpPass, src)
		}

		expectVerdict(t, program, ipv6Syn("2001:db8:1::4", "2001:db8:9::1", 22), xdpDrop, "the same /64")
		expectVerdict(t, program, ipv6Syn("2001:db8:2::1", "2001:db8:9::1", 22), xdpPass, "another /64")

		behind := ethFrame(otherMAC, guestMAC, etherTypeIPv6, ipv6Packet("2001:db8:1::5", "2001:db8:9::1", protoDstOpt, 64,
			extensionHeader(protoTCP, tcpSegment(40000, 22, tcpSYN))))
		expectVerdict(t, program, behind, xdpDrop, "a SYN behind an extension header")

		first := ethFrame(otherMAC, guestMAC, etherTypeIPv6, ipv6Packet("2001:db8:1::6", "2001:db8:9::1", protoFrag, 64,
			fragmentHeader(protoTCP, 0, tcpSegment(40000, 22, tcpSYN))))
		expectVerdict(t, program, first, xdpDrop, "a SYN in a first fragment")

		// Later fragments have no TCP header, even when their bytes look like one.
		later := ethFrame(otherMAC, guestMAC, etherTypeIPv6, ipv6Packet("2001:db8:1::6", "2001:db8:9::1", protoFrag, 64,
			fragmentHeader(protoTCP, 8, tcpSegment(40000, 22, tcpSYN))))
		expectVerdict(t, program, later, xdpPass, "a later IPv6 fragment has no SYN")

		later4 := ethFrame(otherMAC, guestMAC, etherTypeIPv4,
			laterFragment(ipv4Packet("198.51.100.7", "192.0.2.1", protoTCP, tcpSegment(40000, 22, tcpSYN))))
		expectVerdict(t, program, later4, xdpPass, "a later IPv4 fragment has no SYN")
	})

	t.Run("of a destination", func(t *testing.T) {
		program := loadFilter(t, chaindrive.FilterSpec{SYNPerDestination: 2})

		expectVerdict(t, program, ipv4Syn("198.51.100.1", "192.0.2.1", 30080), xdpPass, "a first source")
		expectVerdict(t, program, ipv4Syn("198.51.100.2", "192.0.2.1", 30080), xdpPass, "a second source")
		expectVerdict(t, program, ipv4Syn("198.51.100.3", "192.0.2.1", 30080), xdpDrop, "spoofed sources share it")
		expectVerdict(t, program, ipv4Syn("198.51.100.3", "192.0.2.1", 22), xdpPass, "another port")

		counters, err := program.Counters()
		g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())
		g.NewWithT(t).Expect(counters.DropSYNDestination).To(g.Equal(uint64(1)))
	})
}
