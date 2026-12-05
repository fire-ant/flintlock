package chaindrive

import (
	"net/netip"
	"testing"

	g "github.com/onsi/gomega"
)

func TestDHCPOptions(t *testing.T) {
	g.RegisterTestingT(t)

	options, err := dhcpOptions(netip.MustParsePrefix("10.100.1.1/24"), 1450,
		[]netip.Addr{netip.MustParseAddr("10.100.0.53"), netip.MustParseAddr("1.1.1.1")})
	g.Expect(err).NotTo(g.HaveOccurred())

	want := []byte{
		53, 1, 0, // the message type, set by the program
		54, 4, 10, 100, 1, 1, // the server
		51, 4, 0, 1, 0x51, 0x80, // a lease of 86400 s
		1, 4, 255, 255, 255, 0, // the mask
		3, 4, 10, 100, 1, 1, // the router
		6, 8, 10, 100, 0, 53, 1, 1, 1, 1, // DNS
		26, 2, 0x05, 0xaa, // the MTU
		255,
	}

	g.Expect(options[:len(want)]).To(g.Equal(want))
	g.Expect(options[len(want):]).To(g.Equal(make([]byte, 64-len(want))), "padding")
}

func TestDHCPOptionsRejects(t *testing.T) {
	g.RegisterTestingT(t)

	for _, tc := range []struct {
		gateway string
		mtu     int
		dns     []netip.Addr
	}{
		{gateway: "fd00::1/64"},
		{gateway: "10.0.0.1/31"},
		{gateway: "10.0.0.1/24", mtu: 10},
		{gateway: "10.0.0.1/24", dns: []netip.Addr{netip.MustParseAddr("fd00::53")}},
		{gateway: "10.0.0.1/24", dns: make([]netip.Addr, 4)},
	} {
		_, err := dhcpOptions(netip.MustParsePrefix(tc.gateway), tc.mtu, tc.dns)
		g.Expect(err).To(g.MatchError(errDHCP), tc.gateway)
	}
}
