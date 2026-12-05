package routed

import (
	"net/netip"
	"testing"

	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/core/ports"
)

func TestGuestNetwork(t *testing.T) {
	infra := Network{
		Name: "infra", RouteMTU: 1450, Gateway: netip.MustParsePrefix("10.100.1.1/24"),
		Egress: egressPolicy{mode: "internet"}, DNS: []netip.Addr{netip.MustParseAddr("10.100.0.53")},
	}
	v4 := netip.MustParseAddr("10.100.1.2")

	cases := []struct {
		name    string
		network Network
		input   ports.RoutedAttachInput
		addr    netip.Addr
		want    guest
		err     error
	}{
		{
			name: "the network, with the DNS servers of the address", network: infra, addr: v4,
			input: ports.RoutedAttachInput{Address: "10.100.1.2/24", Nameservers: []string{"10.100.9.53", "fd00::53"}},
			want: guest{
				gateway: infra.Gateway, mtu: 1450, egress: infra.Egress, nameservers: []string{"10.100.9.53", "fd00::53"},
			},
		},
		{
			name: "the network, with its DNS servers", network: infra, addr: v4,
			input: ports.RoutedAttachInput{Address: "10.100.1.2/24"},
			want:  guest{gateway: infra.Gateway, mtu: 1450, egress: infra.Egress, nameservers: []string{"10.100.0.53"}},
		},
		{
			name: "what the guest got first, not the network", network: infra, addr: v4,
			input: ports.RoutedAttachInput{
				Address: "10.100.1.2/16", Recorded: true, Gateway: "10.100.0.1/16", MTU: 9000, Egress: "none",
			},
			want: guest{gateway: netip.MustParsePrefix("10.100.0.1/16"), mtu: 9000, egress: egressPolicy{mode: "none"}},
		},
		{
			name: "what a guest without a gateway or policy got first", network: infra, addr: v4,
			input: ports.RoutedAttachInput{Address: "10.100.1.2/32", Recorded: true},
		},
		{
			name: "an IPv6 guest keeps fe80::1", network: infra, addr: netip.MustParseAddr("2001:db8::2"),
			input: ports.RoutedAttachInput{Address: "2001:db8::2/64"},
			want:  guest{mtu: 1450, egress: infra.Egress, nameservers: []string{"10.100.0.53"}},
		},
		{
			name: "a network without a gateway", network: Network{Name: "plain"}, addr: v4,
			input: ports.RoutedAttachInput{Address: "10.100.1.2/24"},
		},
		{
			name: "a guest that needs DHCP on a network without a gateway", network: Network{Name: "plain"}, addr: v4,
			input: ports.RoutedAttachInput{Address: "10.100.1.2/24", CallerNetworkConfig: true}, err: errNeedsDHCP,
		},
		{
			name: "an address with another prefix", network: infra, addr: v4,
			input: ports.RoutedAttachInput{Address: "10.100.1.2/16"}, err: errNotTheNetwork,
		},
		{
			name: "an address with another gateway", network: infra, addr: v4,
			input: ports.RoutedAttachInput{Address: "10.100.1.2/24", AddressGateway: "10.100.1.254/24"}, err: errNotTheNetwork,
		},
		{
			name: "a recorded policy that does not parse", network: infra, addr: v4,
			input: ports.RoutedAttachInput{Address: "10.100.1.2/24", Recorded: true, Gateway: "10.100.1.1/24", Egress: "everything"},
			err:   errInvalidEgress,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g.RegisterTestingT(t)

			got, err := guestNetwork(tc.network, tc.input, tc.addr)
			if tc.err != nil {
				g.Expect(err).To(g.MatchError(tc.err))

				return
			}

			g.Expect(err).NotTo(g.HaveOccurred())
			g.Expect(got).To(g.Equal(tc.want))
		})
	}
}

func TestGuestDHCPNameservers(t *testing.T) {
	g.RegisterTestingT(t)

	got := guest{nameservers: []string{"fd00::53", "10.0.0.1", "10.0.0.2", "bad", "10.0.0.3", "10.0.0.4"}}.dhcpNameservers()
	g.Expect(got).To(g.Equal([]netip.Addr{
		netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3"),
	}), "IPv4 only, three at most")
}
