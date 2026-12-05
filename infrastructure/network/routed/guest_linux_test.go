package routed

import (
	"net/netip"
	"testing"

	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/core/ports"
)

func TestGuestNetwork(t *testing.T) {
	infra := Network{Name: "infra", RouteMTU: 1450, Gateway: netip.MustParsePrefix("10.100.1.1/24")}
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
			name: "the gateway and MTU of the network", network: infra, addr: v4,
			input: ports.RoutedAttachInput{Address: "10.100.1.2/24", Nameservers: []string{"10.100.0.53", "fd00::53"}},
			want: guest{gateway: infra.Gateway, mtu: 1450, nameservers: []netip.Addr{netip.MustParseAddr("10.100.0.53")}},
		},
		{
			name: "the gateway and MTU that the guest got first", network: infra, addr: v4,
			input: ports.RoutedAttachInput{Address: "10.100.1.2/16", Gateway: "10.100.0.1/16", MTU: 9000},
			want:  guest{gateway: netip.MustParsePrefix("10.100.0.1/16"), mtu: 9000},
		},
		{
			name: "an IPv6 guest keeps fe80::1", network: infra, addr: netip.MustParseAddr("2001:db8::2"),
			input: ports.RoutedAttachInput{Address: "2001:db8::2/64"},
			want:  guest{mtu: 1450},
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
			name: "an address with the gateway of the network", network: infra, addr: v4,
			input: ports.RoutedAttachInput{Address: "10.100.1.2/24", AddressGateway: "10.100.1.1"},
			want:  guest{gateway: infra.Gateway, mtu: 1450},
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
