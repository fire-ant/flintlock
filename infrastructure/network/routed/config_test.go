package routed_test

import (
	"testing"

	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/routed"
)

func TestParseNetwork(t *testing.T) {
	cases := []struct {
		value string
		want  routed.Network
	}{
		{"infra=vrf-infra", routed.Network{Name: "infra", VRF: "vrf-infra", Mark: chaindrive.Mark{Mask: 0xff0000}}},
		{"infra=infra,mtu=1450", routed.Network{
			Name: "infra", VRF: "infra", RouteMTU: 1450, Mark: chaindrive.Mark{Mask: 0xff0000},
		}},
		{"t1=vrf-t1,mark=0x10000/0xff0000,mtu=9000", routed.Network{
			Name: "t1", VRF: "vrf-t1", RouteMTU: 9000, Mark: chaindrive.Mark{Value: 0x10000, Mask: 0xff0000},
		}},
		{"t2=vrf-t2,mark=0x20000", routed.Network{
			Name: "t2", VRF: "vrf-t2", Mark: chaindrive.Mark{Value: 0x20000, Mask: 0xff0000},
		}},
	}

	for _, tc := range cases {
		t.Run(tc.value, func(t *testing.T) {
			g.RegisterTestingT(t)

			network, err := routed.ParseNetwork(tc.value)
			g.Expect(err).NotTo(g.HaveOccurred())
			g.Expect(network).To(g.Equal(tc.want))
		})
	}
}

func TestParseNetworks(t *testing.T) {
	g.RegisterTestingT(t)

	networks, err := routed.ParseNetworks([]string{"a=vrf-a", "b=vrf-b,mtu=1450"})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(networks).To(g.HaveLen(2))
	g.Expect(networks[1].RouteMTU).To(g.Equal(1450))

	networks, err = routed.ParseNetworks(nil)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(networks).To(g.BeEmpty())

	_, err = routed.ParseNetworks([]string{"a=vrf-a", "a=vrf-b"})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("network a is given twice")))
}

func TestParseNetworkRejects(t *testing.T) {
	for _, value := range []string{
		"", "infra", "=vrf", "infra=", "infra=vrf,mtu=abc", "infra=vrf,mtu=10", "infra=vrf,size=3",
		"infra=vrf,mark=0x1", "infra=vrf,mark=0x10000/0", "infra=vrf,mark=x",
	} {
		t.Run(value, func(t *testing.T) {
			g.RegisterTestingT(t)

			_, err := routed.ParseNetwork(value)
			g.Expect(err).To(g.MatchError(g.ContainSubstring("invalid routed network")))
		})
	}
}
