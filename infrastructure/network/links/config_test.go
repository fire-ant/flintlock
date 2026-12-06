package links_test

import (
	"net/netip"
	"testing"

	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/links"
)

func TestParseNetwork(t *testing.T) {
	cases := []struct {
		value string
		want  links.Network
	}{
		{"infra=vrf-infra", links.Network{Name: "infra", VRF: "vrf-infra", Mark: chaindrive.Mark{Mask: 0xff0000}}},
		{"infra=infra,mtu=1450", links.Network{
			Name: "infra", VRF: "infra", RouteMTU: 1450, Mark: chaindrive.Mark{Mask: 0xff0000},
		}},
		{"t1=vrf-t1,mark=0x10000/0xff0000,mtu=9000", links.Network{
			Name: "t1", VRF: "vrf-t1", RouteMTU: 9000, Mark: chaindrive.Mark{Value: 0x10000, Mask: 0xff0000},
		}},
		{"t2=vrf-t2,mark=0x20000", links.Network{
			Name: "t2", VRF: "vrf-t2", Mark: chaindrive.Mark{Value: 0x20000, Mask: 0xff0000},
		}},
	}

	for _, tc := range cases {
		t.Run(tc.value, func(t *testing.T) {
			g.RegisterTestingT(t)

			network, err := links.ParseRoutedNetwork(tc.value)
			g.Expect(err).NotTo(g.HaveOccurred())
			g.Expect(network).To(g.Equal(tc.want))
		})
	}
}

func TestParseNetworks(t *testing.T) {
	g.RegisterTestingT(t)

	networks, err := links.ParseNetworks([]string{"a=vrf-a", "b=vrf-b,mtu=1450"}, nil)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(networks).To(g.HaveLen(2))
	g.Expect(networks[1].RouteMTU).To(g.Equal(1450))

	networks, err = links.ParseNetworks(nil, nil)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(networks).To(g.BeEmpty())

	_, err = links.ParseNetworks([]string{"a=vrf-a", "a=vrf-b"}, nil)
	g.Expect(err).To(g.MatchError(g.ContainSubstring("network a is given twice")))
}

func TestParseNetworkRejects(t *testing.T) {
	for _, value := range []string{
		"", "infra", "=vrf", "infra=", "infra=vrf,mtu=abc", "infra=vrf,mtu=10", "infra=vrf,size=3",
		"infra=vrf,mark=0x1", "infra=vrf,mark=0x10000/0", "infra=vrf,mark=x",
	} {
		t.Run(value, func(t *testing.T) {
			g.RegisterTestingT(t)

			_, err := links.ParseRoutedNetwork(value)
			g.Expect(err).To(g.MatchError(g.ContainSubstring("invalid network")))
		})
	}
}

func TestParseNetworkEgress(t *testing.T) {
	g.RegisterTestingT(t)

	network, err := links.ParseRoutedNetwork("sandbox=vrf-sandbox,gateway=100.64.0.1/16,egress=internet," +
		"allow=192.168.7.0/24:tcp:443+tcp:8000-8100,deny=203.0.113.0/24,dns=100.64.0.53")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(network.DNS).To(g.Equal([]netip.Addr{netip.MustParseAddr("100.64.0.53")}))
	g.Expect(links.EgressText(network)).To(g.Equal(
		"internet;allow=192.168.7.0/24:tcp:443+tcp:8000-8100;allow=100.64.0.53/32:udp:53+tcp:53;deny=203.0.113.0/24"))

	policy, err := links.EgressPolicy(network)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(policy.Mode).To(g.Equal(chaindrive.EgressInternet))
	g.Expect(policy.Allow).To(g.HaveLen(2))
	g.Expect(policy.Allow[0].Ports).To(g.Equal([]chaindrive.PortRange{
		{Protocol: chaindrive.ProtocolTCP, First: 443, Last: 443}, {Protocol: chaindrive.ProtocolTCP, First: 8000, Last: 8100},
	}))
	g.Expect(policy.Deny).To(g.Equal([]netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}))

	plain, err := links.ParseRoutedNetwork("plain=vrf-plain,dns=10.0.0.53")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(links.EgressText(plain)).To(g.BeEmpty(), "no policy, so nothing to let DNS through")

	none, err := links.ParseRoutedNetwork("none=vrf-none,egress=none,dns=10.0.0.53")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(links.EgressText(none)).To(g.Equal("none"), "none cuts the guest off, DNS too")
}

func TestParseNetworkEgressRejects(t *testing.T) {
	for _, value := range []string{
		"x=v,egress=everything",
		"x=v,allow=10.0.0.0/8",
		"x=v,egress=allow,allow=10.0.0.0/8:icmp:1",
		"x=v,egress=allow,allow=10.0.0.0/8:tcp",
		"x=v,egress=allow,allow=10.0.0.0/8:tcp:99999",
		"x=v,egress=internet,deny=nonsense",
		"x=v,dns=nonsense",
		"x=v,egress=none,allow=10.0.0.0/8",
		"x=v,egress=none,deny=10.0.0.0/8",
	} {
		t.Run(value, func(t *testing.T) {
			g.RegisterTestingT(t)

			_, err := links.ParseRoutedNetwork(value)
			g.Expect(err).To(g.MatchError(g.ContainSubstring("invalid network")))
		})
	}
}

func TestParseNetworkAllocate(t *testing.T) {
	g.RegisterTestingT(t)

	network, err := links.ParseRoutedNetwork("sandbox=vrf-sandbox,gateway=100.64.0.1/16,allocate")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(network.Allocate).To(g.BeTrue())

	_, err = links.ParseRoutedNetwork("sandbox=vrf-sandbox,allocate")
	g.Expect(err).To(g.MatchError(g.ContainSubstring("allocate needs a gateway")))

	_, err = links.ParseRoutedNetwork("sandbox=vrf-sandbox,gateway=100.64.0.1/16,allocate=maybe")
	g.Expect(err).To(g.MatchError(g.ContainSubstring("invalid network")))
}

func TestParseNetworkMasquerade(t *testing.T) {
	g.RegisterTestingT(t)

	network, err := links.ParseRoutedNetwork("sandbox=vrf-sandbox,gateway=100.64.0.1/16,masquerade=eth0")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(network.Masquerade).To(g.Equal(&links.Masquerade{Uplink: "eth0"}))

	network, err = links.ParseRoutedNetwork("sandbox=vrf-sandbox,gateway=100.64.0.1/16,masquerade=eth0@192.0.2.10")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(network.Masquerade).To(g.Equal(&links.Masquerade{Uplink: "eth0", Address: netip.MustParseAddr("192.0.2.10")}))

	_, err = links.ParseRoutedNetwork("sandbox=vrf-sandbox,masquerade=eth0")
	g.Expect(err).To(g.MatchError(g.ContainSubstring("masquerade needs a gateway")))

	for _, value := range []string{"masquerade=", "masquerade=@192.0.2.10", "masquerade=eth0@2001:db8::1", "masquerade=eth0@x"} {
		_, err = links.ParseRoutedNetwork("sandbox=vrf-sandbox,gateway=100.64.0.1/16," + value)
		g.Expect(err).To(g.MatchError(g.ContainSubstring("invalid network")), value)
	}
}

func TestParseNetworksRejectsTwoMasqueradesOnOneUplink(t *testing.T) {
	g.RegisterTestingT(t)

	_, err := links.ParseNetworks([]string{
		"a=vrf-a,gateway=100.64.0.1/24,masquerade=eth0",
		"b=vrf-b,gateway=100.64.1.1/24,masquerade=eth0@192.0.2.10",
	}, nil)
	g.Expect(err).To(g.MatchError(g.ContainSubstring("network a masquerades out of eth0 already")))

	networks, err := links.ParseNetworks([]string{
		"a=vrf-a,gateway=100.64.0.1/24,masquerade=eth0",
		"b=vrf-b,gateway=100.64.1.1/24,masquerade=eth1",
	}, nil)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(networks).To(g.HaveLen(2))
}

func TestParseNetworkDualStack(t *testing.T) {
	g.RegisterTestingT(t)

	network, err := links.ParseRoutedNetwork("sandbox=vrf-sandbox,gateway=100.64.0.1/24,allocate,prefix6=2a01:4f8:ffff:1:ff::/80," +
		"egress=internet,ingress=replies,masquerade=eth0")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(network.Prefix6).To(g.Equal(netip.MustParsePrefix("2a01:4f8:ffff:1:ff::/80")))
	g.Expect(network.IngressRepliesOnly).To(g.BeTrue())
	g.Expect(links.EgressText(network)).To(g.Equal("internet;deny=2a01:4f8:ffff:1:ff::/80"),
		"the guests do not reach each other at their public IPv6 addresses; 100.64.0.0/24 is denied already")

	public, err := links.ParseRoutedNetwork("pub=vrf-pub,gateway=203.0.113.1/24,egress=internet")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(links.EgressText(public)).To(g.Equal("internet"), "203.0.113.0/24 is not public, so denied already")

	public, err = links.ParseRoutedNetwork("pub=vrf-pub,gateway=81.2.69.1/24,egress=internet")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(links.EgressText(public)).To(g.Equal("internet;deny=81.2.69.0/24"), "a public IPv4 prefix")

	for _, value := range []string{
		"x=v,gateway=100.64.0.1/24,allocate,prefix6=100.64.0.0/24",
		"x=v,gateway=100.64.0.1/24,allocate,prefix6=2a01:4f8::1/64",
		"x=v,gateway=100.64.0.1/24,allocate,prefix6=2a01:4f8::/124",
		"x=v,gateway=100.64.0.1/24,prefix6=2a01:4f8::/64",
		"x=v,ingress=everyone",
	} {
		_, err := links.ParseRoutedNetwork(value)
		g.Expect(err).To(g.MatchError(g.ContainSubstring("invalid network")), value)
	}
}

func TestParseNetworkAllowRules(t *testing.T) {
	g.RegisterTestingT(t)

	// An IPv6 prefix keeps its colons: the ports start after its length.
	ipv6, err := links.ParseRoutedNetwork("x=v,egress=allow,allow=2001:db8::/32:tcp:443+udp:53")
	g.Expect(err).NotTo(g.HaveOccurred())

	policy, err := links.EgressPolicy(ipv6)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(policy.Allow).To(g.HaveLen(1))
	g.Expect(policy.Allow[0].Prefix).To(g.Equal(netip.MustParsePrefix("2001:db8::/32")))
	g.Expect(policy.Allow[0].Ports).To(g.Equal([]chaindrive.PortRange{
		{Protocol: chaindrive.ProtocolTCP, First: 443, Last: 443}, {Protocol: chaindrive.ProtocolUDP, First: 53, Last: 53},
	}))

	// Rules by name are the DNS proxy's; the link gets the prefixes, and the proxy.
	names, err := links.ParseRoutedNetwork("sandbox=vrf-sandbox,gateway=100.64.0.1/24,egress=allow," +
		"allow=api.example.com:tcp:443,allow=*.pkg.dev,allow=203.0.113.0/24,dnsproxy=100.64.1.53,upstream=192.0.2.53")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(names.DNSProxy).To(g.Equal(netip.MustParseAddr("100.64.1.53")))
	g.Expect(names.Upstreams).To(g.Equal([]netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")}))
	g.Expect(links.EgressText(names)).To(g.Equal("allow;allow=api.example.com:tcp:443;allow=*.pkg.dev;" +
		"allow=203.0.113.0/24;allow=100.64.1.53/32:udp:53+tcp:53"))

	policy, err = links.EgressPolicy(names)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(policy.Allow).To(g.HaveLen(2), "the prefix and the proxy")

	for _, value := range []string{
		"x=v,egress=allow,allow=api.example.com:tcp:443",
		"x=v,upstream=192.0.2.53",
		"x=v,egress=allow,allow=api_example.com,dnsproxy=10.0.0.53",
		"x=v,egress=allow,allow=localhost,dnsproxy=10.0.0.53",
		"x=v,dnsproxy=nonsense",
	} {
		_, err := links.ParseRoutedNetwork(value)
		g.Expect(err).To(g.MatchError(g.ContainSubstring("invalid network")), value)
	}
}

func TestNameRuleMatches(t *testing.T) {
	g.RegisterTestingT(t)

	g.Expect(links.NameRuleMatches("api.example.com", "API.example.com.")).To(g.BeTrue())
	g.Expect(links.NameRuleMatches("api.example.com", "www.example.com")).To(g.BeFalse())
	g.Expect(links.NameRuleMatches("*.example.com", "a.example.com")).To(g.BeTrue())
	g.Expect(links.NameRuleMatches("*.example.com", "a.b.example.com.")).To(g.BeTrue())
	g.Expect(links.NameRuleMatches("*.example.com", "example.com")).To(g.BeFalse(), "not the name itself")
	g.Expect(links.NameRuleMatches("*.example.com", "badexample.com")).To(g.BeFalse())
}

// TestParseBridgedNetwork parses a bridged network with the options that apply to it, and
// refuses those that make the host a router or a server of the segment.
func TestParseBridgedNetwork(t *testing.T) {
	g.RegisterTestingT(t)

	network, err := links.ParseBridgedNetwork("ci=br-ci,gateway=10.2.0.1/24,egress=allow,allow=10.2.0.0/24,ingress=replies,mtu=9000")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(network.Name).To(g.Equal("ci"))
	g.Expect(network.Bridge).To(g.Equal("br-ci"))
	g.Expect(network.VRF).To(g.BeEmpty())
	g.Expect(network.IngressRepliesOnly).To(g.BeTrue())

	for _, value := range []string{
		"ci",
		"ci=br-ci,allocate",
		"ci=br-ci,gateway=10.2.0.1/24,masquerade=eth0",
		"ci=br-ci,prefix6=2001:db8:2::/64",
		"ci=br-ci,dnsproxy=10.2.0.53",
		"ci=br-ci,upstream=1.1.1.1",
		"ci=br-ci,egress=allow,allow=api.example.com",
		"ci=br-ci,colour=blue",
	} {
		_, err := links.ParseBridgedNetwork(value)
		g.Expect(err).To(g.HaveOccurred(), value)
	}

	networks, err := links.ParseNetworks([]string{"sandbox=vrf-sandbox"}, []string{"ci=br-ci"})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(networks).To(g.HaveLen(2))

	_, err = links.ParseNetworks([]string{"ci=vrf-ci"}, []string{"ci=br-ci"})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("network ci is given twice")), "names across kinds")
}

// TestDescribe checks what callers of the API see of the networks of the host, in the order of
// their names.
func TestDescribe(t *testing.T) {
	g.RegisterTestingT(t)

	networks, err := links.ParseNetworks([]string{
		"sandbox=vrf-sandbox,gateway=100.64.0.1/16,allocate,prefix6=2001:db8:1:1:ff::/80,egress=none," +
			"ingress=replies,masquerade=eth0,dnsproxy=100.64.0.53",
		"v6=vrf-v6",
	}, []string{"ci=br-ci,gateway=10.2.0.1/24"})
	g.Expect(err).NotTo(g.HaveOccurred())

	g.Expect(links.Describe(networks)).To(g.Equal([]models.HostNetwork{
		{Name: "ci", Bridged: true, Gateway: "10.2.0.1/24"},
		{
			Name: "sandbox", Gateway: "100.64.0.1/16", Allocate: true, Prefix6: "2001:db8:1:1:ff::/80",
			Masquerade: true, DNSProxy: true, Egress: links.EgressText(networks[0]), IngressRepliesOnly: true,
		},
		{Name: "v6"},
	}))
	g.Expect(links.EgressText(networks[0])).To(g.HavePrefix("none"))
}
