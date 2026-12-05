package chaindrive_test

import (
	"net"
	"net/netip"
	"slices"
	"testing"

	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

var guestMAC = net.HardwareAddr{0x02, 0xaa, 0, 0, 0, 0x05}

func validSpec() chaindrive.Spec {
	return chaindrive.Spec{
		HostName:  "nkvm1",
		Namespace: "/run/netns/vm1",
		VRF:       "vrf-a",
		GuestMAC:  guestMAC,
		Addresses: []netip.Addr{netip.MustParseAddr("10.1.0.5"), netip.MustParseAddr("2001:db8:1::5")},
		Shared:    []netip.Addr{netip.MustParseAddr("10.1.0.100")},
		Routed:    []netip.Prefix{prefix("10.244.1.0/24")},
		Mark:      chaindrive.Mark{Value: 0x00120000, Mask: 0x00ff0000},
	}
}

func TestSpec_validate(t *testing.T) {
	g.NewWithT(t).Expect(validSpec().Validate()).To(g.Succeed())

	tests := map[string]struct {
		mutate func(*chaindrive.Spec)
		err    error
	}{
		"no host name":          {func(s *chaindrive.Spec) { s.HostName = "" }, chaindrive.ErrInvalidSpec},
		"long host name":        {func(s *chaindrive.Spec) { s.HostName = "a-name-of-16-bytes" }, chaindrive.ErrInvalidSpec},
		"slash in name":         {func(s *chaindrive.Spec) { s.TapName = "tap/0" }, chaindrive.ErrInvalidSpec},
		"dot name":              {func(s *chaindrive.Spec) { s.PeerName = ".." }, chaindrive.ErrInvalidSpec},
		"peer and tap the same": {func(s *chaindrive.Spec) { s.PeerName, s.TapName = "x", "x" }, chaindrive.ErrInvalidSpec},
		"no namespace":          {func(s *chaindrive.Spec) { s.Namespace = "" }, chaindrive.ErrInvalidSpec},
		"no VRF":                {func(s *chaindrive.Spec) { s.VRF = "" }, chaindrive.ErrInvalidSpec},
		"short MAC":             {func(s *chaindrive.Spec) { s.GuestMAC = net.HardwareAddr{1, 2, 3} }, chaindrive.ErrInvalidSpec},
		"multicast MAC":         {func(s *chaindrive.Spec) { s.GuestMAC = net.HardwareAddr{1, 0, 0x5e, 0, 0, 1} }, chaindrive.ErrInvalidSpec},
		"zero MAC":              {func(s *chaindrive.Spec) { s.GuestMAC = make(net.HardwareAddr, 6) }, chaindrive.ErrInvalidSpec},
		"gateway MAC":           {func(s *chaindrive.Spec) { s.GuestMAC = chaindrive.GatewayMAC }, chaindrive.ErrInvalidSpec},
		"no source": {func(s *chaindrive.Spec) {
			s.Addresses, s.Routed = nil, nil
		}, chaindrive.ErrNoSource},
		"address twice": {func(s *chaindrive.Spec) {
			s.Shared = []netip.Addr{netip.MustParseAddr("10.1.0.5")}
		}, chaindrive.ErrDuplicate},
		"address as routed prefix": {func(s *chaindrive.Spec) {
			s.Routed = []netip.Prefix{prefix("10.1.0.5/32")}
		}, chaindrive.ErrDuplicate},
		"multicast address": {func(s *chaindrive.Spec) {
			s.Addresses = []netip.Addr{netip.MustParseAddr("224.0.0.1")}
		}, chaindrive.ErrInvalidAddress},
		"link-local address": {func(s *chaindrive.Spec) {
			s.Addresses = []netip.Addr{netip.MustParseAddr("fe80::5")}
		}, chaindrive.ErrInvalidAddress},
		"IPv4-mapped address": {func(s *chaindrive.Spec) {
			s.Addresses = []netip.Addr{netip.MustParseAddr("::ffff:10.1.0.5")}
		}, chaindrive.ErrInvalidAddress},
		"zoned address": {func(s *chaindrive.Spec) {
			s.Addresses = []netip.Addr{netip.MustParseAddr("2001:db8::5%eth0")}
		}, chaindrive.ErrInvalidAddress},
		"zero address": {func(s *chaindrive.Spec) {
			s.Shared = []netip.Addr{{}}
		}, chaindrive.ErrInvalidAddress},
		"gateway address": {func(s *chaindrive.Spec) {
			s.Addresses = []netip.Addr{chaindrive.GatewayIPv4}
		}, chaindrive.ErrInvalidAddress},
		"default route": {func(s *chaindrive.Spec) {
			s.Routed = []netip.Prefix{prefix("0.0.0.0/0")}
		}, chaindrive.ErrInvalidPrefix},
		"prefix with host bits": {func(s *chaindrive.Spec) {
			s.Routed = []netip.Prefix{prefix("10.244.1.1/24")}
		}, chaindrive.ErrInvalidPrefix},
		"prefix over loopback": {func(s *chaindrive.Spec) {
			s.Routed = []netip.Prefix{prefix("124.0.0.0/5")}
		}, chaindrive.ErrInvalidPrefix},
		"empty mark mask": {func(s *chaindrive.Spec) {
			s.Mark = chaindrive.Mark{}
		}, chaindrive.ErrInvalidMark},
		"mark outside mask": {func(s *chaindrive.Spec) {
			s.Mark = chaindrive.Mark{Value: 0x1, Mask: 0x00ff0000}
		}, chaindrive.ErrInvalidMark},
		"bad egress": {func(s *chaindrive.Spec) {
			s.Egress = &chaindrive.EgressPolicy{Mode: 7}
		}, chaindrive.ErrEgressMode},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			spec := validSpec()
			tc.mutate(&spec)
			g.NewWithT(t).Expect(spec.Validate()).To(g.MatchError(tc.err))
		})
	}
}

// A link with only routed prefixes is valid: a router guest can have no
// address of its own in the segment.
func TestSpec_routedOnly(t *testing.T) {
	spec := validSpec()
	spec.Addresses, spec.Shared = nil, nil

	g.NewWithT(t).Expect(spec.Validate()).To(g.Succeed())
}

func TestChainSpec_validate(t *testing.T) {
	valid := chaindrive.ChainSpec{Namespace: "/run/netns/pod", Device: "eth0"}
	g.NewWithT(t).Expect(valid.Validate()).To(g.Succeed())

	empty := valid
	empty.GuestMAC = net.HardwareAddr{}
	g.NewWithT(t).Expect(empty.Validate()).To(g.Succeed(), "an empty GuestMAC means a random one")

	tests := map[string]func(*chaindrive.ChainSpec){
		"no namespace":          func(s *chaindrive.ChainSpec) { s.Namespace = "" },
		"no device":             func(s *chaindrive.ChainSpec) { s.Device = "" },
		"long device name":      func(s *chaindrive.ChainSpec) { s.Device = "a-name-of-16-bytes" },
		"device and tap alike":  func(s *chaindrive.ChainSpec) { s.TapName = "eth0" },
		"multicast guest MAC":   func(s *chaindrive.ChainSpec) { s.GuestMAC = net.HardwareAddr{1, 0, 0, 0, 0, 1} },
		"gateway MAC for guest": func(s *chaindrive.ChainSpec) { s.GuestMAC = chaindrive.GatewayMAC },
		"short guest MAC":       func(s *chaindrive.ChainSpec) { s.GuestMAC = net.HardwareAddr{2, 0, 0} },
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			spec := valid
			mutate(&spec)
			g.NewWithT(t).Expect(spec.Validate()).To(g.MatchError(chaindrive.ErrInvalidSpec))
		})
	}
}

func TestSpec_validateGateway(t *testing.T) {
	ok := validSpec()
	ok.Gateway = prefix("10.1.0.1/24")
	ok.DHCP = true
	g.NewWithT(t).Expect(ok.Validate()).To(g.Succeed())

	for name, change := range map[string]func(*chaindrive.Spec){
		"an IPv6 gateway":               func(s *chaindrive.Spec) { s.Gateway = prefix("2001:db8:1::1/64") },
		"a gateway that is the prefix":  func(s *chaindrive.Spec) { s.Gateway = prefix("10.1.0.0/24") },
		"a prefix of 31 bits":           func(s *chaindrive.Spec) { s.Gateway = prefix("10.1.0.4/31") },
		"an address outside the prefix": func(s *chaindrive.Spec) { s.Gateway = prefix("10.2.0.1/24") },
		"the gateway is the guest":      func(s *chaindrive.Spec) { s.Gateway = prefix("10.1.0.5/24") },
		"DHCP without a gateway":        func(s *chaindrive.Spec) { s.Gateway = netip.Prefix{} },
		"DHCP with two IPv4 addresses":  func(s *chaindrive.Spec) { s.Addresses = append(s.Addresses, netip.MustParseAddr("10.1.0.6")) },
		"DHCP with an IPv6 DNS server":  func(s *chaindrive.Spec) { s.Nameservers = []netip.Addr{netip.MustParseAddr("2001:db8::53")} },
		"DHCP with an MTU out of range": func(s *chaindrive.Spec) { s.MTU = 20 },
	} {
		t.Run(name, func(t *testing.T) {
			spec := ok
			spec.Addresses = slices.Clone(ok.Addresses)
			change(&spec)
			g.NewWithT(t).Expect(spec.Validate()).NotTo(g.Succeed())
		})
	}
}
