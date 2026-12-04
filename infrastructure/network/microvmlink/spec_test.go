package microvmlink_test

import (
	"net"
	"net/netip"
	"testing"

	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/microvmlink"
)

var guestMAC = net.HardwareAddr{0x02, 0xaa, 0, 0, 0, 0x05}

func validSpec() microvmlink.Spec {
	return microvmlink.Spec{
		HostName:  "nkvm1",
		Namespace: "/run/netns/vm1",
		VRF:       "vrf-a",
		GuestMAC:  guestMAC,
		Addresses: []netip.Addr{netip.MustParseAddr("10.1.0.5"), netip.MustParseAddr("2001:db8:1::5")},
		Shared:    []netip.Addr{netip.MustParseAddr("10.1.0.100")},
		Routed:    []netip.Prefix{prefix("10.244.1.0/24")},
		Mark:      microvmlink.Mark{Value: 0x00120000, Mask: 0x00ff0000},
	}
}

func TestSpec_validate(t *testing.T) {
	g.NewWithT(t).Expect(validSpec().Validate()).To(g.Succeed())

	tests := map[string]struct {
		mutate func(*microvmlink.Spec)
		err    error
	}{
		"no host name":          {func(s *microvmlink.Spec) { s.HostName = "" }, microvmlink.ErrInvalidSpec},
		"long host name":        {func(s *microvmlink.Spec) { s.HostName = "a-name-of-16-bytes" }, microvmlink.ErrInvalidSpec},
		"slash in name":         {func(s *microvmlink.Spec) { s.TapName = "tap/0" }, microvmlink.ErrInvalidSpec},
		"dot name":              {func(s *microvmlink.Spec) { s.PeerName = ".." }, microvmlink.ErrInvalidSpec},
		"peer and tap the same": {func(s *microvmlink.Spec) { s.PeerName, s.TapName = "x", "x" }, microvmlink.ErrInvalidSpec},
		"no namespace":          {func(s *microvmlink.Spec) { s.Namespace = "" }, microvmlink.ErrInvalidSpec},
		"no VRF":                {func(s *microvmlink.Spec) { s.VRF = "" }, microvmlink.ErrInvalidSpec},
		"short MAC":             {func(s *microvmlink.Spec) { s.GuestMAC = net.HardwareAddr{1, 2, 3} }, microvmlink.ErrInvalidSpec},
		"multicast MAC":         {func(s *microvmlink.Spec) { s.GuestMAC = net.HardwareAddr{1, 0, 0x5e, 0, 0, 1} }, microvmlink.ErrInvalidSpec},
		"zero MAC":              {func(s *microvmlink.Spec) { s.GuestMAC = make(net.HardwareAddr, 6) }, microvmlink.ErrInvalidSpec},
		"gateway MAC":           {func(s *microvmlink.Spec) { s.GuestMAC = microvmlink.GatewayMAC }, microvmlink.ErrInvalidSpec},
		"no source": {func(s *microvmlink.Spec) {
			s.Addresses, s.Routed = nil, nil
		}, microvmlink.ErrNoSource},
		"address twice": {func(s *microvmlink.Spec) {
			s.Shared = []netip.Addr{netip.MustParseAddr("10.1.0.5")}
		}, microvmlink.ErrDuplicate},
		"address as routed prefix": {func(s *microvmlink.Spec) {
			s.Routed = []netip.Prefix{prefix("10.1.0.5/32")}
		}, microvmlink.ErrDuplicate},
		"multicast address": {func(s *microvmlink.Spec) {
			s.Addresses = []netip.Addr{netip.MustParseAddr("224.0.0.1")}
		}, microvmlink.ErrInvalidAddress},
		"link-local address": {func(s *microvmlink.Spec) {
			s.Addresses = []netip.Addr{netip.MustParseAddr("fe80::5")}
		}, microvmlink.ErrInvalidAddress},
		"IPv4-mapped address": {func(s *microvmlink.Spec) {
			s.Addresses = []netip.Addr{netip.MustParseAddr("::ffff:10.1.0.5")}
		}, microvmlink.ErrInvalidAddress},
		"zoned address": {func(s *microvmlink.Spec) {
			s.Addresses = []netip.Addr{netip.MustParseAddr("2001:db8::5%eth0")}
		}, microvmlink.ErrInvalidAddress},
		"zero address": {func(s *microvmlink.Spec) {
			s.Shared = []netip.Addr{{}}
		}, microvmlink.ErrInvalidAddress},
		"gateway address": {func(s *microvmlink.Spec) {
			s.Addresses = []netip.Addr{microvmlink.GatewayIPv4}
		}, microvmlink.ErrInvalidAddress},
		"default route": {func(s *microvmlink.Spec) {
			s.Routed = []netip.Prefix{prefix("0.0.0.0/0")}
		}, microvmlink.ErrInvalidPrefix},
		"prefix with host bits": {func(s *microvmlink.Spec) {
			s.Routed = []netip.Prefix{prefix("10.244.1.1/24")}
		}, microvmlink.ErrInvalidPrefix},
		"prefix over loopback": {func(s *microvmlink.Spec) {
			s.Routed = []netip.Prefix{prefix("124.0.0.0/5")}
		}, microvmlink.ErrInvalidPrefix},
		"empty mark mask": {func(s *microvmlink.Spec) {
			s.Mark = microvmlink.Mark{}
		}, microvmlink.ErrInvalidMark},
		"mark outside mask": {func(s *microvmlink.Spec) {
			s.Mark = microvmlink.Mark{Value: 0x1, Mask: 0x00ff0000}
		}, microvmlink.ErrInvalidMark},
		"bad egress": {func(s *microvmlink.Spec) {
			s.Egress = &microvmlink.EgressPolicy{Mode: 7}
		}, microvmlink.ErrEgressMode},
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
	valid := microvmlink.ChainSpec{Namespace: "/run/netns/pod", Device: "eth0"}
	g.NewWithT(t).Expect(valid.Validate()).To(g.Succeed())

	empty := valid
	empty.GuestMAC = net.HardwareAddr{}
	g.NewWithT(t).Expect(empty.Validate()).To(g.Succeed(), "an empty GuestMAC means a random one")

	tests := map[string]func(*microvmlink.ChainSpec){
		"no namespace":          func(s *microvmlink.ChainSpec) { s.Namespace = "" },
		"no device":             func(s *microvmlink.ChainSpec) { s.Device = "" },
		"long device name":      func(s *microvmlink.ChainSpec) { s.Device = "a-name-of-16-bytes" },
		"device and tap alike":  func(s *microvmlink.ChainSpec) { s.TapName = "eth0" },
		"multicast guest MAC":   func(s *microvmlink.ChainSpec) { s.GuestMAC = net.HardwareAddr{1, 0, 0, 0, 0, 1} },
		"gateway MAC for guest": func(s *microvmlink.ChainSpec) { s.GuestMAC = microvmlink.GatewayMAC },
		"short guest MAC":       func(s *microvmlink.ChainSpec) { s.GuestMAC = net.HardwareAddr{2, 0, 0} },
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			spec := valid
			mutate(&spec)
			g.NewWithT(t).Expect(spec.Validate()).To(g.MatchError(microvmlink.ErrInvalidSpec))
		})
	}
}
