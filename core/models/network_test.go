package models_test

import (
	"fmt"
	"testing"

	"github.com/liquidmetal-dev/flintlock/core/models"
	g "github.com/onsi/gomega"
)

func TestIPAddressCIDR_IsIPv4(t *testing.T) {
	g.RegisterTestingT(t)

	type testCase struct {
		Name   string
		Input  string
		Result bool
		Error  string
	}

	cases := []testCase{
		{Input: "1.2.3.4/16", Result: true, Error: ""},
		{Input: "0.0.0.0/0", Result: true, Error: ""},
		{Input: "1.2.3.4", Result: false, Error: "invalid CIDR address"},
		{Input: "2.2/16", Result: false, Error: "invalid CIDR address"},
		{Input: "ajshdkja/16", Result: false, Error: "invalid CIDR address"},
		{Input: "255.255.255.255/16", Result: true, Error: ""},
		{Input: "999.999.999.999/16", Result: false, Error: "invalid CIDR address"},
		{Input: "2345:0425:2CA1:0000:0000:0567:5673:23b5/16", Result: false, Error: ""},
		{Input: "0:0:0:0:0:ffff:0101:0101/24", Result: false, Error: ""},
	}

	for _, test := range cases {
		address := models.IPAddressCIDR(test.Input)
		result, err := address.IsIPv4()

		g.Expect(result).To(
			g.Equal(test.Result),
			"Test on %s failed with '%s' error.",
			test.Input,
			err,
		)

		if test.Error == "" {
			g.Expect(err).NotTo(g.HaveOccurred())
		} else {
			g.Expect(err.Error()).To(g.ContainSubstring(test.Error))
		}
	}
}

func TestIPAddressCIDR_IP(t *testing.T) {
	g.RegisterTestingT(t)

	type testCase struct {
		Name   string
		Input  string
		Result string
		Error  string
	}

	cases := []testCase{
		{Input: "1.2.3.4/16", Result: "1.2.3.4", Error: ""},
		{Input: "0.0.0.0/0", Result: "0.0.0.0", Error: ""},
		{Input: "1.2.3.4", Result: "", Error: "invalid CIDR address"},
		{Input: "2.2/16", Result: "", Error: "invalid CIDR address"},
		{Input: "ajshdkja/16", Result: "", Error: "invalid CIDR address"},
		{Input: "255.255.255.255/16", Result: "255.255.255.255", Error: ""},
		{Input: "999.999.999.999/16", Result: "", Error: "invalid CIDR address"},
		{Input: "2001:db8::", Result: "", Error: "invalid CIDR address"},
		{Input: "2001:db8::/113", Result: "2001:db8::", Error: ""},
		{
			Input:  "0:0:0:0:0:ffff:0101:0101/24",
			Result: "0:0:0:0:0:ffff:0101:0101",
			Error:  "",
		},
		{
			Input:  "2345:0425:2CA1:0000:0000:0567:5673:23b5/32",
			Result: "2345:0425:2CA1:0000:0000:0567:5673:23b5",
			Error:  "",
		},
	}

	for _, test := range cases {
		address := models.IPAddressCIDR(test.Input)
		result, err := address.IP()

		g.Expect(result).To(
			g.Equal(test.Result),
			"Test on %s failed with '%s' error.",
			test.Input,
			err,
		)

		if test.Error == "" {
			g.Expect(err).NotTo(g.HaveOccurred())
		} else {
			g.Expect(err.Error()).To(g.ContainSubstring(test.Error))
		}
	}
}

func TestNetworkInterface_RoutedNetwork(t *testing.T) {
	g.RegisterTestingT(t)

	cases := []struct {
		Name    string
		Iface   models.NetworkInterface
		Network string
		Routed  bool
	}{
		{"tap on a routed network", models.NetworkInterface{Type: models.IfaceTypeTap, Network: "infra"}, "infra", true},
		{"tap on a bridge", models.NetworkInterface{Type: models.IfaceTypeTap, BridgeName: "br0"}, "", false},
		{"a bridge named like the old stand-in", models.NetworkInterface{Type: models.IfaceTypeTap, BridgeName: "network:infra"}, "", false},
		{"tap without a bridge", models.NetworkInterface{Type: models.IfaceTypeTap}, "", false},
		{"macvtap never routed", models.NetworkInterface{Type: models.IfaceTypeMacvtap, Network: "infra"}, "", false},
	}

	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			g.RegisterTestingT(t)

			network, routed := tc.Iface.RoutedNetwork()
			g.Expect(network).To(g.Equal(tc.Network))
			g.Expect(routed).To(g.Equal(tc.Routed))
		})
	}
}

func TestNetworkInterface_ValidateNetwork(t *testing.T) {
	tap := func(change func(*models.NetworkInterface)) models.NetworkInterface {
		iface := models.NetworkInterface{GuestDeviceName: "eth0", Type: models.IfaceTypeTap, Network: "infra"}
		change(&iface)

		return iface
	}

	for _, tc := range []struct {
		name  string
		iface models.NetworkInterface
		err   error
	}{
		{"a plain tap on a network", tap(func(*models.NetworkInterface) {}), nil},
		{"a group, shared addresses and routed prefixes", tap(func(i *models.NetworkInterface) {
			i.Group, i.SharedAddresses, i.RoutedPrefixes = "cp", []string{"10.1.0.100", "fd00::100"}, []string{"10.244.1.0/24"}
		}), nil},
		{"no network and nothing of one", models.NetworkInterface{Type: models.IfaceTypeTap, BridgeName: "br0"}, nil},
		{"a group without a network", tap(func(i *models.NetworkInterface) { i.Network, i.Group = "", "cp" }),
			models.ErrNetworkRequired},
		{"routed prefixes without a network", tap(func(i *models.NetworkInterface) {
			i.Network, i.RoutedPrefixes = "", []string{"10.244.1.0/24"}
		}), models.ErrNetworkRequired},
		{"a macvtap on a network", tap(func(i *models.NetworkInterface) { i.Type = models.IfaceTypeMacvtap }),
			models.ErrNetworkNeedsTap},
		{"a bridge and a network", tap(func(i *models.NetworkInterface) { i.BridgeName = "br0" }), models.ErrNetworkNeedsTap},
		{"shared addresses without a group", tap(func(i *models.NetworkInterface) { i.SharedAddresses = []string{"10.1.0.100"} }),
			models.ErrSharedNeedsGroup},
		{"a shared address with a prefix", tap(func(i *models.NetworkInterface) {
			i.Group, i.SharedAddresses = "cp", []string{"10.1.0.100/32"}
		}), models.ErrInvalidNetworkValue},
		{"a routed prefix with host bits", tap(func(i *models.NetworkInterface) { i.RoutedPrefixes = []string{"10.244.1.1/24"} }),
			models.ErrInvalidNetworkValue},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g.RegisterTestingT(t)

			err := tc.iface.ValidateNetwork()
			if tc.err == nil {
				g.Expect(err).NotTo(g.HaveOccurred())
			} else {
				g.Expect(err).To(g.MatchError(tc.err))
			}
		})
	}
}

// TestValidateNetworkLearnPrefixes needs a network and masked prefixes, at most
// MaxLearnPrefixes of them.
func TestValidateNetworkLearnPrefixes(t *testing.T) {
	g.RegisterTestingT(t)

	iface := models.NetworkInterface{GuestDeviceName: "eth0", Type: models.IfaceTypeTap, Network: "ci",
		LearnPrefixes: []string{"10.2.0.0/24", "2001:db8:2::/64"}}
	g.Expect(iface.ValidateNetwork()).To(g.Succeed())

	for _, prefixes := range [][]string{{"10.2.0.7/24"}, {"nonsense"}, {"::ffff:10.2.0.0/120"}} {
		bad := iface
		bad.LearnPrefixes = prefixes
		g.Expect(bad.ValidateNetwork()).To(g.MatchError(models.ErrInvalidNetworkValue), "%v", prefixes)
	}

	many := iface
	many.LearnPrefixes = nil

	for i := range models.MaxLearnPrefixes + 1 {
		many.LearnPrefixes = append(many.LearnPrefixes, fmt.Sprintf("10.%d.0.0/24", i))
	}

	g.Expect(many.ValidateNetwork()).To(g.MatchError(models.ErrInvalidNetworkValue))

	without := iface
	without.Network = ""
	g.Expect(without.ValidateNetwork()).To(g.MatchError(models.ErrNetworkRequired))
}
