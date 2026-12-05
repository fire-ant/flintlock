package routed

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/liquidmetal-dev/flintlock/core/ports"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

var (
	errNoProxy     = errors.New("an allow rule by name needs the DNS proxy of the network")
	errLearnBridge = errors.New("only the guest of a bridged network learns its addresses")
)

// provider is what a kind of network makes of the guest of an interface: the network that the
// guest gets, and the segment of its link. The rest of the life of a link, its pins, its
// namespace, its policy and its observation, is the same for every kind.
type provider interface {
	// guest returns the gateway, MTU, egress policy, DNS servers and sources of the guest.
	guest(network Network, input ports.RoutedAttachInput, addr netip.Addr) (guest, error)
	// segment sets the segment of the spec of the link of the guest.
	segment(spec *chaindrive.Spec, network Network, guest guest)
}

// kindName names the kind of a network, for logs.
func kindName(network Network) string {
	if network.bridged() {
		return "bridged"
	}

	return "routed"
}

func providerOf(network Network) provider {
	if network.bridged() {
		return bridgedProvider{}
	}

	return routedProvider{}
}

// routedProvider links guests to a VRF, which routes their addresses to them. The link
// answers for the gateway of the guest, and its DHCP when the gateway is in its prefix.
type routedProvider struct{}

func (routedProvider) guest(network Network, input ports.RoutedAttachInput, addr netip.Addr) (guest, error) {
	if len(input.LearnPrefixes) > 0 {
		return guest{}, fmt.Errorf("%w: network %s is routed", errLearnBridge, network.Name)
	}

	return guestNetwork(network, input, addr)
}

func (routedProvider) segment(spec *chaindrive.Spec, network Network, guest guest) {
	spec.VRF = network.VRF
	spec.Gateway = guest.gateway
	// A guest with a gateway in its prefix can configure itself with DHCP.
	spec.DHCP = guest.gateway.IsValid()
	spec.MTU = guest.mtu
	spec.Nameservers = guest.dhcpNameservers()
}

// bridgedProvider links guests to a bridge, on which they have the neighbours, routers and
// DHCP servers of the segment. The gateway of the network is the router of the segment,
// which the guest gets as its default route: the link does not answer for it.
type bridgedProvider struct{}

func (bridgedProvider) guest(network Network, input ports.RoutedAttachInput, addr netip.Addr) (guest, error) {
	// A guest that configures itself may get its address from a DHCP server of the
	// segment, which the link does not need to answer.
	input.CallerNetworkConfig = false

	result, err := guestNetwork(network, input, addr)
	if err != nil {
		return guest{}, err
	}

	for _, value := range input.LearnPrefixes {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix != prefix.Masked() {
			return guest{}, fmt.Errorf("%w: prefix to learn %q", errInvalidSource, value)
		}

		result.learn = append(result.learn, prefix)
	}

	return result, nil
}

func (bridgedProvider) segment(spec *chaindrive.Spec, network Network, guest guest) {
	spec.Bridge = network.Bridge
	spec.LearnPrefixes = guest.learn
}

// needsProxy refuses a policy with allow rules by name on a network without a DNS proxy,
// which would have nothing to learn their addresses from.
func needsProxy(network Network, egress egressPolicy) error {
	names, err := egress.names()
	if err != nil {
		return err
	}

	if len(names) > 0 && !network.DNSProxy.IsValid() {
		return fmt.Errorf("%w: network %s has none", errNoProxy, network.Name)
	}

	return nil
}
