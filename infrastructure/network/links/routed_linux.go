package links

import (
	"fmt"
	"net/netip"

	"github.com/liquidmetal-dev/flintlock/core/ports"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// routedProvider links guests to a VRF, which routes their addresses to them. The link
// answers for the gateway of the guest, and its DHCP when the gateway is in its prefix.
type routedProvider struct{}

func (routedProvider) guest(network Network, input ports.LinkAttachInput, addr netip.Addr) (guest, error) {
	if len(input.LearnPrefixes) > 0 {
		return guest{}, fmt.Errorf("%w: network %s is routed", errLearnBridge, network.Name)
	}

	// An IPv4 guest gets the gateway of its network in its prefix (ADR 1437), which every
	// network tool of a guest configures. A link recorded before keeps what it had.
	if addr.Is4() && !network.Gateway.IsValid() && !input.Recorded {
		return guest{}, fmt.Errorf("%w: network %s", errNeedsGateway, network.Name)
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
