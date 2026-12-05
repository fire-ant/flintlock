package links

import (
	"fmt"
	"net/netip"

	"github.com/liquidmetal-dev/flintlock/core/ports"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// bridgedProvider links guests to a bridge, on which they have the neighbours, routers and
// DHCP servers of the segment. The gateway of the network is the router of the segment,
// which the guest gets as its default route: the link does not answer for it.
type bridgedProvider struct{}

func (bridgedProvider) guest(network Network, input ports.LinkAttachInput, addr netip.Addr) (guest, error) {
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
