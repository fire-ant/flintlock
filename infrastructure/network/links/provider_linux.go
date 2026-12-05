package links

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

// The providers of the kinds of network (ADR 1440) are in routed_linux.go and
// bridged_linux.go; the life of a link, which every kind shares, is in service_linux.go.

// provider is what a kind of network makes of the guest of an interface: the network that the
// guest gets, and the segment of its link. The rest of the life of a link, its pins, its
// namespace, its policy and its observation, is the same for every kind.
type provider interface {
	// guest returns the gateway, MTU, egress policy, DNS servers and sources of the guest.
	guest(network Network, input ports.LinkAttachInput, addr netip.Addr) (guest, error)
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
