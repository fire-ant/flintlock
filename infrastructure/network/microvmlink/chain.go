package microvmlink

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
)

var (
	errUnsupportedDevice = errors.New("microvmlink: the device of the main plugin is not a veth or netkit device")
	errNoAddresses       = errors.New("microvmlink: the device of the main plugin has no addresses for the guest")
)

// ChainSpec describes a chained link: the "chained" mode of the CNI plugin.
//
// Another CNI plugin, the main plugin of the chain, has made a device in the
// network namespace of the microVM. It owns that device, its addresses and
// routes, the host side of the link, and the policy of its traffic, which it
// enforces with its own mechanisms. The chained link adds the tap of the VMM
// and carries frames between the tap and that device. It enforces no policy
// and sets no tenant mark.
type ChainSpec struct {
	// Namespace is the path of the network namespace of the microVM.
	Namespace string
	// Device is the device of the main plugin in the namespace, such as
	// eth0. It must be a veth device or the peer of a netkit pair.
	Device string
	// TapName is the name of the tap. Empty means DefaultTapName.
	TapName string
	// GuestMAC is the MAC of the guest behind a device that carries no
	// Ethernet to its host side (a netkit pair in L3 mode). Empty means a
	// random locally administered MAC. Behind a device that carries
	// Ethernet, the guest takes the MAC of the device, and GuestMAC must be
	// empty or that MAC.
	GuestMAC net.HardwareAddr
}

// GuestConfig is the network configuration of the guest behind a chained
// link, which flintlock passes to the guest, for example with cloud-init.
//
// The addresses and routes move from the device to the guest: the
// namespace of the microVM keeps none, because everything that reaches the
// device goes to the guest.
type GuestConfig struct {
	// MAC is the MAC address of the virtio-net interface of the guest.
	MAC net.HardwareAddr
	// Addresses are the addresses that the main plugin gave the device.
	// Behind an L3 netkit pair each is a single address (/32 or /128): the
	// guest has no neighbours there, and reaches every other address
	// through the gateway.
	Addresses []netip.Prefix
	// Routes are the routes of the guest. Behind a device that carries
	// Ethernet they are those of the main table of the main plugin. Behind
	// an L3 netkit pair they are default routes through the link-local
	// gateway of the link (GatewayIPv4 and GatewayIPv6), with the MTU of the
	// default route of the main plugin.
	// On-link routes come first, so they can be added in order.
	Routes []GuestRoute
	// MTU is the MTU of the device.
	MTU int
}

// GuestRoute is a route of the guest. A route without a gateway is on-link.
type GuestRoute struct {
	Destination netip.Prefix
	Gateway     netip.Addr
	// MTU is the MTU of the route, or 0 for the MTU of the device. A main
	// plugin with an overlay lowers the MTU of the default route by the
	// overhead of its encapsulation, and the guest must do the same.
	MTU int
}

func (s *ChainSpec) setDefaults() {
	if s.TapName == "" {
		s.TapName = DefaultTapName
	}
}

func (s *ChainSpec) validate() error {
	if s.Namespace == "" {
		return fmt.Errorf("%w: no namespace", errInvalidSpec)
	}

	for _, name := range []struct{ field, value string }{{"Device", s.Device}, {"TapName", s.TapName}} {
		if err := validateInterfaceName(name.value); err != nil {
			return fmt.Errorf("%w: %s: %w", errInvalidSpec, name.field, err)
		}
	}

	if s.Device == s.TapName {
		return fmt.Errorf("%w: the device and the tap are both %q", errInvalidSpec, s.Device)
	}

	if len(s.GuestMAC) != 0 && (len(s.GuestMAC) != 6 || s.GuestMAC[0]&1 != 0 ||
		slices.Equal(s.GuestMAC, make(net.HardwareAddr, 6)) || slices.Equal(s.GuestMAC, GatewayMAC)) {
		return fmt.Errorf("%w: GuestMAC %q must be a unicast MAC other than the gateway's", errInvalidSpec, s.GuestMAC)
	}

	return nil
}
