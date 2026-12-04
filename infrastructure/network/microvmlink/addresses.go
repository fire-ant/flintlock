package microvmlink

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// The link-local gateway of every microVM link (ADR 1437). The guest gets a
// single address with an on-link default route through the gateway, which
// the adapter on the tap answers for.
var (
	// GatewayIPv4 is the IPv4 gateway of the guest.
	GatewayIPv4 = netip.MustParseAddr("169.254.1.1")
	// GatewayIPv6 is the IPv6 gateway of the guest.
	GatewayIPv6 = netip.MustParseAddr("fe80::1")
	// GatewayMAC is the MAC address that the gateway answers with. It is
	// locally administered and the same on every link, because every link is
	// a point-to-point link.
	GatewayMAC = net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
)

// RouteProtocol marks the routes that this package installs, so that they
// can be told apart from routes of other owners in the same table.
const RouteProtocol = 241

var (
	errInvalidAddress = errors.New("microvmlink: invalid address")
	errInvalidPrefix  = errors.New("microvmlink: invalid prefix")
	errInvalidMark    = errors.New("microvmlink: invalid tenant mark")
)

// specialPrefixes are ranges that a guest can never send from: unspecified,
// loopback, multicast, link-local, reserved and IPv4-mapped addresses.
//
//nolint:gochecknoglobals // a fixed table, read only
var specialPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// validateAddress checks an address that a guest may send from.
func validateAddress(addr netip.Addr) error {
	switch {
	case !addr.IsValid():
		return fmt.Errorf("%w: the zero address", errInvalidAddress)
	case addr.Zone() != "":
		return fmt.Errorf("%w: %s has a zone", errInvalidAddress, addr)
	case addr.Is4In6():
		return fmt.Errorf("%w: %s is IPv4-mapped", errInvalidAddress, addr)
	}

	for _, special := range specialPrefixes {
		if special.Contains(addr) {
			return fmt.Errorf("%w: %s is in %s", errInvalidAddress, addr, special)
		}
	}

	return nil
}

// validatePrefix checks a prefix that a guest routes.
func validatePrefix(prefix netip.Prefix) error {
	switch {
	case !prefix.IsValid():
		return fmt.Errorf("%w: the zero prefix", errInvalidPrefix)
	case prefix != prefix.Masked():
		return fmt.Errorf("%w: %s has bits set after its length", errInvalidPrefix, prefix)
	case prefix.Addr().Zone() != "":
		return fmt.Errorf("%w: %s has a zone", errInvalidPrefix, prefix)
	case prefix.Addr().Is4In6():
		return fmt.Errorf("%w: %s is IPv4-mapped", errInvalidPrefix, prefix)
	case prefix.Bits() == 0:
		return fmt.Errorf("%w: %s is a default route", errInvalidPrefix, prefix)
	}

	for _, special := range specialPrefixes {
		if special.Overlaps(prefix) {
			return fmt.Errorf("%w: %s overlaps %s", errInvalidPrefix, prefix, special)
		}
	}

	return nil
}

// Mark is the tenant mark that the link sets on every packet the guest sends
// (ADR 1437). Value must fit inside Mask, the bits of skb->mark that
// flintlock owns, and Mask cannot be empty. netkit clears the mark of a
// packet that leaves the namespace of the microVM, so the other bits are
// zero.
type Mark struct {
	Value uint32
	Mask  uint32
}

func (m Mark) validate() error {
	if m.Mask == 0 {
		return fmt.Errorf("%w: the mask is empty", errInvalidMark)
	}

	if m.Value&^m.Mask != 0 {
		return fmt.Errorf("%w: value %#x has bits outside mask %#x", errInvalidMark, m.Value, m.Mask)
	}

	return nil
}

// hostPrefix returns the prefix of a single address.
func hostPrefix(addr netip.Addr) netip.Prefix {
	return netip.PrefixFrom(addr, addr.BitLen())
}
