package links

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// DefaultNamespaceDir is the directory of the named network namespaces, as iproute2 uses it.
const DefaultNamespaceDir = "/run/netns"

// DefaultPinRoot is the directory in a bpffs that the links of microVMs are pinned in, in a
// directory for each microVM named by its UID (ADR 1439).
const DefaultPinRoot = "/sys/fs/bpf/flintlock"

// DefaultMarkMask is the mask of the tenant mark when a network gives none.
const DefaultMarkMask = 0x00ff0000

var errInvalidNetwork = errors.New("invalid network")

// Config is the configuration of the networks of the host, routed and bridged.
type Config struct {
	// Networks are the networks of the host.
	Networks []Network
	// NamespaceDir is the directory of the network namespaces of the microVMs. Empty means
	// DefaultNamespaceDir.
	NamespaceDir string
	// PinRoot is the directory in a bpffs that the links of microVMs are pinned in. Empty
	// means DefaultPinRoot.
	PinRoot string
}

// Network is a network of the host that flintlockd links microVMs to with eBPF: a routed
// network, whose guests the host routes in a VRF, or a bridged one, whose guests are ports of
// a bridge and have the neighbours, routers and DHCP servers of its segment.
type Network struct {
	// Name is the name that the interfaces of microVMs give.
	Name string
	// VRF is the VRF device of a routed network on the host, or Bridge the bridge of a bridged
	// one: exactly one of them, which must exist.
	VRF    string
	Bridge string
	// RouteMTU is the MTU of the default route of the guests, such as the MTU of the overlay
	// between hosts. 0 means the MTU of the link.
	RouteMTU int
	// Mark is the tenant mark of the network (ADR 1437).
	Mark chaindrive.Mark
	// Egress is the egress policy of the guests, with the DNS servers of the network allowed
	// through it; empty allows every destination but the metadata services.
	Egress egressPolicy
	// DNS are the DNS servers that the guests get when their interface names none.
	DNS []netip.Addr
	// Masquerade sends what the guests send beyond the prefix of Gateway, that the main table
	// of the host routes out of the uplink, with an address of the uplink, and their replies
	// back. Nil means none.
	Masquerade *Masquerade
	// Allocate gives an interface without an address one of the prefix of Gateway, that no
	// other link of the network on this host has. Addresses are allocated on each host on its
	// own, so the networks of two hosts that allocate need prefixes of their own.
	Allocate bool
	// Prefix6 is the IPv6 prefix of the guests, which allocate gives each guest a /128 of,
	// besides its IPv4 address. With a masquerade, its uplink forwards their IPv6 as it is,
	// without NAT, and answers neighbour solicitations for them. Zero means none.
	Prefix6 netip.Prefix
	// DNSProxy is an address of the VRF that flintlockd serves DNS for the guests at, which
	// they get as their resolver. It learns the addresses of the names that the rules of a
	// guest allow, for the guest. Zero means none.
	DNSProxy netip.Addr
	// Upstreams are the resolvers that the DNS proxy forwards to, as ADDRESS:PORT. None means
	// the nameservers of /etc/resolv.conf of the host.
	Upstreams []netip.AddrPort
	// IngressRepliesOnly lets the guests get only replies to the connections that they opened,
	// and the ICMP errors about them: nobody can open a connection to them.
	IngressRepliesOnly bool
	// Gateway is the IPv4 gateway of the guests, with the prefix of the network, such as
	// 10.100.1.1/24. The guests then have an ordinary address, prefix and default route,
	// which every distribution can configure, and the link answers their DHCP. A routed
	// network needs it for IPv4 guests (ADR 1437); without it, the network takes IPv6 guests
	// only. On a bridged network it is the router of the segment, which the guests get as
	// their default route; zero leaves them without one.
	Gateway netip.Prefix
}

// Describe returns what callers of the API see of networks, in the order of their names.
func Describe(networks []Network) []models.HostNetwork {
	described := make([]models.HostNetwork, 0, len(networks))

	for _, network := range networks {
		host := models.HostNetwork{
			Name: network.Name, Bridged: network.bridged(), Allocate: network.Allocate,
			Masquerade: network.Masquerade != nil, DNSProxy: network.DNSProxy.IsValid(),
			Egress: network.Egress.String(), IngressRepliesOnly: network.IngressRepliesOnly,
		}

		if network.Gateway.IsValid() {
			host.Gateway = network.Gateway.String()
		}

		if network.Prefix6.IsValid() {
			host.Prefix6 = network.Prefix6.String()
		}

		described = append(described, host)
	}

	slices.SortFunc(described, func(a, b models.HostNetwork) int { return strings.Compare(a.Name, b.Name) })

	return described
}

// bridged reports whether the guests of the network are ports of a bridge.
func (network Network) bridged() bool {
	return network.Bridge != ""
}

// ParseRoutedNetwork parses a routed network from NAME=VRF and options, separated by commas:
//
//   - mtu=MTU: the MTU of the guests;
//   - mark=VALUE[/MASK]: the tenant mark; the mask defaults to DefaultMarkMask;
//   - gateway=ADDRESS/PREFIX: the gateway of the guests, in their prefix;
//   - egress=none|internet|allow: the egress policy of the guests;
//   - allow=PREFIX[:PROTO:FIRST[-LAST][+...]] and deny=PREFIX: rules of the policy, repeated;
//   - dns=ADDRESS: a DNS server of the guests, repeated, which the policy lets through;
//   - allocate: give interfaces without an address one of the prefix of the gateway;
//   - masquerade=UPLINK[@ADDRESS]: masquerade the guests behind ADDRESS, or the first IPv4
//     address of UPLINK, out of the device UPLINK of the host.
//
// For example: sandbox=vrf-sandbox,gateway=100.64.0.1/16,egress=internet,dns=100.64.0.53.
func ParseRoutedNetwork(value string) (Network, error) {
	fields := strings.Split(value, ",")

	name, vrf, ok := strings.Cut(fields[0], "=")
	if !ok || name == "" || vrf == "" {
		return Network{}, fmt.Errorf("%w %q: want NAME=VRF[,OPTION=VALUE...]", errInvalidNetwork, value)
	}

	network := Network{Name: name, VRF: vrf, Mark: chaindrive.Mark{Mask: DefaultMarkMask}}

	for _, field := range fields[1:] {
		key, val, _ := strings.Cut(field, "=")

		if err := setOption(&network, key, val); err != nil {
			return Network{}, fmt.Errorf("%w %q: %s: %w", errInvalidNetwork, value, field, err)
		}
	}

	network.Egress = network.Egress.withDNS(network.resolvers()).withOwnPrefixes(network)

	if network.Masquerade != nil && !network.Gateway.IsValid() {
		return Network{}, fmt.Errorf("%w %q: masquerade needs a gateway", errInvalidNetwork, value)
	}

	if network.Allocate && !network.Gateway.IsValid() {
		return Network{}, fmt.Errorf("%w %q: allocate needs a gateway", errInvalidNetwork, value)
	}

	if network.Prefix6.IsValid() && !network.Allocate {
		return Network{}, fmt.Errorf("%w %q: prefix6 needs allocate", errInvalidNetwork, value)
	}

	if len(network.Upstreams) > 0 && !network.DNSProxy.IsValid() {
		return Network{}, fmt.Errorf("%w %q: upstream needs dnsproxy", errInvalidNetwork, value)
	}

	if names, _ := network.Egress.names(); len(names) > 0 && !network.DNSProxy.IsValid() {
		return Network{}, fmt.Errorf("%w %q: an allow rule by name needs dnsproxy", errInvalidNetwork, value)
	}

	if _, err := network.Egress.policy(); err != nil {
		return Network{}, fmt.Errorf("%w %q: %w", errInvalidNetwork, value, err)
	}

	return network, nil
}

// ParseBridgedNetwork parses a bridged network from NAME=BRIDGE and the options of
// ParseRoutedNetwork that apply to it: mtu, mark, gateway (the router of the segment), egress,
// allow and deny by prefix, dns and ingress. The segment has its own routers and DHCP
// servers, so it has none of the options that make the host one: allocate, masquerade,
// prefix6, dnsproxy and upstream, nor allow rules by name, which need dnsproxy.
//
// For example: ci=br-ci,gateway=10.2.0.1/24,egress=allow,allow=10.2.0.0/24,ingress=replies.
func ParseBridgedNetwork(value string) (Network, error) {
	fields := strings.Split(value, ",")

	name, bridge, ok := strings.Cut(fields[0], "=")
	if !ok || name == "" || bridge == "" {
		return Network{}, fmt.Errorf("%w %q: want NAME=BRIDGE[,OPTION=VALUE...]", errInvalidNetwork, value)
	}

	network := Network{Name: name, Bridge: bridge, Mark: chaindrive.Mark{Mask: DefaultMarkMask}}

	for _, field := range fields[1:] {
		key, val, _ := strings.Cut(field, "=")

		switch key {
		case "allocate", "masquerade", "prefix6", "dnsproxy", "upstream":
			return Network{}, fmt.Errorf("%w %q: %s: a bridged network has its own routers and servers",
				errInvalidNetwork, value, key)
		}

		if err := setOption(&network, key, val); err != nil {
			return Network{}, fmt.Errorf("%w %q: %s: %w", errInvalidNetwork, value, field, err)
		}
	}

	network.Egress = network.Egress.withDNS(network.resolvers()).withOwnPrefixes(network)

	if names, _ := network.Egress.names(); len(names) > 0 {
		return Network{}, fmt.Errorf("%w %q: an allow rule by name needs dnsproxy, which a bridged network has not",
			errInvalidNetwork, value)
	}

	if _, err := network.Egress.policy(); err != nil {
		return Network{}, fmt.Errorf("%w %q: %w", errInvalidNetwork, value, err)
	}

	return network, nil
}

// ParseNetworks parses routed networks with ParseRoutedNetwork and bridged ones with
// ParseBridgedNetwork. Names must be unique across both.
func ParseNetworks(routedValues, bridgedValues []string) ([]Network, error) {
	networks := make([]Network, 0, len(routedValues)+len(bridgedValues))
	seen := map[string]bool{}
	uplinks := map[string]string{}

	for i, value := range append(slices.Clone(routedValues), bridgedValues...) {
		parse := ParseRoutedNetwork
		if i >= len(routedValues) {
			parse = ParseBridgedNetwork
		}

		network, err := parse(value)
		if err != nil {
			return nil, err
		}

		if seen[network.Name] {
			return nil, fmt.Errorf("%w %q: network %s is given twice", errInvalidNetwork, value, network.Name)
		}

		// The masquerades of two networks on one uplink would take the same ports, and each
		// would take the replies of the other.
		if network.Masquerade != nil {
			if other, ok := uplinks[network.Masquerade.Uplink]; ok {
				return nil, fmt.Errorf("%w %q: network %s masquerades out of %s already", errInvalidNetwork,
					value, other, network.Masquerade.Uplink)
			}

			uplinks[network.Masquerade.Uplink] = network.Name
		}

		seen[network.Name] = true
		networks = append(networks, network)
	}

	return networks, nil
}

// setOption sets an option of the network.
func setOption(network *Network, key, val string) error {
	var err error

	switch key {
	case "mtu":
		network.RouteMTU, err = strconv.Atoi(val)
		if err == nil && (network.RouteMTU < 68 || network.RouteMTU > 65535) {
			err = errors.New("out of range")
		}
	case "mark":
		network.Mark, err = parseMark(val)
	case "gateway":
		network.Gateway, err = parseGateway(val)
	case "egress":
		network.Egress.mode = val
	case "allow":
		network.Egress.allow = append(network.Egress.allow, val)
	case "deny":
		network.Egress.deny = append(network.Egress.deny, val)
	case "dns":
		var server netip.Addr
		server, err = netip.ParseAddr(val)
		network.DNS = append(network.DNS, server)
	case "masquerade":
		network.Masquerade, err = parseMasquerade(val)
	case "prefix6":
		network.Prefix6, err = netip.ParsePrefix(val)
		if err == nil && (!network.Prefix6.Addr().Is6() || network.Prefix6.Addr().Is4In6() ||
			network.Prefix6 != network.Prefix6.Masked() || network.Prefix6.Bits() > 120) {
			err = errors.New("want an IPv6 prefix of /120 or shorter, without host bits")
		}
	case "dnsproxy":
		network.DNSProxy, err = netip.ParseAddr(val)
	case "upstream":
		var upstream netip.AddrPort
		if upstream, err = netip.ParseAddrPort(val); err != nil {
			var addr netip.Addr
			if addr, err = netip.ParseAddr(val); err == nil {
				upstream = netip.AddrPortFrom(addr, dnsPort)
			}
		}

		network.Upstreams = append(network.Upstreams, upstream)
	case "ingress":
		switch val {
		case "replies":
			network.IngressRepliesOnly = true
		case "any":
		default:
			err = errors.New("want any or replies")
		}
	case "allocate":
		network.Allocate = val == "" || val == "true"
		if val != "" && val != "true" && val != "false" {
			err = errors.New("want allocate, allocate=true or allocate=false")
		}
	default:
		err = errors.New("unknown option")
	}

	return err
}

// dnsPort is the port of DNS.
const dnsPort = 53

// resolvers are the DNS servers that the guests of the network reach: the DNS proxy, or the
// DNS servers of the network.
func (network Network) resolvers() []netip.Addr {
	if network.DNSProxy.IsValid() {
		return []netip.Addr{network.DNSProxy}
	}

	return network.DNS
}

// Masquerade is the masquerade of a routed network.
type Masquerade struct {
	// Uplink is the device of the host that the guests reach the outside through.
	Uplink string
	// Address is the address of the masquerade. Zero means the first IPv4 address of Uplink.
	Address netip.Addr
}

func parseMasquerade(value string) (*Masquerade, error) {
	uplink, address, hasAddress := strings.Cut(value, "@")
	if uplink == "" {
		return nil, errors.New("want UPLINK[@ADDRESS]")
	}

	m := &Masquerade{Uplink: uplink}

	if hasAddress {
		addr, err := netip.ParseAddr(address)
		if err != nil || !addr.Is4() {
			return nil, fmt.Errorf("address %q is not IPv4", address)
		}

		m.Address = addr
	}

	return m, nil
}

func parseGateway(value string) (netip.Prefix, error) {
	gateway, err := netip.ParsePrefix(value)
	if err != nil {
		return gateway, err
	}

	if !gateway.Addr().Is4() || gateway.Bits() < 1 || gateway.Bits() > 30 || gateway.Addr() == gateway.Masked().Addr() {
		return gateway, errors.New("want an IPv4 host address with a prefix of 1 to 30 bits")
	}

	return gateway, nil
}

func parseMark(value string) (chaindrive.Mark, error) {
	mark := chaindrive.Mark{Mask: DefaultMarkMask}

	text, maskText, hasMask := strings.Cut(value, "/")

	v, err := strconv.ParseUint(text, 0, 32)
	if err != nil {
		return mark, err
	}

	mark.Value = uint32(v)

	if hasMask {
		m, err := strconv.ParseUint(maskText, 0, 32)
		if err != nil {
			return mark, err
		}

		mark.Mask = uint32(m)
	}

	if mark.Mask == 0 || mark.Value&^mark.Mask != 0 {
		return mark, fmt.Errorf("value %#x must fit in a mask %#x that is not empty", mark.Value, mark.Mask)
	}

	return mark, nil
}
