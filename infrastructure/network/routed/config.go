package routed

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// DefaultNamespaceDir is the directory of the named network namespaces, as iproute2 uses it.
const DefaultNamespaceDir = "/run/netns"

// DefaultPinRoot is the directory in a bpffs that the links of microVMs are pinned in, in a
// directory for each microVM named by its UID (ADR 1439).
const DefaultPinRoot = "/sys/fs/bpf/flintlock"

// DefaultMarkMask is the mask of the tenant mark when a network gives none.
const DefaultMarkMask = 0x00ff0000

var errInvalidNetwork = errors.New("invalid routed network")

// Config is the configuration of the routed networks of the host.
type Config struct {
	// Networks are the routed networks of the host.
	Networks []Network
	// NamespaceDir is the directory of the network namespaces of the microVMs. Empty means
	// DefaultNamespaceDir.
	NamespaceDir string
	// PinRoot is the directory in a bpffs that the links of microVMs are pinned in. Empty
	// means DefaultPinRoot.
	PinRoot string
}

// Network is a routed network of the host.
type Network struct {
	// Name is the name that the interfaces of microVMs give.
	Name string
	// VRF is the VRF device of the network on the host. It must exist.
	VRF string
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
	// Allocate gives an interface without an address one of the prefix of Gateway, that no
	// other link of the network on this host has. Addresses are allocated on each host on its
	// own, so the networks of two hosts that allocate need prefixes of their own.
	Allocate bool
	// Gateway is the IPv4 gateway of the guests, with the prefix of the network, such as
	// 10.100.1.1/24. The guests then have an ordinary address, prefix and default route,
	// which every distribution can configure, and the link answers their DHCP. Zero means
	// the link-local gateway, which only guests that render on-link routes reach.
	Gateway netip.Prefix
}

// ParseNetwork parses a routed network from NAME=VRF and options, separated by commas:
//
//   - mtu=MTU: the MTU of the guests;
//   - mark=VALUE[/MASK]: the tenant mark; the mask defaults to DefaultMarkMask;
//   - gateway=ADDRESS/PREFIX: the gateway of the guests, in their prefix;
//   - egress=none|internet|allow: the egress policy of the guests;
//   - allow=PREFIX[:PROTO:FIRST[-LAST][+...]] and deny=PREFIX: rules of the policy, repeated;
//   - dns=ADDRESS: a DNS server of the guests, repeated, which the policy lets through;
//   - allocate: give interfaces without an address one of the prefix of the gateway.
//
// For example: sandbox=vrf-sandbox,gateway=100.64.0.1/16,egress=internet,dns=100.64.0.53.
func ParseNetwork(value string) (Network, error) {
	fields := strings.Split(value, ",")

	name, vrf, ok := strings.Cut(fields[0], "=")
	if !ok || name == "" || vrf == "" {
		return Network{}, fmt.Errorf("%w %q: want NAME=VRF[,OPTION=VALUE...]", errInvalidNetwork, value)
	}

	network := Network{Name: name, VRF: vrf, Mark: chaindrive.Mark{Mask: DefaultMarkMask}}

	for _, field := range fields[1:] {
		key, val, _ := strings.Cut(field, "=")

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
		case "allocate":
			network.Allocate = val == "" || val == "true"
			if val != "" && val != "true" && val != "false" {
				err = errors.New("want allocate, allocate=true or allocate=false")
			}
		default:
			err = errors.New("unknown option")
		}

		if err != nil {
			return Network{}, fmt.Errorf("%w %q: %s: %w", errInvalidNetwork, value, field, err)
		}
	}

	network.Egress = network.Egress.withDNS(network.DNS)

	if network.Allocate && !network.Gateway.IsValid() {
		return Network{}, fmt.Errorf("%w %q: allocate needs a gateway", errInvalidNetwork, value)
	}

	if _, err := network.Egress.policy(); err != nil {
		return Network{}, fmt.Errorf("%w %q: %w", errInvalidNetwork, value, err)
	}

	return network, nil
}

// ParseNetworks parses routed networks with ParseNetwork. Names must be unique.
func ParseNetworks(values []string) ([]Network, error) {
	networks := make([]Network, 0, len(values))
	seen := map[string]bool{}

	for _, value := range values {
		network, err := ParseNetwork(value)
		if err != nil {
			return nil, err
		}

		if seen[network.Name] {
			return nil, fmt.Errorf("%w %q: network %s is given twice", errInvalidNetwork, value, network.Name)
		}

		seen[network.Name] = true
		networks = append(networks, network)
	}

	return networks, nil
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
