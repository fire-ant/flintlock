package shared

import (
	"encoding/base64"
	stderrors "errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/firecracker-microvm/firecracker-go-sdk"
	"gopkg.in/yaml.v2"

	"github.com/liquidmetal-dev/flintlock/client/cloudinit/network"
	"github.com/liquidmetal-dev/flintlock/core/errors"
	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

const (
	cloudInitNetVersion = 2
)

var errLinkNeedsAddress = stderrors.New("an interface on a network needs a static address")

// networkConfig and ethernet extend the types of the cloud-init client with the routes that
// an interface on a network needs.
type networkConfig struct {
	Version  int                 `yaml:"version"`
	Ethernet map[string]ethernet `yaml:"ethernets"`
}

type ethernet struct {
	network.Ethernet `yaml:",inline"`
	MTU              int     `yaml:"mtu,omitempty"`
	Routes           []route `yaml:"routes,omitempty"`
	AcceptRA         *bool   `yaml:"accept-ra,omitempty"`
}

type route struct {
	To     string `yaml:"to"`
	Via    string `yaml:"via"`
	OnLink bool   `yaml:"on-link,omitempty"`
	MTU    int    `yaml:"mtu,omitempty"`
}

// GenerateNetworkConfig will generate the cloud-init network config from the vm spec.
// Interfaces whose guest device name is in exclude are left out.
func GenerateNetworkConfig(vm *models.MicroVM, exclude ...string) (string, error) {
	netConf := &networkConfig{
		Version:  cloudInitNetVersion,
		Ethernet: map[string]ethernet{},
	}

	for i := range vm.Spec.NetworkInterfaces {
		iface := vm.Spec.NetworkInterfaces[i]
		if slices.Contains(exclude, iface.GuestDeviceName) {
			continue
		}

		status, ok := vm.Status.NetworkInterfaces[iface.GuestDeviceName]
		if !ok {
			return "", errors.NewNetworkInterfaceStatusMissing(iface.GuestDeviceName)
		}

		macAddress := getMacAddress(&iface, status)

		eth := &ethernet{Ethernet: network.Ethernet{
			Match:          network.Match{},
			DHCP4:          firecracker.Bool(true),
			DHCP6:          firecracker.Bool(true),
			DHCPIdentifier: firecracker.String(network.DhcpIdentifierMac),
		}}

		if macAddress != "" {
			eth.Match.MACAddress = macAddress
		} else {
			eth.Match.Name = iface.GuestDeviceName
		}

		if _, linked := iface.LinkNetwork(); linked {
			if err := configureLinkedEthernet(&iface, status, eth); err != nil {
				return "", fmt.Errorf("configuring interface on a network %s: %w", iface.GuestDeviceName, err)
			}
		} else if iface.StaticAddress != nil {
			if err := configureStaticEthernet(&iface, &eth.Ethernet); err != nil {
				return "", fmt.Errorf("configuring static ethernet address: %w", err)
			}
		}

		netConf.Ethernet[iface.GuestDeviceName] = *eth
	}

	nd, err := yaml.Marshal(netConf)
	if err != nil {
		return "", fmt.Errorf("marshalling network data: %w", err)
	}

	return base64.StdEncoding.EncodeToString(nd), nil
}

func configureStaticEthernet(iface *models.NetworkInterface, eth *network.Ethernet) error {
	eth.Addresses = []string{string(iface.StaticAddress.Address)}

	if iface.StaticAddress.Gateway != nil {
		isIPv4, err := iface.StaticAddress.Gateway.IsIPv4()
		if err != nil {
			return fmt.Errorf("parsing gateway address: %w", err)
		}

		ipAddr, err := iface.StaticAddress.Gateway.IP()
		if err != nil {
			return fmt.Errorf("parsing gateway address: %w", err)
		}

		if isIPv4 {
			eth.GatewayIPv4 = ipAddr
		} else {
			eth.GatewayIPv6 = ipAddr
		}
	}

	if len(iface.StaticAddress.Nameservers) > 0 {
		eth.Nameservers = network.Nameservers{
			Addresses: []string{},
		}

		eth.Nameservers.Addresses = append(eth.Nameservers.Addresses, iface.StaticAddress.Nameservers...)
	}

	eth.DHCP4 = firecracker.Bool(false)
	eth.DHCP6 = firecracker.Bool(false)

	return nil
}

// configureLinkedEthernet configures the guest end of a link (ADR 1437).
//
// With a gateway in the prefix of the guest (status.Gateway), the guest gets an ordinary
// configuration, which every renderer of cloud-init and every distribution handles: its
// address with the prefix of the link, a default route through the gateway, and the MTU of the
// network on its interface. The link answers ARP for the prefix and DHCP, so the guest sends
// all its traffic to the host.
//
// Without one, which only a link recorded before routed networks needed a gateway for IPv4
// has, an IPv4 guest gets a single address and an on-link default route through the
// link-local gateway, with the MTU on the route. Of the renderers of cloud-init 26.2, only
// netplan keeps the on-link flag and the MTU of a route: networkd and NetworkManager drop the
// flag, and networkd and sysconfig the MTU.
//
// An IPv6 guest gets a single address and a default route through fe80::1, which is on its
// link as any link-local address is, with the MTU on its interface.
func configureLinkedEthernet(
	iface *models.NetworkInterface, status *models.NetworkInterfaceStatus, eth *ethernet,
) error {
	address := status.Address
	if iface.StaticAddress != nil {
		address = string(iface.StaticAddress.Address)
	}

	if address == "" && status.Bridged && len(iface.LearnPrefixes) > 0 {
		configureLearningGuest(iface, status, eth)

		return nil
	}

	if address == "" {
		return errLinkNeedsAddress
	}

	ip, _, err := net.ParseCIDR(address)
	if err != nil {
		return fmt.Errorf("parsing address %s: %w", address, err)
	}

	addr, _ := netip.AddrFromSlice(ip)
	addr = addr.Unmap()

	switch {
	case status.Bridged:
		configureBridgedAddress(iface, status, address, addr, eth)
	case addr.Is6():
		eth.Addresses = []string{netip.PrefixFrom(addr, 128).String()}
		eth.Routes = []route{{To: "::/0", Via: chaindrive.GatewayIPv6.String()}}
		eth.MTU = status.RouteMTU
	case status.Gateway != "":
		gateway, err := netip.ParsePrefix(status.Gateway)
		if err != nil {
			return fmt.Errorf("parsing the gateway %s of the link: %w", status.Gateway, err)
		}

		eth.Addresses = []string{netip.PrefixFrom(addr, gateway.Bits()).String()}
		eth.Routes = []route{{To: "0.0.0.0/0", Via: gateway.Addr().String()}}
		eth.MTU = status.RouteMTU
	default:
		eth.Addresses = []string{netip.PrefixFrom(addr, 32).String()}
		eth.Routes = []route{{To: "0.0.0.0/0", Via: chaindrive.GatewayIPv4.String(), OnLink: true, MTU: status.RouteMTU}}
	}

	// The IPv6 address that the network allocated a guest with IPv4, with its default route
	// through fe80::1, which is on its link as any link-local address is.
	if status.Address6 != "" && addr.Is4() {
		eth.Addresses = append(eth.Addresses, status.Address6+"/128")

		v6 := route{To: "::/0", Via: chaindrive.GatewayIPv6.String()}
		if eth.MTU == 0 {
			v6.MTU = status.RouteMTU
		}

		eth.Routes = append(eth.Routes, v6)
	}

	eth.DHCP4 = firecracker.Bool(false)
	eth.DHCP6 = firecracker.Bool(false)

	nameservers := status.Nameservers
	if len(nameservers) == 0 && iface.StaticAddress != nil {
		nameservers = iface.StaticAddress.Nameservers
	}

	if len(nameservers) > 0 {
		eth.Nameservers = network.Nameservers{Addresses: slices.Clone(nameservers)}
	}

	return nil
}

// configureBridgedAddress configures the guest on a bridged link, which is on the segment of
// the bridge: its address with the prefix that the API gives, and a default route through
// the router of the segment, its network's gateway or the gateway of the address. An IPv6
// guest learns its router from the advertisements of the segment.
func configureBridgedAddress(
	iface *models.NetworkInterface, status *models.NetworkInterfaceStatus, address string, addr netip.Addr,
	eth *ethernet,
) {
	eth.Addresses = []string{address}
	eth.MTU = status.RouteMTU

	candidates := []string{status.Gateway}
	if iface.StaticAddress != nil && iface.StaticAddress.Gateway != nil {
		candidates = append(candidates, string(*iface.StaticAddress.Gateway))
	}

	for _, candidate := range candidates {
		gateway, err := netip.ParseAddr(strings.Split(candidate, "/")[0])
		if err != nil || gateway.Is4() != addr.Is4() {
			continue
		}

		to := "0.0.0.0/0"
		if gateway.Is6() {
			to = "::/0"
		}

		eth.Routes = []route{{To: to, Via: gateway.String()}}

		return
	}
}

// configureLearningGuest configures a guest on a bridged link without an address of its own,
// which learns its addresses from its segment (ADR 1438): DHCP for an IPv4 prefix to learn,
// and router advertisements, for SLAAC, for an IPv6 one.
func configureLearningGuest(iface *models.NetworkInterface, status *models.NetworkInterfaceStatus, eth *ethernet) {
	ipv4, ipv6 := false, false

	for _, value := range iface.LearnPrefixes {
		if prefix, err := netip.ParsePrefix(value); err == nil {
			ipv4 = ipv4 || prefix.Addr().Is4()
			ipv6 = ipv6 || prefix.Addr().Is6()
		}
	}

	eth.DHCP4 = firecracker.Bool(ipv4)
	eth.DHCP6 = firecracker.Bool(false)
	eth.AcceptRA = firecracker.Bool(ipv6)
	eth.MTU = status.RouteMTU

	if len(status.Nameservers) > 0 {
		eth.Nameservers = network.Nameservers{Addresses: slices.Clone(status.Nameservers)}
	}
}

func getMacAddress(iface *models.NetworkInterface, status *models.NetworkInterfaceStatus) string {
	// The MAC of an interface on a network is the one that its link was built for.
	if _, linked := iface.LinkNetwork(); linked && status.MACAddress != "" {
		return status.MACAddress
	}

	if iface.Type == models.IfaceTypeMacvtap {
		return status.MACAddress
	}

	return iface.GuestMAC
}
