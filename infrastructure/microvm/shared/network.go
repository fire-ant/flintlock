package shared

import (
	"encoding/base64"
	stderrors "errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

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

var errRoutedNeedsAddress = stderrors.New("a routed interface needs a static address")

// networkConfig and ethernet extend the types of the cloud-init client with the routes that
// a routed interface needs.
type networkConfig struct {
	Version  int                 `yaml:"version"`
	Ethernet map[string]ethernet `yaml:"ethernets"`
}

type ethernet struct {
	network.Ethernet `yaml:",inline"`
	Routes           []route `yaml:"routes,omitempty"`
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

		if _, routed := iface.RoutedNetwork(); routed {
			if err := configureRoutedEthernet(&iface, status, eth); err != nil {
				return "", fmt.Errorf("configuring routed interface %s: %w", iface.GuestDeviceName, err)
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

// configureRoutedEthernet configures the guest end of a routed link (ADR 1437): the single
// address of the guest, and a default route through the link-local gateway of the link, on
// link and with the MTU of the overlay between hosts. The gateway of the static address does
// not apply: the link answers for its own gateway.
//
// Only netplan keeps the on-link flag and the MTU of the route (cloud-init 26.2). The other
// renderers of cloud-init drop the on-link flag (networkd, NetworkManager) or the MTU
// (networkd, sysconfig), so an IPv4 guest without netplan gets no default route. A route to
// the gateway with scope link would fix networkd and NetworkManager, but the eni and
// sysconfig renderers fail on a route without a gateway.
func configureRoutedEthernet(
	iface *models.NetworkInterface, status *models.NetworkInterfaceStatus, eth *ethernet,
) error {
	if iface.StaticAddress == nil {
		return errRoutedNeedsAddress
	}

	ip, _, err := net.ParseCIDR(string(iface.StaticAddress.Address))
	if err != nil {
		return fmt.Errorf("parsing address %s: %w", iface.StaticAddress.Address, err)
	}

	addr, _ := netip.AddrFromSlice(ip)
	addr = addr.Unmap()

	gateway, defaultRoute := chaindrive.GatewayIPv4, "0.0.0.0/0"
	if addr.Is6() {
		gateway, defaultRoute = chaindrive.GatewayIPv6, "::/0"
	}

	eth.Addresses = []string{netip.PrefixFrom(addr, addr.BitLen()).String()}
	eth.Routes = []route{{To: defaultRoute, Via: gateway.String(), OnLink: true, MTU: status.RouteMTU}}
	eth.DHCP4 = firecracker.Bool(false)
	eth.DHCP6 = firecracker.Bool(false)

	if len(iface.StaticAddress.Nameservers) > 0 {
		eth.Nameservers = network.Nameservers{Addresses: slices.Clone(iface.StaticAddress.Nameservers)}
	}

	return nil
}

func getMacAddress(iface *models.NetworkInterface, status *models.NetworkInterfaceStatus) string {
	// The MAC of a routed interface is the one that its link was built for.
	if _, routed := iface.RoutedNetwork(); routed && status.MACAddress != "" {
		return status.MACAddress
	}

	if iface.Type == models.IfaceTypeMacvtap {
		return status.MACAddress
	}

	return iface.GuestMAC
}
