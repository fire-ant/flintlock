package shared_test

import (
	"encoding/base64"
	"testing"

	g "github.com/onsi/gomega"
	"gopkg.in/yaml.v2"

	"github.com/liquidmetal-dev/flintlock/client/cloudinit/network"
	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/infrastructure/microvm/shared"
)

func vmWithMetadataAndDataInterfaces() *models.MicroVM {
	return &models.MicroVM{
		Spec: models.MicroVMSpec{
			NetworkInterfaces: []models.NetworkInterface{
				{
					GuestDeviceName:       "eth0",
					Type:                  models.IfaceTypeTap,
					AllowMetadataRequests: true,
					GuestMAC:              "AA:FF:00:00:00:01",
					StaticAddress:         &models.StaticAddress{Address: "169.254.0.1/16"},
				},
				{
					GuestDeviceName: "eth1",
					Type:            models.IfaceTypeTap,
					GuestMAC:        "AA:FF:00:00:00:02",
					StaticAddress:   &models.StaticAddress{Address: "10.0.0.2/24"},
				},
			},
		},
		Status: models.MicroVMStatus{
			NetworkInterfaces: models.NetworkInterfaceStatuses{
				"eth0": &models.NetworkInterfaceStatus{},
				"eth1": &models.NetworkInterfaceStatus{},
			},
		},
	}
}

func decodeNetworkConfig(t *testing.T, encoded string) network.Network {
	t.Helper()

	raw, err := base64.StdEncoding.DecodeString(encoded)
	g.Expect(err).NotTo(g.HaveOccurred())

	var netConf network.Network
	g.Expect(yaml.Unmarshal(raw, &netConf)).To(g.Succeed())

	return netConf
}

func TestGenerateNetworkConfig_ExcludesInterface(t *testing.T) {
	g.RegisterTestingT(t)

	encoded, err := shared.GenerateNetworkConfig(vmWithMetadataAndDataInterfaces(), "eth0")
	g.Expect(err).NotTo(g.HaveOccurred())

	netConf := decodeNetworkConfig(t, encoded)
	g.Expect(netConf.Ethernet).To(g.HaveLen(1))
	g.Expect(netConf.Ethernet).To(g.HaveKey("eth1"))
}

func TestGenerateNetworkConfig_NoExclude(t *testing.T) {
	g.RegisterTestingT(t)

	encoded, err := shared.GenerateNetworkConfig(vmWithMetadataAndDataInterfaces())
	g.Expect(err).NotTo(g.HaveOccurred())

	netConf := decodeNetworkConfig(t, encoded)
	g.Expect(netConf.Ethernet).To(g.HaveLen(2))
	g.Expect(netConf.Ethernet["eth0"].Addresses).To(g.Equal([]string{"169.254.0.1/16"}))
	g.Expect(netConf.Ethernet).To(g.HaveKey("eth1"))
}

func vmWithRoutedInterface(address string, routeMTU int) *models.MicroVM {
	return &models.MicroVM{
		Spec: models.MicroVMSpec{
			NetworkInterfaces: []models.NetworkInterface{
				{
					GuestDeviceName: "eth0",
					Type:            models.IfaceTypeTap,
					Network:         "infra",
					GuestMAC:        "AA:FF:00:00:00:09",
					StaticAddress: &models.StaticAddress{
						Address:     models.IPAddressCIDR(address),
						Gateway:     ptr(models.IPAddressCIDR("10.100.1.1/24")),
						Nameservers: []string{"10.100.0.53"},
					},
				},
			},
		},
		Status: models.MicroVMStatus{
			NetworkInterfaces: models.NetworkInterfaceStatuses{
				"eth0": &models.NetworkInterfaceStatus{
					HostDeviceName: "nk-0123456789",
					MACAddress:     "02:00:00:00:00:01",
					Namespace:      "/run/netns/flintlock-vm",
					TapName:        "tap0",
					RouteMTU:       routeMTU,
				},
			},
		},
	}
}

func ptr[T any](v T) *T { return &v }

func decodeRawNetworkConfig(t *testing.T, encoded string) map[string]any {
	t.Helper()

	raw, err := base64.StdEncoding.DecodeString(encoded)
	g.Expect(err).NotTo(g.HaveOccurred())

	var netConf map[string]any
	g.Expect(yaml.Unmarshal(raw, &netConf)).To(g.Succeed())

	return netConf
}

// TestGenerateNetworkConfig_RoutedIPv4WithGateway checks the configuration of a guest whose
// link has a gateway in its prefix: an ordinary address, prefix and default route, which
// every renderer of cloud-init handles, and the MTU on the interface.
func TestGenerateNetworkConfig_RoutedIPv4WithGateway(t *testing.T) {
	g.RegisterTestingT(t)

	vm := vmWithRoutedInterface("10.100.1.2/24", 1450)
	vm.Status.NetworkInterfaces["eth0"].Gateway = "10.100.1.1/24"

	encoded, err := shared.GenerateNetworkConfig(vm)
	g.Expect(err).NotTo(g.HaveOccurred())

	raw, err := base64.StdEncoding.DecodeString(encoded)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(string(raw)).To(g.MatchYAML(`
version: 2
ethernets:
  eth0:
    match:
      macaddress: "02:00:00:00:00:01"
    addresses: ["10.100.1.2/24"]
    mtu: 1450
    dhcp4: false
    dhcp6: false
    dhcp-identifier: mac
    nameservers:
      addresses: ["10.100.0.53"]
    routes:
    - to: 0.0.0.0/0
      via: 10.100.1.1
`))
}

// TestGenerateNetworkConfig_RoutedIPv4LinkLocal checks the configuration of a guest whose
// link has no gateway in its prefix: an on-link route through the link-local gateway, which
// only netplan renders whole.
func TestGenerateNetworkConfig_RoutedIPv4LinkLocal(t *testing.T) {
	g.RegisterTestingT(t)

	encoded, err := shared.GenerateNetworkConfig(vmWithRoutedInterface("10.100.1.2/24", 1450))
	g.Expect(err).NotTo(g.HaveOccurred())

	raw, err := base64.StdEncoding.DecodeString(encoded)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(string(raw)).To(g.MatchYAML(`
version: 2
ethernets:
  eth0:
    match:
      macaddress: "02:00:00:00:00:01"
    addresses: ["10.100.1.2/32"]
    dhcp4: false
    dhcp6: false
    dhcp-identifier: mac
    nameservers:
      addresses: ["10.100.0.53"]
    routes:
    - to: 0.0.0.0/0
      via: 169.254.1.1
      on-link: true
      mtu: 1450
`))
}

// TestGenerateNetworkConfig_RoutedIPv6 checks that an IPv6 guest reaches fe80::1 without an
// on-link flag, since a link-local address is on its link, with the MTU on the interface.
func TestGenerateNetworkConfig_RoutedIPv6(t *testing.T) {
	g.RegisterTestingT(t)

	encoded, err := shared.GenerateNetworkConfig(vmWithRoutedInterface("2001:db8::2/64", 1450))
	g.Expect(err).NotTo(g.HaveOccurred())

	eth0 := decodeRawNetworkConfig(t, encoded)["ethernets"].(map[any]any)["eth0"].(map[any]any)
	g.Expect(eth0["addresses"]).To(g.Equal([]any{"2001:db8::2/128"}))
	g.Expect(eth0["routes"]).To(g.Equal([]any{map[any]any{"to": "::/0", "via": "fe80::1"}}))
	g.Expect(eth0["mtu"]).To(g.Equal(1450))
	g.Expect(eth0).NotTo(g.HaveKey("gateway6"))
}

func TestGenerateNetworkConfig_RoutedNeedsAddress(t *testing.T) {
	g.RegisterTestingT(t)

	vm := vmWithRoutedInterface("10.100.1.2/24", 0)
	vm.Spec.NetworkInterfaces[0].StaticAddress = nil

	_, err := shared.GenerateNetworkConfig(vm)
	g.Expect(err).To(g.MatchError(g.ContainSubstring("needs a static address")))
}

func TestGenerateNetworkConfig_BridgeUnchanged(t *testing.T) {
	g.RegisterTestingT(t)

	vm := vmWithRoutedInterface("10.100.1.2/24", 1450)
	vm.Spec.NetworkInterfaces[0].BridgeName, vm.Spec.NetworkInterfaces[0].Network = "br0", ""

	encoded, err := shared.GenerateNetworkConfig(vm)
	g.Expect(err).NotTo(g.HaveOccurred())

	eth0 := decodeRawNetworkConfig(t, encoded)["ethernets"].(map[any]any)["eth0"].(map[any]any)
	g.Expect(eth0["addresses"]).To(g.Equal([]any{"10.100.1.2/24"}))
	g.Expect(eth0["gateway4"]).To(g.Equal("10.100.1.1"))
	g.Expect(eth0).NotTo(g.HaveKey("routes"))
	g.Expect(eth0["match"]).To(g.Equal(map[any]any{"macaddress": "AA:FF:00:00:00:09"}))
}

// TestGenerateNetworkConfig_RoutedAllocated checks the configuration of a guest whose network
// allocated its address: the address of the status, with the DNS servers of the status.
func TestGenerateNetworkConfig_RoutedAllocated(t *testing.T) {
	g.RegisterTestingT(t)

	vm := vmWithRoutedInterface("10.100.1.2/24", 1450)
	vm.Spec.NetworkInterfaces[0].StaticAddress = nil
	status := vm.Status.NetworkInterfaces["eth0"]
	status.Gateway, status.Address, status.Nameservers = "100.64.0.1/16", "100.64.0.9/16", []string{"100.64.0.53"}

	encoded, err := shared.GenerateNetworkConfig(vm)
	g.Expect(err).NotTo(g.HaveOccurred())

	eth0 := decodeRawNetworkConfig(t, encoded)["ethernets"].(map[any]any)["eth0"].(map[any]any)
	g.Expect(eth0["addresses"]).To(g.Equal([]any{"100.64.0.9/16"}))
	g.Expect(eth0["routes"]).To(g.Equal([]any{map[any]any{"to": "0.0.0.0/0", "via": "100.64.0.1"}}))
	g.Expect(eth0["nameservers"]).To(g.Equal(map[any]any{"addresses": []any{"100.64.0.53"}}))
}

// TestGenerateNetworkConfig_RoutedDualStack checks the configuration of a guest that the
// network gave an IPv6 address too: the /128 beside its IPv4 address, and a default route
// through fe80::1.
func TestGenerateNetworkConfig_RoutedDualStack(t *testing.T) {
	g.RegisterTestingT(t)

	vm := vmWithRoutedInterface("10.100.1.2/24", 1450)
	vm.Status.NetworkInterfaces["eth0"].Gateway = "10.100.1.1/24"
	vm.Status.NetworkInterfaces["eth0"].Address6 = "2a01:4f8:ffff:1:ff::1"

	encoded, err := shared.GenerateNetworkConfig(vm)
	g.Expect(err).NotTo(g.HaveOccurred())

	raw, err := base64.StdEncoding.DecodeString(encoded)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(string(raw)).To(g.MatchYAML(`
version: 2
ethernets:
  eth0:
    match:
      macaddress: "02:00:00:00:00:01"
    addresses: ["10.100.1.2/24", "2a01:4f8:ffff:1:ff::1/128"]
    mtu: 1450
    dhcp4: false
    dhcp6: false
    dhcp-identifier: mac
    nameservers:
      addresses: ["10.100.0.53"]
    routes:
    - to: 0.0.0.0/0
      via: 10.100.1.1
    - to: ::/0
      via: fe80::1
`))
}

// TestGenerateNetworkConfig_Bridged checks the configuration of a guest on a bridged link: its
// address with the prefix of the API, a default route through the router of the segment, its
// network's or its address's of the same family, and none otherwise.
func TestGenerateNetworkConfig_Bridged(t *testing.T) {
	for _, tc := range []struct {
		name, address, networkGateway string
		routes                        []any
	}{
		{"the router of the network", "10.2.0.5/24", "10.2.0.1/24",
			[]any{map[any]any{"to": "0.0.0.0/0", "via": "10.2.0.1"}}},
		{"the gateway of the address", "10.100.1.2/24", "",
			[]any{map[any]any{"to": "0.0.0.0/0", "via": "10.100.1.1"}}},
		{"IPv6, which learns its router from the segment", "2001:db8:2::5/64", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g.RegisterTestingT(t)

			vm := vmWithRoutedInterface(tc.address, 1500)
			status := vm.Status.NetworkInterfaces["eth0"]
			status.Bridged = true
			status.Gateway = tc.networkGateway

			encoded, err := shared.GenerateNetworkConfig(vm)
			g.Expect(err).NotTo(g.HaveOccurred())

			eth0 := decodeRawNetworkConfig(t, encoded)["ethernets"].(map[any]any)["eth0"].(map[any]any)
			g.Expect(eth0["addresses"]).To(g.Equal([]any{tc.address}), "the prefix of the API")
			g.Expect(eth0["mtu"]).To(g.Equal(1500))

			if tc.routes == nil {
				g.Expect(eth0).NotTo(g.HaveKey("routes"))
			} else {
				g.Expect(eth0["routes"]).To(g.Equal(tc.routes))
			}
		})
	}
}

// TestGenerateNetworkConfig_Learning checks the configuration of a guest on a bridged link
// without an address, which learns its addresses: DHCP for an IPv4 prefix to learn, router
// advertisements for an IPv6 one.
func TestGenerateNetworkConfig_Learning(t *testing.T) {
	g.RegisterTestingT(t)

	vm := vmWithRoutedInterface("10.2.0.5/24", 1500)
	vm.Spec.NetworkInterfaces[0].StaticAddress = nil
	vm.Spec.NetworkInterfaces[0].LearnPrefixes = []string{"10.2.0.0/24", "2001:db8:2::/64"}
	vm.Status.NetworkInterfaces["eth0"].Bridged = true

	encoded, err := shared.GenerateNetworkConfig(vm)
	g.Expect(err).NotTo(g.HaveOccurred())

	eth0 := decodeRawNetworkConfig(t, encoded)["ethernets"].(map[any]any)["eth0"].(map[any]any)
	g.Expect(eth0).NotTo(g.HaveKey("addresses"))
	g.Expect(eth0["dhcp4"]).To(g.BeTrue())
	g.Expect(eth0["dhcp6"]).To(g.BeFalse())
	g.Expect(eth0["accept-ra"]).To(g.BeTrue())

	vm.Spec.NetworkInterfaces[0].LearnPrefixes = []string{"2001:db8:2::/64"}
	encoded, err = shared.GenerateNetworkConfig(vm)
	g.Expect(err).NotTo(g.HaveOccurred())

	eth0 = decodeRawNetworkConfig(t, encoded)["ethernets"].(map[any]any)["eth0"].(map[any]any)
	g.Expect(eth0["dhcp4"]).To(g.BeFalse(), "no IPv4 prefix to learn")
	g.Expect(eth0["accept-ra"]).To(g.BeTrue())
}
