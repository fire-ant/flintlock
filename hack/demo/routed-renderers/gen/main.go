// Command gen writes the cloud-init network-config that flintlockd gives the guest of a
// routed interface, with a gateway in the prefix of the guest (gateway) or with the
// link-local gateway (link-local), for the renderer matrix of hack/demo/routed-renderers.
package main

import (
	"encoding/base64"
	"fmt"
	"os"

	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/infrastructure/microvm/shared"
)

func main() {
	if len(os.Args) != 2 || (os.Args[1] != "gateway" && os.Args[1] != "link-local") {
		fmt.Fprintln(os.Stderr, "usage: gen gateway|link-local")
		os.Exit(2)
	}

	status := &models.NetworkInterfaceStatus{
		HostDeviceName: "flnk00000000001", MACAddress: "02:00:00:00:00:09",
		Namespace: "/run/netns/flintlock-vm", TapName: "tap0", RouteMTU: 1450,
	}
	if os.Args[1] == "gateway" {
		status.Gateway = "10.100.1.1/24"
	}

	vm := &models.MicroVM{
		Spec: models.MicroVMSpec{NetworkInterfaces: []models.NetworkInterface{{
			GuestDeviceName: "eth0",
			Type:            models.IfaceTypeTap,
			BridgeName:      models.RoutedNetworkPrefix + "infra",
			StaticAddress: &models.StaticAddress{
				Address: "10.100.1.2/24", Nameservers: []string{"10.100.0.53"},
			},
		}}},
		Status: models.MicroVMStatus{NetworkInterfaces: models.NetworkInterfaceStatuses{"eth0": status}},
	}

	encoded, err := shared.GenerateNetworkConfig(vm)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	config, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	_, _ = os.Stdout.Write(config)
}
