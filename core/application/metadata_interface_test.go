package application

import (
	"testing"

	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/core/models"
)

func TestAddMetadataInterface(t *testing.T) {
	g.RegisterTestingT(t)

	data := models.NetworkInterface{GuestDeviceName: "eth1", Type: models.IfaceTypeTap}
	vm := &models.MicroVM{Spec: models.MicroVMSpec{NetworkInterfaces: []models.NetworkInterface{data}}}

	(&app{}).addMetadataInterface(vm)

	g.Expect(vm.Spec.NetworkInterfaces).To(g.HaveLen(2))
	g.Expect(vm.Spec.NetworkInterfaces[0].GuestDeviceName).To(g.Equal(MetadataInterfaceName))
	g.Expect(vm.Spec.NetworkInterfaces[0].AllowMetadataRequests).To(g.BeTrue())
}

// TestAddMetadataInterface_Routed checks that a microvm on a routed interface gets no
// metadata interface, which it cannot have next to the routed one, and that the routed
// interface takes the requests to the metadata service instead.
func TestAddMetadataInterface_Routed(t *testing.T) {
	g.RegisterTestingT(t)

	routed := models.NetworkInterface{
		GuestDeviceName: "eth1", Type: models.IfaceTypeTap, BridgeName: models.RoutedNetworkPrefix + "infra",
	}
	vm := &models.MicroVM{Spec: models.MicroVMSpec{NetworkInterfaces: []models.NetworkInterface{routed}}}

	(&app{}).addMetadataInterface(vm)

	g.Expect(vm.Spec.NetworkInterfaces).To(g.HaveLen(1))
	g.Expect(vm.Spec.NetworkInterfaces[0].GuestDeviceName).To(g.Equal("eth1"))
	g.Expect(vm.Spec.NetworkInterfaces[0].AllowMetadataRequests).To(g.BeTrue())
}
