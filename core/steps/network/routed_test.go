package network_test

import (
	"context"
	"errors"
	"testing"

	"github.com/golang/mock/gomock"
	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/core/ports"
	"github.com/liquidmetal-dev/flintlock/core/steps/network"
	"github.com/liquidmetal-dev/flintlock/infrastructure/mock"
)

func routedInterface() *models.NetworkInterface {
	return &models.NetworkInterface{
		GuestDeviceName: defaultEthDevice,
		Type:            models.IfaceTypeTap,
		BridgeName:      models.RoutedNetworkPrefix + "infra",
		GuestMAC:        defaultMACAddress,
		StaticAddress:   &models.StaticAddress{Address: "10.100.1.2/24"},
	}
}

func TestRoutedAttach(t *testing.T) {
	g.RegisterTestingT(t)

	ctx := context.Background()
	vmid, _ := models.NewVMID(vmName, nsName, vmUID)
	status := &models.NetworkInterfaceStatus{}
	svc := mock.NewMockRoutedNetworkService(gomock.NewController(t))

	step := network.NewRoutedAttach(vmid, routedInterface(), status, svc)

	shouldDo, err := step.ShouldDo(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(shouldDo).To(g.BeTrue(), "an interface without a link")

	// The link is built for the MAC of the spec, so Cloud Hypervisor and cloud-init use it too.
	svc.EXPECT().Attach(ctx, ports.RoutedAttachInput{
		VMID: *vmid, Network: "infra", Address: "10.100.1.2/24", MAC: defaultMACAddress,
	}).Return(&ports.RoutedAttachment{
		HostDeviceName: "flnk00000001", Index: 7, Namespace: "/run/netns/flintlock-testuid",
		TapName: "tap0", MAC: defaultMACAddress, RouteMTU: 1450,
	}, nil)

	_, err = step.Do(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(*status).To(g.Equal(models.NetworkInterfaceStatus{
		HostDeviceName: "flnk00000001", Index: 7, MACAddress: defaultMACAddress,
		Namespace: "/run/netns/flintlock-testuid", TapName: "tap0", RouteMTU: 1450,
	}))

	svc.EXPECT().Exists(ctx, ports.RoutedDetachInput{HostDeviceName: "flnk00000001"}).Return(true, nil)

	shouldDo, err = step.ShouldDo(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(shouldDo).To(g.BeFalse(), "an interface whose link exists")

	svc.EXPECT().Exists(ctx, ports.RoutedDetachInput{HostDeviceName: "flnk00000001"}).Return(false, nil)

	shouldDo, err = step.ShouldDo(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(shouldDo).To(g.BeTrue(), "an interface whose link is gone")
}

// TestRoutedAttachKeepsGeneratedMAC builds the link of an interface without a MAC in its
// spec again, as after a reboot of the host, and checks that it keeps the MAC of the first.
func TestRoutedAttachKeepsGeneratedMAC(t *testing.T) {
	g.RegisterTestingT(t)

	ctx := context.Background()
	vmid, _ := models.NewVMID(vmName, nsName, vmUID)
	iface := routedInterface()
	iface.GuestMAC = ""
	status := &models.NetworkInterfaceStatus{HostDeviceName: "flnk00000001", MACAddress: reverseMACAddress}
	svc := mock.NewMockRoutedNetworkService(gomock.NewController(t))

	svc.EXPECT().Exists(ctx, ports.RoutedDetachInput{HostDeviceName: "flnk00000001"}).Return(false, nil)
	svc.EXPECT().Attach(ctx, ports.RoutedAttachInput{
		VMID: *vmid, Network: "infra", Address: "10.100.1.2/24", MAC: reverseMACAddress,
	}).Return(&ports.RoutedAttachment{HostDeviceName: "flnk00000001", MAC: reverseMACAddress}, nil)

	step := network.NewRoutedAttach(vmid, iface, status, svc)

	shouldDo, err := step.ShouldDo(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(shouldDo).To(g.BeTrue())

	_, err = step.Do(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(status.MACAddress).To(g.Equal(reverseMACAddress))
}

func TestRoutedAttachFails(t *testing.T) {
	g.RegisterTestingT(t)

	ctx := context.Background()
	vmid, _ := models.NewVMID(vmName, nsName, vmUID)
	status := &models.NetworkInterfaceStatus{}
	svc := mock.NewMockRoutedNetworkService(gomock.NewController(t))

	svc.EXPECT().Attach(ctx, gomock.Any()).Return(nil, errors.New("no VRF"))

	_, err := network.NewRoutedAttach(vmid, routedInterface(), status, svc).Do(ctx)
	g.Expect(err).To(g.MatchError(g.ContainSubstring("no VRF")))
	g.Expect(*status).To(g.BeZero())

	bridged := routedInterface()
	bridged.BridgeName = "br0"

	_, err = network.NewRoutedAttach(vmid, bridged, status, svc).Do(ctx)
	g.Expect(err).To(g.MatchError(g.ContainSubstring("not on a routed network")))
}

func TestRoutedDetach(t *testing.T) {
	g.RegisterTestingT(t)

	ctx := context.Background()
	vmid, _ := models.NewVMID(vmName, nsName, vmUID)
	svc := mock.NewMockRoutedNetworkService(gomock.NewController(t))
	status := &models.NetworkInterfaceStatus{HostDeviceName: "flnk00000001", Namespace: "/run/netns/flintlock-testuid"}
	input := ports.RoutedDetachInput{HostDeviceName: "flnk00000001", Namespace: "/run/netns/flintlock-testuid"}

	step := network.NewRoutedDetach(vmid, status, svc)

	svc.EXPECT().Exists(ctx, input).Return(true, nil)

	shouldDo, err := step.ShouldDo(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(shouldDo).To(g.BeTrue())

	svc.EXPECT().Detach(ctx, input).Return(nil)

	_, err = step.Do(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())

	svc.EXPECT().Exists(ctx, input).Return(false, nil)

	shouldDo, err = step.ShouldDo(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(shouldDo).To(g.BeFalse())

	shouldDo, err = network.NewRoutedDetach(vmid, &models.NetworkInterfaceStatus{}, svc).ShouldDo(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(shouldDo).To(g.BeFalse(), "an interface that was never attached")
}
