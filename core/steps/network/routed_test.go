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
		Network:         "infra",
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

	step := network.NewRoutedAttach(vmid, routedInterface(), status, false, svc)

	shouldDo, err := step.ShouldDo(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(shouldDo).To(g.BeTrue(), "an interface without a link")

	// The link is built for the MAC of the spec, so Cloud Hypervisor and cloud-init use it too.
	svc.EXPECT().Attach(ctx, ports.RoutedAttachInput{
		VMID: *vmid, Network: "infra", Address: "10.100.1.2/24", MAC: defaultMACAddress,
	}).Return(&ports.RoutedAttachment{
		HostDeviceName: "flnk00000001", Index: 7, Namespace: "/run/netns/flintlock-testuid",
		TapName: "tap0", MAC: defaultMACAddress, RouteMTU: 1450, Gateway: "10.100.1.1/24", Masquerade: true,
	}, nil)

	_, err = step.Do(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(*status).To(g.Equal(models.NetworkInterfaceStatus{
		HostDeviceName: "flnk00000001", Index: 7, MACAddress: defaultMACAddress,
		Namespace: "/run/netns/flintlock-testuid", TapName: "tap0", RouteMTU: 1450, Gateway: "10.100.1.1/24",
		Masquerade: true,
	}))

	svc.EXPECT().Holds(ctx, "flnk00000001").Return(true)

	shouldDo, err = step.ShouldDo(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(shouldDo).To(g.BeFalse(), "an interface whose link the service holds")

	// After a restart of flintlockd, the service holds no link until Attach adopts it.
	svc.EXPECT().Holds(ctx, "flnk00000001").Return(false)

	shouldDo, err = step.ShouldDo(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(shouldDo).To(g.BeTrue(), "an interface whose link the service does not hold")
}

// TestRoutedAttachKeepsGeneratedMAC builds the link of an interface without a MAC in its
// spec again, as after a reboot of the host, and checks that it keeps the MAC, gateway and MTU
// of the first, and passes on that the guest configures itself.
func TestRoutedAttachKeepsGeneratedMAC(t *testing.T) {
	g.RegisterTestingT(t)

	ctx := context.Background()
	vmid, _ := models.NewVMID(vmName, nsName, vmUID)
	iface := routedInterface()
	iface.GuestMAC = ""
	status := &models.NetworkInterfaceStatus{
		HostDeviceName: "flnk00000001", MACAddress: reverseMACAddress, Gateway: "10.100.0.1/16", RouteMTU: 9000,
		Masquerade: true,
	}
	svc := mock.NewMockRoutedNetworkService(gomock.NewController(t))

	svc.EXPECT().Holds(ctx, "flnk00000001").Return(false)
	svc.EXPECT().Attach(ctx, ports.RoutedAttachInput{
		VMID: *vmid, Network: "infra", Address: "10.100.1.2/24", MAC: reverseMACAddress,
		Recorded: true, Gateway: "10.100.0.1/16", MTU: 9000, Masquerade: true, CallerNetworkConfig: true,
	}).Return(&ports.RoutedAttachment{
		HostDeviceName: "flnk00000001", MAC: reverseMACAddress, Gateway: "10.100.0.1/16", RouteMTU: 9000,
		Masquerade: true,
	}, nil)

	step := network.NewRoutedAttach(vmid, iface, status, true, svc)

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

	_, err := network.NewRoutedAttach(vmid, routedInterface(), status, false, svc).Do(ctx)
	g.Expect(err).To(g.MatchError(g.ContainSubstring("no VRF")))
	g.Expect(*status).To(g.BeZero())

	bridged := routedInterface()
	bridged.BridgeName, bridged.Network = "br0", ""

	_, err = network.NewRoutedAttach(vmid, bridged, status, false, svc).Do(ctx)
	g.Expect(err).To(g.MatchError(g.ContainSubstring("not on a routed network")))
}

func TestRoutedDetach(t *testing.T) {
	g.RegisterTestingT(t)

	ctx := context.Background()
	vmid, _ := models.NewVMID(vmName, nsName, vmUID)
	svc := mock.NewMockRoutedNetworkService(gomock.NewController(t))
	status := &models.NetworkInterfaceStatus{HostDeviceName: "flnk00000001", Namespace: "/run/netns/flintlock-testuid"}
	input := ports.RoutedDetachInput{
		VMID: *vmid, HostDeviceName: "flnk00000001", Namespace: "/run/netns/flintlock-testuid",
	}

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

// TestRoutedAttachKeepsTheAllocatedAddress attaches an interface without an address again:
// it asks for the address that its network allocated first.
func TestRoutedAttachKeepsTheAllocatedAddress(t *testing.T) {
	g.RegisterTestingT(t)

	ctx := context.Background()
	vmid, _ := models.NewVMID(vmName, nsName, vmUID)
	iface := routedInterface()
	iface.StaticAddress = nil
	status := &models.NetworkInterfaceStatus{HostDeviceName: "flnk00000001", MACAddress: reverseMACAddress, Address: "100.64.0.9/16"}
	svc := mock.NewMockRoutedNetworkService(gomock.NewController(t))

	svc.EXPECT().Attach(ctx, ports.RoutedAttachInput{
		VMID: *vmid, Network: "infra", Address: "100.64.0.9/16", MAC: defaultMACAddress, Recorded: true,
	}).Return(&ports.RoutedAttachment{HostDeviceName: "flnk00000001", MAC: defaultMACAddress, Address: "100.64.0.9/16"}, nil)

	_, err := network.NewRoutedAttach(vmid, iface, status, false, svc).Do(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(status.Address).To(g.Equal("100.64.0.9/16"))
}

// TestRoutedAttachPassesSources passes the shared addresses and routed prefixes of the spec
// to the service.
func TestRoutedAttachPassesSources(t *testing.T) {
	g.RegisterTestingT(t)

	ctx := context.Background()
	vmid, _ := models.NewVMID(vmName, nsName, vmUID)
	iface := routedInterface()
	iface.Group, iface.SharedAddresses, iface.RoutedPrefixes = "cp", []string{"10.100.1.100"}, []string{"10.244.1.0/24"}
	svc := mock.NewMockRoutedNetworkService(gomock.NewController(t))

	svc.EXPECT().Attach(ctx, ports.RoutedAttachInput{
		VMID: *vmid, Network: "infra", Address: "10.100.1.2/24", MAC: defaultMACAddress,
		Shared: []string{"10.100.1.100"}, Routed: []string{"10.244.1.0/24"},
	}).Return(&ports.RoutedAttachment{HostDeviceName: "flnk00000001", MAC: defaultMACAddress}, nil)

	_, err := network.NewRoutedAttach(vmid, iface, &models.NetworkInterfaceStatus{}, false, svc).Do(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
}

// TestRoutedPolicy puts the policy of the spec in place when the link has another, records
// it, and does nothing when the link has it or is not attached yet.
func TestRoutedPolicy(t *testing.T) {
	g.RegisterTestingT(t)

	ctx := context.Background()
	vmid, _ := models.NewVMID(vmName, nsName, vmUID)
	iface := routedInterface()
	iface.Egress = &models.EgressPolicy{Mode: models.EgressNone}
	svc := mock.NewMockRoutedNetworkService(gomock.NewController(t))

	unattached := network.NewRoutedPolicy(vmid, iface, &models.NetworkInterfaceStatus{}, svc)
	shouldDo, err := unattached.ShouldDo(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(shouldDo).To(g.BeFalse(), "the attach puts the policy in place")

	status := &models.NetworkInterfaceStatus{HostDeviceName: "flnk00000001", Egress: "internet"}
	step := network.NewRoutedPolicy(vmid, iface, status, svc)

	shouldDo, err = step.ShouldDo(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(shouldDo).To(g.BeTrue())

	svc.EXPECT().UpdateEgress(ctx, ports.RoutedPolicyInput{
		VMID: *vmid, Network: "infra", HostDeviceName: "flnk00000001", Policy: iface.Egress,
	}).Return("none", nil)

	_, err = step.Do(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(status.Egress).To(g.Equal("none"))
	g.Expect(status.Policy).To(g.Equal(iface.Egress))
	g.Expect(status.Policy).NotTo(g.BeIdenticalTo(iface.Egress), "a copy")

	shouldDo, err = step.ShouldDo(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(shouldDo).To(g.BeFalse(), "the link has the policy of the spec")

	// Back to the policy of the network.
	iface.Egress = nil
	svc.EXPECT().UpdateEgress(ctx, ports.RoutedPolicyInput{
		VMID: *vmid, Network: "infra", HostDeviceName: "flnk00000001",
	}).Return("internet", nil)

	_, err = step.Do(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(status.Policy).To(g.BeNil())
	g.Expect(status.Egress).To(g.Equal("internet"))
}

// TestRoutedAttachRecordsDualStack records the IPv6 address and replies-only of a guest, and
// passes them back for a link built again.
func TestRoutedAttachRecordsDualStack(t *testing.T) {
	g.RegisterTestingT(t)

	ctx := context.Background()
	vmid, _ := models.NewVMID(vmName, nsName, vmUID)
	status := &models.NetworkInterfaceStatus{}
	svc := mock.NewMockRoutedNetworkService(gomock.NewController(t))

	svc.EXPECT().Attach(ctx, gomock.Any()).Return(&ports.RoutedAttachment{
		HostDeviceName: "flnk00000001", MAC: defaultMACAddress, Address6: "2a01:4f8:ffff:1:ff::1", RepliesOnly: true,
	}, nil)

	_, err := network.NewRoutedAttach(vmid, routedInterface(), status, false, svc).Do(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(status.Address6).To(g.Equal("2a01:4f8:ffff:1:ff::1"))
	g.Expect(status.RepliesOnly).To(g.BeTrue())

	svc.EXPECT().Holds(ctx, "flnk00000001").Return(false)
	svc.EXPECT().Attach(ctx, gomock.Any()).DoAndReturn(
		func(_ context.Context, input ports.RoutedAttachInput) (*ports.RoutedAttachment, error) {
			g.Expect(input.Recorded).To(g.BeTrue())
			g.Expect(input.Address6).To(g.Equal("2a01:4f8:ffff:1:ff::1"))
			g.Expect(input.RepliesOnly).To(g.BeTrue())

			return &ports.RoutedAttachment{HostDeviceName: "flnk00000001", MAC: defaultMACAddress}, nil
		})

	again := network.NewRoutedAttach(vmid, routedInterface(), status, false, svc)
	shouldDo, err := again.ShouldDo(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(shouldDo).To(g.BeTrue())

	_, err = again.Do(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
}

// TestRoutedPolicyRateLimit puts the rate limit of the spec in place when the link has
// another, and leaves the egress policy that the link has.
func TestRoutedPolicyRateLimit(t *testing.T) {
	g.RegisterTestingT(t)

	ctx := context.Background()
	vmid, _ := models.NewVMID(vmName, nsName, vmUID)
	iface := routedInterface()
	iface.RateLimit = &models.RateLimit{IngressBitsPerSecond: 16 << 20}
	svc := mock.NewMockRoutedNetworkService(gomock.NewController(t))
	status := &models.NetworkInterfaceStatus{HostDeviceName: "flnk00000001"}
	step := network.NewRoutedPolicy(vmid, iface, status, svc)

	shouldDo, err := step.ShouldDo(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(shouldDo).To(g.BeTrue())

	svc.EXPECT().UpdateLimits(ctx, ports.RoutedLimitsInput{
		VMID: *vmid, HostDeviceName: "flnk00000001", RateLimit: iface.RateLimit,
	}).Return(nil)

	_, err = step.Do(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(status.RateLimit).To(g.Equal(iface.RateLimit))

	shouldDo, err = step.ShouldDo(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(shouldDo).To(g.BeFalse())
}

// TestRoutedAttachForwardsPorts asks for the port forwards of the spec.
func TestRoutedAttachForwardsPorts(t *testing.T) {
	g.RegisterTestingT(t)

	ctx := context.Background()
	vmid, _ := models.NewVMID(vmName, nsName, vmUID)
	iface := routedInterface()
	iface.PortForwards = []models.PortForward{{Protocol: models.ProtocolTCP, Port: 30080, GuestPort: 8000}}
	svc := mock.NewMockRoutedNetworkService(gomock.NewController(t))

	svc.EXPECT().Attach(ctx, ports.RoutedAttachInput{
		VMID: *vmid, Network: "infra", Address: "10.100.1.2/24", MAC: defaultMACAddress, PortForwards: iface.PortForwards,
	}).Return(&ports.RoutedAttachment{HostDeviceName: "flnk00000001", MAC: defaultMACAddress}, nil)

	_, err := network.NewRoutedAttach(vmid, iface, &models.NetworkInterfaceStatus{}, false, svc).Do(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
}

// TestRoutedAttachRecordsABridgedLink records that the link is a port of a bridge, which the
// network configuration of the guest follows.
func TestRoutedAttachRecordsABridgedLink(t *testing.T) {
	g.RegisterTestingT(t)

	ctx := context.Background()
	vmid, _ := models.NewVMID(vmName, nsName, vmUID)
	status := &models.NetworkInterfaceStatus{}
	svc := mock.NewMockRoutedNetworkService(gomock.NewController(t))

	svc.EXPECT().Attach(ctx, gomock.Any()).Return(&ports.RoutedAttachment{
		HostDeviceName: "flnk00000001", MAC: defaultMACAddress, Gateway: "10.2.0.1/24", Bridged: true,
	}, nil)

	_, err := network.NewRoutedAttach(vmid, routedInterface(), status, false, svc).Do(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(status.Bridged).To(g.BeTrue())
	g.Expect(status.Gateway).To(g.Equal("10.2.0.1/24"))
}

// TestRoutedAttachLearnPrefixes asks for the prefixes to learn of the spec.
func TestRoutedAttachLearnPrefixes(t *testing.T) {
	g.RegisterTestingT(t)

	ctx := context.Background()
	vmid, _ := models.NewVMID(vmName, nsName, vmUID)
	iface := routedInterface()
	iface.LearnPrefixes = []string{"10.2.0.0/24"}
	svc := mock.NewMockRoutedNetworkService(gomock.NewController(t))

	svc.EXPECT().Attach(ctx, ports.RoutedAttachInput{
		VMID: *vmid, Network: "infra", Address: "10.100.1.2/24", MAC: defaultMACAddress, LearnPrefixes: iface.LearnPrefixes,
	}).Return(&ports.RoutedAttachment{HostDeviceName: "flnk00000001", MAC: defaultMACAddress}, nil)

	_, err := network.NewRoutedAttach(vmid, iface, &models.NetworkInterfaceStatus{}, false, svc).Do(ctx)
	g.Expect(err).NotTo(g.HaveOccurred())
}
