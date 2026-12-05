package plans_test

import (
	"context"
	"testing"

	"github.com/golang/mock/gomock"
	. "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/core/plans"
	"github.com/liquidmetal-dev/flintlock/core/ports"
	portsctx "github.com/liquidmetal-dev/flintlock/core/ports/context"
	"github.com/liquidmetal-dev/flintlock/infrastructure/mock"
)

func routedTestSpec() *models.MicroVM {
	vm := createTestSpec("vmid", "namespace")
	vm.Spec.NetworkInterfaces = []models.NetworkInterface{{
		GuestDeviceName: "eth0",
		Type:            models.IfaceTypeTap,
		BridgeName:      models.RoutedNetworkPrefix + "infra",
		StaticAddress:   &models.StaticAddress{Address: "10.100.1.2/24"},
	}}
	vm.Spec.Kernel.AddNetworkConfig = true
	vm.Status.NetworkInterfaces = models.NetworkInterfaceStatuses{}

	return vm
}

func TestMicroVMCreateOrUpdatePlan_routed(t *testing.T) {
	RegisterTestingT(t)

	mockCtrl := gomock.NewController(t)
	mList, mockedPorts := fakePorts(mockCtrl)
	routedSvc := mock.NewMockRoutedNetworkService(mockCtrl)
	mockedPorts.RoutedNetworkService = routedSvc
	ctx := portsctx.WithPorts(context.Background(), mockedPorts)

	mList.MicroVMService.EXPECT().State(gomock.Any(), gomock.Any()).Return(ports.MicroVMStatePending, nil).AnyTimes()
	mList.MicroVMService.EXPECT().Capabilities().Return(models.Capabilities{models.RoutedNetworkCapability}).AnyTimes()
	mList.ImageService.EXPECT().PullAndMount(gomock.Any(), gomock.Any()).
		Return([]models.Mount{{Type: models.MountTypeHostPath}}, nil).AnyTimes()

	plan := plans.MicroVMCreateOrUpdatePlan(&plans.CreateOrUpdatePlanInput{
		VM: routedTestSpec(), StateDirectory: "/tmp/path/to/vm", SocketDirectory: "/tmp/run",
	})

	steps, err := plan.Create(ctx)
	Expect(err).NotTo(HaveOccurred())
	Expect(stepNames(steps)).To(ContainElement("network_routed_attach"))
	Expect(stepNames(steps)).NotTo(ContainElement("network_iface_create"))
}

// TestMicroVMCreateOrUpdatePlan_routedWithoutNetworkConfig checks that a guest without the
// network-config of flintlockd is attached: it configures itself with DHCP, which the routed
// service checks the network for.
func TestMicroVMCreateOrUpdatePlan_routedWithoutNetworkConfig(t *testing.T) {
	RegisterTestingT(t)

	mockCtrl := gomock.NewController(t)
	mList, mockedPorts := fakePorts(mockCtrl)
	mockedPorts.RoutedNetworkService = mock.NewMockRoutedNetworkService(mockCtrl)
	ctx := portsctx.WithPorts(context.Background(), mockedPorts)

	mList.MicroVMService.EXPECT().State(gomock.Any(), gomock.Any()).Return(ports.MicroVMStatePending, nil).AnyTimes()
	mList.MicroVMService.EXPECT().Capabilities().Return(models.Capabilities{models.RoutedNetworkCapability}).AnyTimes()
	mList.ImageService.EXPECT().PullAndMount(gomock.Any(), gomock.Any()).
		Return([]models.Mount{{Type: models.MountTypeHostPath}}, nil).AnyTimes()

	vm := routedTestSpec()
	vm.Spec.Kernel.AddNetworkConfig = false

	plan := plans.MicroVMCreateOrUpdatePlan(&plans.CreateOrUpdatePlanInput{
		VM: vm, StateDirectory: "/tmp/path/to/vm", SocketDirectory: "/tmp/run",
	})

	steps, err := plan.Create(ctx)
	Expect(err).NotTo(HaveOccurred())
	Expect(stepNames(steps)).To(ContainElement("network_routed_attach"))
}

// TestMicroVMCreateOrUpdatePlan_routedRejected checks that a microvm on a routed network
// fails before anything is attached when the provider or the host cannot run it.
func TestMicroVMCreateOrUpdatePlan_routedRejected(t *testing.T) {
	routedCaps := models.Capabilities{models.RoutedNetworkCapability}
	bridged := models.NetworkInterface{GuestDeviceName: "eth1", Type: models.IfaceTypeTap, BridgeName: "br0"}

	cases := map[string]struct {
		caps    models.Capabilities
		service bool
		change  func(vm *models.MicroVM)
		err     string
	}{
		"provider without the capability": {service: true, err: "does not support routed networks"},
		"no routed network service":       {caps: routedCaps, err: "routed network service is not available"},
		"two routed interfaces": {
			caps: routedCaps, service: true, err: "can have no other interface",
			change: func(vm *models.MicroVM) {
				second := vm.Spec.NetworkInterfaces[0]
				second.GuestDeviceName = "eth1"
				vm.Spec.NetworkInterfaces = append(vm.Spec.NetworkInterfaces, second)
			},
		},
		"routed and bridged interfaces": {
			caps: routedCaps, service: true, err: "can have no other interface",
			change: func(vm *models.MicroVM) {
				vm.Spec.NetworkInterfaces = append(vm.Spec.NetworkInterfaces, bridged)
			},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			RegisterTestingT(t)

			mockCtrl := gomock.NewController(t)
			mList, mockedPorts := fakePorts(mockCtrl)

			if tc.service {
				// The mocks fail the test if the plan attaches anything.
				mockedPorts.RoutedNetworkService = mock.NewMockRoutedNetworkService(mockCtrl)
			}

			ctx := portsctx.WithPorts(context.Background(), mockedPorts)

			mList.MicroVMService.EXPECT().State(gomock.Any(), gomock.Any()).Return(ports.MicroVMStatePending, nil).AnyTimes()
			mList.MicroVMService.EXPECT().Capabilities().Return(tc.caps).AnyTimes()
			mList.ImageService.EXPECT().PullAndMount(gomock.Any(), gomock.Any()).
				Return([]models.Mount{{Type: models.MountTypeHostPath}}, nil).AnyTimes()

			vm := routedTestSpec()
			if tc.change != nil {
				tc.change(vm)
			}

			plan := plans.MicroVMCreateOrUpdatePlan(&plans.CreateOrUpdatePlanInput{
				VM: vm, StateDirectory: "/tmp/path/to/vm", SocketDirectory: "/tmp/run",
			})

			_, err := plan.Create(ctx)
			Expect(err).To(MatchError(ContainSubstring(tc.err)))
		})
	}
}

func TestMicroVMDeletePlan_routed(t *testing.T) {
	RegisterTestingT(t)

	mockCtrl := gomock.NewController(t)
	mList, mockedPorts := fakePorts(mockCtrl)
	routedSvc := mock.NewMockRoutedNetworkService(mockCtrl)
	mockedPorts.RoutedNetworkService = routedSvc
	ctx := portsctx.WithPorts(context.Background(), mockedPorts)

	vm := routedTestSpec()
	vm.Spec.DeletedAt = 2
	vm.Status.NetworkInterfaces["eth0"] = &models.NetworkInterfaceStatus{
		HostDeviceName: "flnk00000001", Namespace: "/run/netns/flintlock-vm",
	}

	mList.MicroVMService.EXPECT().State(gomock.Any(), gomock.Any()).Return(ports.MicroVMStateRunning, nil).AnyTimes()
	mList.MicroVMService.EXPECT().Capabilities().Return(models.Capabilities{models.RoutedNetworkCapability}).AnyTimes()
	mList.MicroVMRepository.EXPECT().Exists(gomock.Any(), gomock.Any()).Return(true, nil).AnyTimes()
	routedSvc.EXPECT().Exists(gomock.Any(), ports.RoutedDetachInput{
		VMID: vm.ID, HostDeviceName: "flnk00000001", Namespace: "/run/netns/flintlock-vm",
	}).Return(true, nil)

	plan := plans.MicroVMDeletePlan(&plans.DeletePlanInput{
		VM: vm, StateDirectory: "/tmp/path/to/vm", SocketDirectory: "/tmp/run",
	})

	steps, err := plan.Create(ctx)
	Expect(err).NotTo(HaveOccurred())

	names := stepNames(steps)
	Expect(names).To(ContainElement("network_routed_detach"))
	Expect(names).NotTo(ContainElement("network_iface_delete"))

	// The microVM stops before its link goes.
	Expect(names[0]).To(Equal("microvm_delete"))
}
