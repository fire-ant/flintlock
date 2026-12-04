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

// TestMicroVMCreateOrUpdatePlan_routedRejected checks that a microvm on a routed network
// fails before anything is attached when the provider or the host cannot run it.
func TestMicroVMCreateOrUpdatePlan_routedRejected(t *testing.T) {
	cases := map[string]struct {
		caps    models.Capabilities
		service bool
		twice   bool
		err     string
	}{
		"provider without the capability": {service: true, err: "does not support routed networks"},
		"host without routed networks": {
			caps: models.Capabilities{models.RoutedNetworkCapability}, err: "no routed networks are configured",
		},
		"two routed interfaces": {
			caps: models.Capabilities{models.RoutedNetworkCapability}, service: true, twice: true,
			err: "one routed interface",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			RegisterTestingT(t)

			mockCtrl := gomock.NewController(t)
			mList, mockedPorts := fakePorts(mockCtrl)

			if tc.service {
				// The mock fails the test if the plan calls it.
				mockedPorts.RoutedNetworkService = mock.NewMockRoutedNetworkService(mockCtrl)
			}

			ctx := portsctx.WithPorts(context.Background(), mockedPorts)

			mList.MicroVMService.EXPECT().State(gomock.Any(), gomock.Any()).Return(ports.MicroVMStatePending, nil).AnyTimes()
			mList.MicroVMService.EXPECT().Capabilities().Return(tc.caps).AnyTimes()
			mList.ImageService.EXPECT().PullAndMount(gomock.Any(), gomock.Any()).
				Return([]models.Mount{{Type: models.MountTypeHostPath}}, nil).AnyTimes()

			vm := routedTestSpec()
			if tc.twice {
				second := vm.Spec.NetworkInterfaces[0]
				second.GuestDeviceName = "eth1"
				vm.Spec.NetworkInterfaces = append(vm.Spec.NetworkInterfaces, second)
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
		HostDeviceName: "flnk00000001", Namespace: "/run/netns/flintlock-vm",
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
