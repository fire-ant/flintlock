package shared_test

import (
	"testing"

	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/infrastructure/microvm/shared"
)

func routedIface(name string) models.NetworkInterface {
	return models.NetworkInterface{
		GuestDeviceName: name,
		Type:            models.IfaceTypeTap,
		BridgeName:      models.RoutedNetworkPrefix + "infra",
	}
}

func routedStatus(namespace string) *models.NetworkInterfaceStatus {
	return &models.NetworkInterfaceStatus{HostDeviceName: "flnk00000000001", Namespace: namespace, TapName: "tap0"}
}

func TestRoutedNamespace(t *testing.T) {
	bridged := models.NetworkInterface{GuestDeviceName: "eth1", Type: models.IfaceTypeTap, BridgeName: "br0"}

	cases := []struct {
		name      string
		ifaces    []models.NetworkInterface
		statuses  models.NetworkInterfaceStatuses
		namespace string
		err       string
	}{
		{
			name:     "no routed interface",
			ifaces:   []models.NetworkInterface{bridged},
			statuses: models.NetworkInterfaceStatuses{"eth1": {HostDeviceName: "fltap0"}},
		},
		{
			name:      "one routed interface",
			ifaces:    []models.NetworkInterface{routedIface("eth0")},
			statuses:  models.NetworkInterfaceStatuses{"eth0": routedStatus("/run/netns/a")},
			namespace: "/run/netns/a",
		},
		{
			name:     "two routed interfaces",
			ifaces:   []models.NetworkInterface{routedIface("eth0"), routedIface("eth1")},
			statuses: models.NetworkInterfaceStatuses{"eth0": routedStatus("/run/netns/a"), "eth1": routedStatus("/run/netns/a")},
			err:      "it has 2 routed interfaces",
		},
		{
			name:     "routed and bridged interfaces",
			ifaces:   []models.NetworkInterface{routedIface("eth0"), bridged},
			statuses: models.NetworkInterfaceStatuses{"eth0": routedStatus("/run/netns/a"), "eth1": {HostDeviceName: "fltap0"}},
			err:      "interfaces that are not routed",
		},
		{
			name:     "routed interface without a namespace",
			ifaces:   []models.NetworkInterface{routedIface("eth0")},
			statuses: models.NetworkInterfaceStatuses{"eth0": routedStatus("")},
			err:      "has no network namespace",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g.RegisterTestingT(t)

			vm := &models.MicroVM{
				Spec:   models.MicroVMSpec{NetworkInterfaces: tc.ifaces},
				Status: models.MicroVMStatus{NetworkInterfaces: tc.statuses},
			}

			namespace, err := shared.RoutedNamespace(vm)
			if tc.err != "" {
				g.Expect(err).To(g.MatchError(shared.ErrRoutedNamespace))
				g.Expect(err).To(g.MatchError(g.ContainSubstring(tc.err)))

				return
			}

			g.Expect(err).NotTo(g.HaveOccurred())
			g.Expect(namespace).To(g.Equal(tc.namespace))
		})
	}
}
