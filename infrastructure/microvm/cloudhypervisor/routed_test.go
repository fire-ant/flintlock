package cloudhypervisor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	g "github.com/onsi/gomega"
	"github.com/sirupsen/logrus"

	"github.com/liquidmetal-dev/flintlock/core/models"
)

func routedIface(name string) models.NetworkInterface {
	return models.NetworkInterface{
		GuestDeviceName: name,
		Type:            models.IfaceTypeTap,
		BridgeName:      models.RoutedNetworkPrefix + "infra",
		GuestMAC:        "AA:FF:00:00:00:01",
	}
}

func routedStatus(namespace string) *models.NetworkInterfaceStatus {
	return &models.NetworkInterfaceStatus{
		HostDeviceName: "flnk00000001",
		MACAddress:     "02:00:00:00:00:09",
		Namespace:      namespace,
		TapName:        "tap0",
	}
}

func TestBuildArgs_RoutedUsesTheTapAndMACOfTheLink(t *testing.T) {
	g.RegisterTestingT(t)

	p, _, state := newTestProvider(t)

	vm := vmForArgs(t, false)
	vm.Spec.NetworkInterfaces = []models.NetworkInterface{routedIface("eth0")}
	vm.Status.NetworkInterfaces = models.NetworkInterfaceStatuses{"eth0": routedStatus("/run/netns/flintlock-vm")}

	args, err := p.buildArgs(vm, state, nil)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(strings.Join(args, " ")).To(g.ContainSubstring("--net tap=tap0,mac=02:00:00:00:00:09"))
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
			name:      "routed interfaces in one namespace",
			ifaces:    []models.NetworkInterface{routedIface("eth0"), routedIface("eth1")},
			statuses:  models.NetworkInterfaceStatuses{"eth0": routedStatus("/run/netns/a"), "eth1": routedStatus("/run/netns/a")},
			namespace: "/run/netns/a",
		},
		{
			name:     "routed interfaces in two namespaces",
			ifaces:   []models.NetworkInterface{routedIface("eth0"), routedIface("eth1")},
			statuses: models.NetworkInterfaceStatuses{"eth0": routedStatus("/run/netns/a"), "eth1": routedStatus("/run/netns/b")},
			err:      "is in /run/netns/b, not /run/netns/a",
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

			namespace, err := routedNamespace(vm)
			if tc.err != "" {
				g.Expect(err).To(g.MatchError(errRoutedNamespace))
				g.Expect(err).To(g.MatchError(g.ContainSubstring(tc.err)))

				return
			}

			g.Expect(err).NotTo(g.HaveOccurred())
			g.Expect(namespace).To(g.Equal(tc.namespace))
		})
	}
}

// TestStartCloudHypervisorInRoutedNamespace starts a stand-in for Cloud Hypervisor for a
// microvm on a routed interface, attached and detached, and checks that it runs in the
// network namespace of the interface.
func TestStartCloudHypervisorInRoutedNamespace(t *testing.T) {
	g.RegisterTestingT(t)

	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}

	holder := exec.Command("sleep", "60")
	holder.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}

	if err := holder.Start(); err != nil {
		t.Skipf("making a network namespace: %v", err)
	}

	t.Cleanup(func() {
		_ = holder.Process.Kill()
		_, _ = holder.Process.Wait()
	})

	namespace := filepath.Join("/proc", fmt.Sprint(holder.Process.Pid), "ns/net")
	want, err := os.Readlink(namespace)
	g.Expect(err).NotTo(g.HaveOccurred())

	bin := filepath.Join(t.TempDir(), "cloud-hypervisor")
	g.Expect(os.WriteFile(bin, []byte("#!/bin/sh\nexec sleep 60\n"), 0o700)).To(g.Succeed()) //nolint:gosec // a test script

	for _, detached := range []bool{false, true} {
		t.Run(fmt.Sprintf("detached=%t", detached), func(t *testing.T) {
			g.RegisterTestingT(t)

			p, _, state := newTestProvider(t)
			p.config.CloudHypervisorBin = bin
			g.Expect(p.ensureState(state)).To(g.Succeed())

			vm := vmForArgs(t, false)
			vm.Spec.NetworkInterfaces = []models.NetworkInterface{routedIface("eth0")}
			vm.Status.NetworkInterfaces = models.NetworkInterfaceStatuses{"eth0": routedStatus(namespace)}

			proc, err := p.startCloudHypervisor(context.Background(), vm, state, detached, logrus.NewEntry(logrus.New()))
			g.Expect(err).NotTo(g.HaveOccurred())

			t.Cleanup(func() { _ = proc.Kill() })

			got, err := os.Readlink(filepath.Join("/proc", fmt.Sprint(proc.Pid), "ns/net"))
			g.Expect(err).NotTo(g.HaveOccurred())
			g.Expect(got).To(g.Equal(want))
		})
	}
}
