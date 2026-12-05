//go:build e2e
// +build e2e

package e2e_test

import (
	"context"
	"fmt"
	"log"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/api/services/microvm/v1alpha1"
	"github.com/liquidmetal-dev/flintlock/api/types"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
	u "github.com/liquidmetal-dev/flintlock/test/e2e/utils"
)

const (
	// routedVRF is the VRF of the routed network of the test, which the test makes in the
	// network namespace that flintlockd runs in.
	routedVRF      = "vrf-e2e"
	routedVRFTable = "1000"
	routedNetwork  = "e2e"
	routedRouteMTU = "1400"
	// routedHostAddress is the address of the VRF, which the test pings the guest from.
	routedHostAddress = "198.19.255.1"
	routedMarker      = "flintlock-e2e routed"
)

// TestE2ERoutedNetwork boots a microvm on a routed interface (ADR 1440) with each of the
// providers: flintlockd builds the netkit link of the interface in a network namespace of
// the microvm, starts the VMM in it, and gives the guest its address and default route in
// the network-config of cloud-init. The guest answers a ping from the VRF of the network,
// which it can only do with that route, and the delete removes the link, its route and the
// namespace. A Firecracker guest reads its cloud-init data from MMDS through the routed
// interface.
func TestE2ERoutedNetwork(t *testing.T) {
	RegisterTestingT(t)

	if environmentLeftRunning {
		t.Skip("a previous test left its environment running, use -run to run this test on its own")
	}

	environmentLeftRunning = params.SkipTeardown || params.SkipDelete

	log.Printf("TEST STEP: making VRF %s with address %s", routedVRF, routedHostAddress)
	run(t, "ip", "link", "add", routedVRF, "type", "vrf", "table", routedVRFTable)
	defer func() { _ = exec.Command("ip", "link", "del", routedVRF).Run() }()
	run(t, "ip", "link", "set", routedVRF, "up")
	run(t, "ip", "addr", "add", routedHostAddress+"/32", "dev", routedVRF)

	r := u.NewRunner(params, "--routed-network",
		fmt.Sprintf("%s=%s,mtu=%s", routedNetwork, routedVRF, routedRouteMTU))
	defer func() {
		log.Println("TEST STEP: cleaning up running processes")
		r.Teardown()
	}()
	log.Println("TEST STEP: performing setup, starting flintlockd server with a routed network")
	flintlockClient := r.Setup()

	for _, provider := range params.Providers {
		t.Run(provider.Name, func(t *testing.T) {
			RegisterTestingT(t)
			runRoutedNetwork(t, flintlockClient, provider)
		})
	}
}

func runRoutedNetwork(t *testing.T, flintlockClient v1alpha1.MicroVMClient, provider u.Provider) {
	t.Helper()

	const statePath = "/var/lib/flintlock/vm/%s/%s/%s"

	mvmID, mvmNS := "mvm-routed-"+provider.Name, "ns-routed"

	spec, err := u.NewMicroVMSpec(provider, mvmID, mvmNS, routedStateCommand())
	Expect(err).NotTo(HaveOccurred())

	iface := spec.Interfaces[0]
	iface.DeviceId = "eth0"
	iface.Overrides = &types.NetworkOverrides{BridgeName: pointy("network:" + routedNetwork)}
	spec.Interfaces = []*types.NetworkInterface{iface}
	guestIP, _, _ := strings.Cut(iface.Address.Address, "/")

	log.Printf("TEST STEP: creating MicroVM with %s on routed network %s", guestIP, routedNetwork)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	created, err := flintlockClient.CreateMicroVM(ctx, &v1alpha1.CreateMicroVMRequest{Microvm: spec})
	Expect(err).NotTo(HaveOccurred())

	uid := *created.Microvm.Spec.Uid
	stateDir := fmt.Sprintf(statePath, mvmNS, mvmID, uid)
	namespace := "/run/netns/flintlock-" + uid
	defer cleanupOnFailure(t, flintlockClient, provider, stateDir, mvmNS, uid)

	var (
		vmmPid  int
		primary string
	)

	Eventually(func(g Gomega) error {
		pid, err := u.VerifyVMM(stateDir, provider)
		g.Expect(err).NotTo(HaveOccurred())

		vmmPid = pid

		res := u.GetMVM(flintlockClient, uid)
		g.Expect(res.Microvm.Status.State).To(Equal(types.MicroVMStatus_CREATED))

		primary = res.Microvm.Status.NetworkInterfaces["eth0"].GetHostDeviceName()

		return nil
	}, "120s").Should(Succeed())

	log.Printf("TEST STEP: verifying that %s is the netkit primary of the link, in VRF %s", primary, routedVRF)
	Expect(primary).To(HavePrefix("flnk"))
	Expect(output(t, "ip", "-d", "link", "show", primary)).To(And(ContainSubstring("netkit"),
		ContainSubstring("master "+routedVRF)))
	Expect(output(t, "ip", "route", "show", "vrf", routedVRF)).
		To(ContainSubstring(fmt.Sprintf("%s dev %s proto %d", guestIP, primary, chaindrive.RouteProtocol)))

	log.Printf("TEST STEP: verifying that %s runs in the network namespace of the microvm", provider.Name)
	Expect(netnsOf(t, filepath.Join("/proc", fmt.Sprint(vmmPid), "ns/net"))).To(Equal(netnsOf(t, namespace)))
	Expect(netnsOf(t, filepath.Join("/proc", fmt.Sprint(vmmPid), "ns/net"))).NotTo(Equal(netnsOf(t, "/proc/self/ns/net")))

	waitForBoot(provider, stateDir, mvmID, mvmNS, vmmPid, bootTimeout)

	line, err := u.ConsoleLine(stateDir, provider, routedMarker)
	Expect(err).NotTo(HaveOccurred())
	log.Printf("TEST INFO: the guest reports %s", line)

	log.Println("TEST STEP: verifying the default route of the guest")
	Expect(line).To(ContainSubstring("via_169.254.1.1"))
	Expect(line).To(ContainSubstring("onlink"))
	Expect(line).To(ContainSubstring("mtu_" + routedRouteMTU))

	if provider.ReadsMetadataService {
		log.Println("TEST STEP: verifying that each try to read the vendor-data from MMDS succeeded")
		tries, ok, err := u.VendorDataTries(stateDir, provider)
		Expect(err).NotTo(HaveOccurred())
		Expect(ok).To(BeNumerically(">=", 1), "the guest has not read its vendor-data")
		Expect(tries).To(Equal(ok), "the guest tried to read its vendor-data %d times, %d succeeded", tries, ok)
	}

	log.Printf("TEST STEP: pinging the guest at %s from VRF %s", guestIP, routedVRF)
	Eventually(func() error {
		return exec.Command("ping", "-c", "1", "-W", "2", "-I", routedVRF, guestIP).Run()
	}, "60s", "2s").Should(Succeed())

	// flintlockd removes the state directory when the microvm is deleted.
	saveArtefacts(t, stateDir)

	if params.SkipDelete {
		log.Println("TEST STEP: skipping delete")
		return
	}

	log.Println("TEST STEP: deleting the MicroVM")
	Expect(u.DeleteMVM(flintlockClient, uid)).To(Succeed())

	Eventually(func(g Gomega) error {
		g.Expect(stateDir).NotTo(BeAnExistingFile())
		g.Expect(u.PidRunning(vmmPid)).To(BeFalse())
		g.Expect(exec.Command("ip", "link", "show", primary).Run()).To(HaveOccurred(), "the primary is gone")
		g.Expect(namespace).NotTo(BeAnExistingFile())

		return nil
	}, "120s").Should(Succeed())

	Expect(output(t, "ip", "route", "show", "vrf", routedVRF)).NotTo(ContainSubstring(guestIP))
}

// routedStateCommand writes the default route of the guest and the versions of cloud-init
// and netplan to the console, with the spaces of each as underscores.
func routedStateCommand() string {
	return fmt.Sprintf(`echo "%s route=$(ip -o route show default | tr ' ' '_')`+
		` cloud-init=$(cloud-init --version 2>&1 | tr ' ' '_')`+
		` netplan=$(dpkg-query -W -f '${Version}' netplan.io 2>/dev/null)" > /dev/console`, routedMarker)
}

func run(t *testing.T, name string, args ...string) {
	t.Helper()

	out, err := exec.Command(name, args...).CombinedOutput()
	Expect(err).NotTo(HaveOccurred(), "%s %s: %s", name, strings.Join(args, " "), out)
}

func output(t *testing.T, name string, args ...string) string {
	t.Helper()

	out, err := exec.Command(name, args...).CombinedOutput()
	Expect(err).NotTo(HaveOccurred(), "%s %s: %s", name, strings.Join(args, " "), out)

	return string(out)
}

// netnsOf returns the inode of the network namespace at path, which is a link in /proc or a
// bind mount of the namespace.
func netnsOf(t *testing.T, path string) uint64 {
	t.Helper()

	var stat syscall.Stat_t
	Expect(syscall.Stat(path, &stat)).To(Succeed(), "stat %s", path)

	return stat.Ino
}

func pointy(s string) *string {
	return &s
}
