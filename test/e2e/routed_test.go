//go:build e2e
// +build e2e

package e2e_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"log"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/liquidmetal-dev/flintlock/api/services/microvm/v1alpha1"
	"github.com/liquidmetal-dev/flintlock/api/types"
	"github.com/liquidmetal-dev/flintlock/client/cloudinit"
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
	// routedGateway is the gateway of the guests, in the prefix of their addresses.
	routedGateway = "198.18.0.1"
	// routedHostAddress is the address of the VRF, which the test pings the guest from.
	routedHostAddress = "198.19.255.1"
	routedMarker      = "flintlock-e2e routed"
	// routedShared is a shared address of the static guests, in the prefix of the network,
	// as the endpoint of a control plane would be, and routedPrefix a prefix that they route,
	// as a pod network would be. The guest puts an address of each on its loopback.
	routedShared       = "198.18.255.10"
	routedPrefix       = "198.20.0.0/24"
	routedPrefixMember = "198.20.0.1"
	// linkPinRoot is the default pin root of flintlockd.
	linkPinRoot = "/sys/fs/bpf/flintlock"
)

// TestE2ERoutedNetwork boots a microvm on a routed interface (ADR 1440) with each of the
// providers, in two ways: with the network-config of flintlockd, an ordinary address,
// prefix and gateway, and without it, as a guest that configures itself with DHCP, which the
// link answers. flintlockd builds the netkit link of the interface in a network namespace
// of the microvm and starts the VMM in it. The guest answers a ping from the VRF of the
// network, which it can only do with its default route, and the delete removes the link, its
// route and the namespace. A Firecracker guest reads its cloud-init data from MMDS through
// the routed interface.
func TestE2ERoutedNetwork(t *testing.T) {
	RegisterTestingT(t)

	if environmentLeftRunning {
		t.Skip("a previous test left its environment running, use -run to run this test on its own")
	}

	environmentLeftRunning = params.SkipTeardown || params.SkipDelete

	mountBPFFS(t)

	log.Printf("TEST STEP: making VRF %s with address %s", routedVRF, routedHostAddress)
	run(t, "ip", "link", "add", routedVRF, "type", "vrf", "table", routedVRFTable)
	defer func() { _ = exec.Command("ip", "link", "del", routedVRF).Run() }()
	run(t, "ip", "link", "set", routedVRF, "up")
	run(t, "ip", "addr", "add", routedHostAddress+"/32", "dev", routedVRF)

	r := u.NewRunner(params, "--routed-network",
		fmt.Sprintf("%s=%s,mtu=%s,gateway=%s/16", routedNetwork, routedVRF, routedRouteMTU, routedGateway))
	defer func() {
		log.Println("TEST STEP: cleaning up running processes")
		r.Teardown()
	}()
	log.Println("TEST STEP: performing setup, starting flintlockd server with a routed network")
	flintlockClient := r.Setup()

	log.Println("TEST STEP: verifying that ServerInfo lists the routed network")
	info, err := flintlockClient.ServerInfo(context.Background(), &emptypb.Empty{})
	Expect(err).NotTo(HaveOccurred())
	Expect(info.GetNetworks()).To(HaveLen(1))
	Expect(info.GetNetworks()[0].GetName()).To(Equal(routedNetwork))
	Expect(info.GetNetworks()[0].GetMode()).To(Equal(v1alpha1.HostNetwork_ROUTED))
	Expect(info.GetNetworks()[0].GetGateway()).To(Equal(routedGateway + "/16"))

	for _, provider := range params.Providers {
		for _, dhcp := range []bool{false, true} {
			name := provider.Name + "/static"
			if dhcp {
				name = provider.Name + "/dhcp"
			}

			t.Run(name, func(t *testing.T) {
				RegisterTestingT(t)
				flintlockClient = runRoutedNetwork(t, &r, flintlockClient, provider, dhcp)
			})
		}
	}
}

// runRoutedNetwork runs the test with a provider, with the network-config of flintlockd or,
// with dhcp, without it. It restarts flintlockd, and returns the client of the new one.
func runRoutedNetwork(
	t *testing.T, r *u.Runner, flintlockClient v1alpha1.MicroVMClient, provider u.Provider, dhcp bool,
) v1alpha1.MicroVMClient {
	t.Helper()

	const statePath = "/var/lib/flintlock/vm/%s/%s/%s"

	mvmID, mvmNS := "mvm-routed-"+provider.Name, "ns-routed"
	if dhcp {
		mvmID += "-dhcp"
	}

	commands := []string{routedStateCommand()}
	if !dhcp {
		commands = append([]string{fmt.Sprintf("ip addr add %s/32 dev lo && ip addr add %s/32 dev lo",
			routedShared, routedPrefixMember)}, commands...)
	}

	spec, err := u.NewMicroVMSpec(provider, mvmID, mvmNS, commands...)
	Expect(err).NotTo(HaveOccurred())

	// Without the network-config of flintlockd, the caller's own asks for DHCP on the
	// interface, by its MAC. The fallback of cloud-init is not used: it takes the first
	// interface with a carrier, which on the kernel of the Cloud Hypervisor tests is the
	// dummy0 that the kernel makes, not the interface of the microvm.
	spec.Kernel.AddNetworkConfig = !dhcp
	if dhcp {
		spec.Metadata[cloudinit.NetworkConfigDataKey] = base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(
			"version: 2\nethernets:\n  primary:\n    match:\n      macaddress: %q\n    dhcp4: true\n",
			strings.ToLower(*spec.Interfaces[0].GuestMac))))
	}

	iface := spec.Interfaces[0]
	iface.DeviceId = "eth0"
	iface.Network = pointy(routedNetwork)

	if !dhcp {
		iface.Group = pointy("e2e")
		iface.SharedAddresses = []string{routedShared}
		iface.RoutedPrefixes = []string{routedPrefix}
	}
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

	log.Println("TEST STEP: verifying the default route and the MTU of the guest")
	Expect(line).To(ContainSubstring("route=default_via_" + routedGateway + "_"))
	Expect(line).NotTo(ContainSubstring("onlink"))
	Expect(line).To(ContainSubstring("mtu=" + routedRouteMTU + " "))

	if dhcp {
		Expect(line).To(ContainSubstring("proto_dhcp"), "the guest configured itself with DHCP")
	}

	if provider.ReadsMetadataService {
		log.Println("TEST STEP: verifying that each try to read the vendor-data from MMDS succeeded")
		tries, ok, err := u.VendorDataTries(stateDir, provider)
		Expect(err).NotTo(HaveOccurred())
		Expect(ok).To(BeNumerically(">=", 1), "the guest has not read its vendor-data")
		Expect(tries).To(Equal(ok), "the guest tried to read its vendor-data %d times, %d succeeded", tries, ok)
	}

	log.Printf("TEST STEP: pinging the guest at %s from VRF %s", guestIP, routedVRF)
	Eventually(func() error { return ping(guestIP) }, "60s", "2s").Should(Succeed())

	if !dhcp {
		// The network routes the routed prefix to the guest. The route of a shared address
		// belongs to whoever moves it, such as a routing agent, which the test stands in for.
		log.Printf("TEST STEP: pinging %s of the routed prefix and the shared address %s", routedPrefixMember, routedShared)
		Expect(output(t, "ip", "route", "show", "vrf", routedVRF)).To(ContainSubstring(routedPrefix + " dev " + primary))
		Eventually(func() error { return ping(routedPrefixMember) }, "30s", "2s").Should(Succeed())

		run(t, "ip", "route", "add", routedShared+"/32", "dev", primary, "vrf", routedVRF)
		Eventually(func() error { return ping(routedShared) }, "30s", "2s").Should(Succeed(),
			"the guest answers from its shared address")
		run(t, "ip", "route", "del", routedShared+"/32", "vrf", routedVRF)
	}

	pins := filepath.Join(linkPinRoot, uid)
	Expect(pins).To(BeADirectory(), "the pins of the link")

	primaryIndex := strings.TrimSpace(output(t, "cat", "/sys/class/net/"+primary+"/ifindex"))

	// The programs of the link are pinned, so they keep enforcing its policy while flintlockd
	// is stopped, and the new flintlockd adopts the link instead of building it again.
	r.StopFlintlockd()

	log.Printf("TEST STEP: pinging the guest while flintlockd is stopped")
	Expect(ping(guestIP)).To(Succeed(), "the link of the guest while flintlockd is stopped")
	Expect(u.PidRunning(vmmPid)).To(BeTrue())

	flintlockClient = r.StartFlintlockd()

	log.Printf("TEST STEP: waiting for flintlockd to adopt the link %s", primary)
	Eventually(r.FlintlockdOutput, "120s", "2s").Should(ContainSubstring("adopted the pinned routed link " + primary))
	Expect(strings.TrimSpace(output(t, "cat", "/sys/class/net/"+primary+"/ifindex"))).
		To(Equal(primaryIndex), "the primary is the one built before the restart")
	Expect(ping(guestIP)).To(Succeed(), "the link of the guest after the restart")
	Expect(u.PidRunning(vmmPid)).To(BeTrue())

	// flintlockd removes the state directory when the microvm is deleted.
	saveArtefacts(t, stateDir)

	if params.SkipDelete {
		log.Println("TEST STEP: skipping delete")

		return flintlockClient
	}

	log.Println("TEST STEP: deleting the MicroVM")
	Expect(u.DeleteMVM(flintlockClient, uid)).To(Succeed())

	Eventually(func(g Gomega) error {
		g.Expect(stateDir).NotTo(BeAnExistingFile())
		g.Expect(u.PidRunning(vmmPid)).To(BeFalse())
		g.Expect(exec.Command("ip", "link", "show", primary).Run()).To(HaveOccurred(), "the primary is gone")
		g.Expect(namespace).NotTo(BeAnExistingFile())
		g.Expect(pins).NotTo(BeAnExistingFile())

		return nil
	}, "120s").Should(Succeed())

	Expect(output(t, "ip", "route", "show", "vrf", routedVRF)).NotTo(ContainSubstring(guestIP))

	return flintlockClient
}

func ping(address string) error {
	return exec.Command("ping", "-c", "1", "-W", "2", "-I", routedVRF, address).Run()
}

// mountBPFFS mounts a bpffs at /sys/fs/bpf for the pins of flintlockd, unless one is there,
// as in a container whose /sys has none.
func mountBPFFS(t *testing.T) {
	t.Helper()

	var stat syscall.Statfs_t
	Expect(syscall.Statfs("/sys/fs/bpf", &stat)).To(Succeed())

	const bpfFSMagic = 0xcafe4a11
	if stat.Type == bpfFSMagic {
		return
	}

	log.Println("TEST STEP: mounting a bpffs at /sys/fs/bpf")
	Expect(syscall.Mount("bpf", "/sys/fs/bpf", "bpf", 0, "")).To(Succeed())
	t.Cleanup(func() { _ = syscall.Unmount("/sys/fs/bpf", syscall.MNT_DETACH) })
}

// routedStateCommand writes the default route of the guest, the MTU of its device, and the
// versions of cloud-init and netplan to the console, with the spaces of each as underscores.
func routedStateCommand() string {
	return fmt.Sprintf(`echo "%s route=$(ip -o route show default | tr ' ' '_')`+
		` mtu=$(cat /sys/class/net/$(ip -o route show default | awk '{print $5}')/mtu)`+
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
