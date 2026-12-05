//go:build e2e
// +build e2e

package e2e_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/api/services/microvm/v1alpha1"
	"github.com/liquidmetal-dev/flintlock/api/types"
	"github.com/liquidmetal-dev/flintlock/client/cloudinit"
	u "github.com/liquidmetal-dev/flintlock/test/e2e/utils"
)

const (
	// bridgedBridge is the bridge of the bridged network of the test, whose router is the
	// host, at bridgedRouter.
	bridgedBridge  = "br-e2e-seg"
	bridgedNetwork = "seg"
	bridgedRouter  = "10.3.0.1"
	bridgedGuest   = "10.3.0.5"
	// bridgedDHCPGuest is the address of the guest that configures itself, which the DHCP
	// server of the segment gives it.
	bridgedDHCPGuest = "10.3.0.6"
	// bridgedStranger is an address that the guest gives itself, which its link does not know.
	bridgedStranger = "10.3.0.77"
	bridgedMarker   = "flintlock-e2e bridged"
	// bridgedPrefix6 is the IPv6 prefix of the segment, which the host advertises for SLAAC
	// from bridgedRouter6, and bridgedLearn the prefixes that a guest that learns its
	// addresses may learn (ADR 1438).
	bridgedPrefix6 = "2001:db8:3::/64"
	bridgedRouter6 = "2001:db8:3::1"
)

// The variants of the bridged test: a guest with the network-config of flintlockd and a static
// address, one that configures its static address from the DHCP server of the segment, and one
// without an address that learns its addresses from DHCP and SLAAC.
const (
	bridgedStatic = "static"
	bridgedDHCP   = "dhcp"
	bridgedLearns = "learn"
)

// TestE2EBridgedNetwork boots a microvm on a bridged network with each of the providers: its
// link is a port of a bridge whose router is the host, and the guest has the neighbours of the
// segment. The guest gets its address with the prefix of the segment and the router as its
// default route, the host pings it on the segment, an address that the guest gives itself
// reaches nobody and the host never learns it, the link keeps working while flintlockd is
// stopped and the next one adopts it, and the delete removes it. A Firecracker guest reads its
// cloud-init data from MMDS through the segment.
func TestE2EBridgedNetwork(t *testing.T) {
	RegisterTestingT(t)

	if environmentLeftRunning {
		t.Skip("a previous test left its environment running, use -run to run this test on its own")
	}

	environmentLeftRunning = params.SkipTeardown || params.SkipDelete

	mountBPFFS(t)

	log.Printf("TEST STEP: making bridge %s with the router %s", bridgedBridge, bridgedRouter)
	run(t, "ip", "link", "add", bridgedBridge, "type", "bridge")
	defer func() { _ = exec.Command("ip", "link", "del", bridgedBridge).Run() }()
	run(t, "ip", "link", "set", bridgedBridge, "up")
	run(t, "ip", "addr", "add", bridgedRouter+"/24", "dev", bridgedBridge)
	run(t, "ip", "addr", "add", bridgedRouter6+"/64", "dev", bridgedBridge, "nodad")

	r := u.NewRunner(params, "--bridged-network",
		fmt.Sprintf("%s=%s,gateway=%s/24", bridgedNetwork, bridgedBridge, bridgedRouter))
	defer func() {
		log.Println("TEST STEP: cleaning up running processes")
		r.Teardown()
	}()
	log.Println("TEST STEP: performing setup, starting flintlockd server with a bridged network")
	flintlockClient := r.Setup()

	log.Printf("TEST STEP: serving DHCP on %s, which gives %s", bridgedBridge, bridgedDHCPGuest)
	defer serveDHCP(t, bridgedBridge, bridgedDHCPGuest)()

	for _, provider := range params.Providers {
		for _, variant := range []string{bridgedStatic, bridgedDHCP, bridgedLearns} {
			t.Run(provider.Name+"/"+variant, func(t *testing.T) {
				RegisterTestingT(t)
				flintlockClient = runBridgedNetwork(t, &r, flintlockClient, provider, variant)
			})
		}
	}
}

// runBridgedNetwork runs a variant of the test with a provider.
func runBridgedNetwork(
	t *testing.T, r *u.Runner, flintlockClient v1alpha1.MicroVMClient, provider u.Provider, variant string,
) v1alpha1.MicroVMClient {
	t.Helper()

	const statePath = "/var/lib/flintlock/vm/%s/%s/%s"

	mvmID, mvmNS := "mvm-bridged-"+provider.Name+"-"+variant, "ns-bridged"
	guestIP := bridgedGuest
	dhcp, learns := variant == bridgedDHCP, variant == bridgedLearns

	if dhcp || learns {
		guestIP = bridgedDHCPGuest
	}

	commands := []string{bridgedStateCommand()}
	if !learns {
		// A guest that learns would learn the address that it gives itself.
		commands = append(commands, bridgedStrangerCommand())
	}

	spec, err := u.NewMicroVMSpec(provider, mvmID, mvmNS, commands...)
	Expect(err).NotTo(HaveOccurred())

	// The guest that configures itself asks for DHCP on its interface, by its MAC; the
	// server must give it the address of its spec.
	spec.Kernel.AddNetworkConfig = !dhcp
	if dhcp {
		spec.Metadata[cloudinit.NetworkConfigDataKey] = base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(
			"version: 2\nethernets:\n  primary:\n    match:\n      macaddress: %q\n    dhcp4: true\n",
			strings.ToLower(*spec.Interfaces[0].GuestMac))))
	}

	iface := spec.Interfaces[0]
	iface.DeviceId = "eth0"
	iface.Network = pointy(bridgedNetwork)
	iface.Address = &types.StaticAddress{Address: guestIP + "/24"}

	// The guest that learns has no address of its own: flintlockd gives it DHCP and router
	// advertisements, and the host advertises the IPv6 prefix of the segment.
	var guestIP6 string

	if learns {
		iface.Address = nil
		iface.LearnPrefixes = []string{"10.3.0.0/24", bridgedPrefix6}
		guestIP6 = slaacAddress(bridgedPrefix6, *iface.GuestMac)

		log.Printf("TEST STEP: advertising %s on %s", bridgedPrefix6, bridgedBridge)
		defer advertisePrefix(t, bridgedBridge, bridgedPrefix6)()
	}

	spec.Interfaces = []*types.NetworkInterface{iface}

	log.Printf("TEST STEP: creating MicroVM with %s on bridged network %s", guestIP, bridgedNetwork)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	created, err := flintlockClient.CreateMicroVM(ctx, &v1alpha1.CreateMicroVMRequest{Microvm: spec})
	Expect(err).NotTo(HaveOccurred())

	uid := *created.Microvm.Spec.Uid
	stateDir := fmt.Sprintf(statePath, mvmNS, mvmID, uid)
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

	expectCapabilities(vmmPid, u.FlintlockdCapsEnv, "the VMM of "+provider.Name)

	log.Printf("TEST STEP: verifying that %s is a port of %s, with no route", primary, bridgedBridge)
	Expect(output(t, "ip", "-d", "link", "show", primary)).To(And(ContainSubstring("netkit"),
		ContainSubstring("master "+bridgedBridge)))
	Expect(output(t, "ip", "route", "show", "table", "all")).NotTo(ContainSubstring("dev " + primary))

	waitForBoot(provider, stateDir, mvmID, mvmNS, vmmPid, bootTimeout)

	var line string

	Eventually(func() error {
		line, err = u.ConsoleLine(stateDir, provider, bridgedMarker+" route=")

		return err
	}, "60s", "2s").Should(Succeed())
	log.Printf("TEST INFO: the guest reports %s", line)
	Expect(line).To(ContainSubstring("route=default_via_"+bridgedRouter+"_"), "the router of the segment")
	Expect(line).To(MatchRegexp(`addr=`+strings.ReplaceAll(guestIP, ".", `\.`)+`/24\b`), "the prefix of the segment")

	if dhcp || learns {
		Expect(line).To(ContainSubstring("proto_dhcp"), "the guest configured itself from the DHCP server of the segment")
	}

	if provider.ReadsMetadataService {
		log.Println("TEST STEP: verifying that each try to read the vendor-data from MMDS succeeded")
		tries, ok, err := u.VendorDataTries(stateDir, provider)
		Expect(err).NotTo(HaveOccurred())
		Expect(ok).To(BeNumerically(">=", 1), "the guest has not read its vendor-data")
		Expect(tries).To(Equal(ok), "the guest tried to read its vendor-data %d times, %d succeeded", tries, ok)
	}

	log.Printf("TEST STEP: pinging the guest at %s on the segment", guestIP)
	Eventually(func() error { return pingSegment(guestIP) }, "60s", "2s").Should(Succeed())

	stateCtx, stateCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer stateCancel()

	if learns {
		log.Printf("TEST STEP: pinging the guest at %s, which it took with SLAAC", guestIP6)
		Eventually(func() error { return pingSegment(guestIP6) }, "60s", "2s").Should(Succeed())

		state, err := flintlockClient.GetNetworkState(stateCtx, &v1alpha1.GetNetworkStateRequest{Uid: uid})
		Expect(err).NotTo(HaveOccurred())
		log.Printf("TEST INFO: the guest learned %v", state.Interfaces[0].LearnedAddresses)
		Expect(state.Interfaces[0].LearnedAddresses).To(ContainElements(guestIP, guestIP6))
		Eventually(r.FlintlockdOutput, "30s", "2s").Should(ContainSubstring("the guest learned the address " + guestIP))

		return finishBridged(t, r, flintlockClient, uid, stateDir, primary, guestIP, guestIP6)
	}

	log.Printf("TEST STEP: verifying that %s, which the guest gave itself, reached nobody", bridgedStranger)
	Eventually(func() error {
		_, err := u.ConsoleLine(stateDir, provider, bridgedMarker+" stranger")

		return err
	}, "60s", "2s").Should(Succeed())
	Expect(output(t, "ip", "neigh", "show", bridgedStranger)).NotTo(ContainSubstring("lladdr"),
		"the host learned the address that the guest gave itself")

	state, err := flintlockClient.GetNetworkState(stateCtx, &v1alpha1.GetNetworkStateRequest{Uid: uid})
	Expect(err).NotTo(HaveOccurred())
	counters := state.Interfaces[0].Counters
	log.Printf("TEST INFO: the link counts %v", counters)
	Expect(counters["out_drop_source"] + counters["out_drop_neighbour"]).To(BeNumerically(">", 0))
	Expect(counters["out_pass_neighbour"]).To(BeNumerically(">", 0), "the ARP of the guest")

	return finishBridged(t, r, flintlockClient, uid, stateDir, primary, guestIP)
}

// finishBridged checks that the guest answers at its addresses while flintlockd is stopped and
// after the next one adopts its link, which keeps what the guest learned, and deletes it.
func finishBridged(
	t *testing.T, r *u.Runner, flintlockClient v1alpha1.MicroVMClient, uid, stateDir, primary string,
	addresses ...string,
) v1alpha1.MicroVMClient {
	t.Helper()

	pins := filepath.Join(linkPinRoot, uid)
	Expect(pins).To(BeADirectory(), "the pins of the link")

	r.StopFlintlockd()

	log.Println("TEST STEP: pinging the guest while flintlockd is stopped")

	for _, address := range addresses {
		Expect(pingSegment(address)).To(Succeed(), "%s while flintlockd is stopped", address)
	}

	flintlockClient = r.StartFlintlockd()

	log.Printf("TEST STEP: waiting for flintlockd to adopt the link %s", primary)
	Eventually(r.FlintlockdOutput, "120s", "2s").Should(ContainSubstring("adopted the pinned bridged link " + primary))

	for _, address := range addresses {
		Expect(pingSegment(address)).To(Succeed(), "%s after the restart", address)
	}

	saveArtefacts(t, stateDir)

	if params.SkipDelete {
		log.Println("TEST STEP: skipping delete")

		return flintlockClient
	}

	log.Println("TEST STEP: deleting the MicroVM")
	Expect(u.DeleteMVM(flintlockClient, uid)).To(Succeed())

	Eventually(func(g Gomega) error {
		g.Expect(stateDir).NotTo(BeAnExistingFile())
		g.Expect(exec.Command("ip", "link", "show", primary).Run()).To(HaveOccurred(), "the primary is gone")
		g.Expect(pins).NotTo(BeAnExistingFile())

		return nil
	}, "120s").Should(Succeed())

	return flintlockClient
}

// serveDHCP serves DHCP on the bridge device: it offers and acknowledges address to every
// client, with the prefix and the router of the segment, as the server of a lab network
// would. It returns a function that stops it.
func serveDHCP(t *testing.T, device, address string) func() {
	t.Helper()

	listen := net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
		var sockErr error

		err := conn.Control(func(fd uintptr) {
			if sockErr = unix.BindToDevice(int(fd), device); sockErr == nil {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1)
			}
		})
		if err != nil {
			return err
		}

		return sockErr
	}}

	conn, err := listen.ListenPacket(context.Background(), "udp4", ":67")
	Expect(err).NotTo(HaveOccurred())

	offered := net.ParseIP(address).To4()
	router := net.ParseIP(bridgedRouter).To4()

	go func() {
		buf := make([]byte, 1500)

		for {
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}

			reply := dhcpReply(buf[:n], offered, router)
			if reply == nil {
				continue
			}

			_, _ = conn.WriteTo(reply, &net.UDPAddr{IP: net.IPv4bcast, Port: 68})
		}
	}()

	return func() { _ = conn.Close() }
}

// dhcpReply answers a DHCP discover with an offer and a request with an acknowledgement of
// offered, or returns nil for another message.
func dhcpReply(request, offered, router net.IP) []byte {
	const optionsAt = 240

	if len(request) < optionsAt || request[0] != 1 {
		return nil
	}

	var kind byte

	for i := optionsAt; i+1 < len(request) && request[i] != 255; {
		if request[i] == 0 {
			i++

			continue
		}

		if request[i] == 53 && i+2 < len(request) {
			kind = request[i+2]
		}

		i += 2 + int(request[i+1])
	}

	answer := map[byte]byte{1: 2, 3: 5}[kind] // discover: offer, request: ack
	if answer == 0 {
		return nil
	}

	reply := make([]byte, optionsAt)
	reply[0], reply[1], reply[2] = 2, 1, 6
	copy(reply[4:8], request[4:8])     // xid
	copy(reply[10:12], request[10:12]) // flags
	copy(reply[16:20], offered)        // yiaddr
	copy(reply[20:24], router)         // siaddr
	copy(reply[28:44], request[28:44]) // chaddr
	copy(reply[236:240], []byte{99, 130, 83, 99})

	reply = append(reply, 53, 1, answer, 54, 4)
	reply = append(reply, router...)
	reply = append(reply, 51, 4, 0, 0, 0x0e, 0x10, 1, 4, 255, 255, 255, 0, 3, 4)
	reply = append(reply, router...)

	return append(reply, 255)
}

// slaacAddress is the address that a guest with mac takes in prefix with SLAAC, by EUI-64.
func slaacAddress(prefix, mac string) string {
	hw, err := net.ParseMAC(mac)
	Expect(err).NotTo(HaveOccurred())

	addr := netip.MustParsePrefix(prefix).Addr().As16()
	copy(addr[8:], []byte{hw[0] ^ 0x02, hw[1], hw[2], 0xff, 0xfe, hw[3], hw[4], hw[5]})

	return netip.AddrFrom16(addr).String()
}

// advertisePrefix sends router advertisements of prefix for SLAAC on device every second, as
// the router of a segment would, without offering itself as the default router. It returns
// a function that stops it.
func advertisePrefix(t *testing.T, device, prefix string) func() {
	t.Helper()

	iface, err := net.InterfaceByName(device)
	Expect(err).NotTo(HaveOccurred())

	conn, err := net.ListenPacket("ip6:ipv6-icmp", "::")
	Expect(err).NotTo(HaveOccurred())

	packets := ipv6.NewPacketConn(conn)
	Expect(packets.SetMulticastHopLimit(255)).To(Succeed())
	Expect(packets.SetMulticastInterface(iface)).To(Succeed())

	advertised := netip.MustParsePrefix(prefix)
	addr := advertised.Addr().As16()

	// Type, code, checksum (the kernel's), hop limit, flags, router lifetime 0, reachable and
	// retransmit times; then a prefix information option, on-link and autonomous.
	message := []byte{134, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	message = append(message, 3, 4, byte(advertised.Bits()), 0xc0, 0, 0, 0x0e, 0x10, 0, 0, 0x0e, 0x10, 0, 0, 0, 0)
	message = append(message, addr[:]...)

	allNodes := &net.IPAddr{IP: net.ParseIP("ff02::1"), Zone: device}
	stop := make(chan struct{})

	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()

		for {
			_, _ = packets.WriteTo(message, nil, allNodes)

			select {
			case <-stop:
				return
			case <-ticker.C:
			}
		}
	}()

	return func() {
		close(stop)
		_ = conn.Close()
	}
}

func pingSegment(address string) error {
	return exec.Command("ping", "-c", "1", "-W", "2", address).Run()
}

// bridgedStateCommand writes the default route and the address of the guest to the console,
// with the spaces of the route as underscores.
func bridgedStateCommand() string {
	return fmt.Sprintf(`dev=$(ip -o route show default | awk '{print $5}');`+
		` echo "%s route=$(ip -o route show default | tr ' ' '_')`+
		` addr=$(ip -o -4 addr show dev $dev | awk '{print $4}' | head -1) " > /dev/console`, bridgedMarker)
}

// bridgedStrangerCommand gives the guest an address that its link does not know, pings the
// router from it, and takes it away again.
func bridgedStrangerCommand() string {
	return fmt.Sprintf(`dev=$(ip -o route show default | awk '{print $5}');`+
		` ip neigh flush dev $dev; ip addr add %[1]s/24 dev $dev;`+
		` ping -c 3 -W 1 -I %[1]s %[2]s >/dev/null 2>&1;`+
		` ip addr del %[1]s/24 dev $dev; echo "%[3]s stranger" > /dev/console`,
		bridgedStranger, bridgedRouter, bridgedMarker)
}
