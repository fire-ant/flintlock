package chaindrive_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	g "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// The integration tests build real links and run a real guest network stack
// behind each. Each test runs in a child process in a new network namespace,
// which stands for the host, so that it changes nothing on the machine. A
// guest is a network namespace with a tap, whose frames a relay copies to
// and from the tap of the link, as a VMM would. The tests need root, netkit
// and VRF support, and skip otherwise.

const childEnv = "CHAINDRIVE_TEST_CHILD"

const (
	serviceIPv4 = "10.1.255.1"
	serviceIPv6 = "2001:db8:ff::1"
	refused     = 1500 * time.Millisecond
)

// inOwnNetns reruns the test in a child process in a new network namespace,
// and reports true in the child. The link and the tests use goroutines that
// can run on any thread, so the whole process must be in the namespace. The
// child has a mount namespace of its own as well, for the bpffs that links
// are pinned in.
func inOwnNetns(t *testing.T) bool {
	t.Helper()

	if os.Getenv(childEnv) == "1" {
		g.NewWithT(t).Expect(unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")).To(g.Succeed())

		return true
	}

	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}

	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), childEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET | syscall.CLONE_NEWNS}

	output, err := cmd.CombinedOutput()
	if errors.Is(err, syscall.EPERM) {
		t.Skipf("creating a network namespace: %v", err)
	}

	t.Logf("child output:\n%s", output)

	if strings.Contains(string(output), "--- SKIP") {
		t.Skip("the child skipped")
	}

	if err != nil {
		t.Fatalf("the child failed: %v", err)
	}

	return false
}

// requireKernel skips the test without netkit or VRF support.
func requireKernel(t *testing.T) {
	t.Helper()

	loopback, err := netlink.LinkByName("lo")
	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())
	g.NewWithT(t).Expect(netlink.LinkSetUp(loopback)).To(g.Succeed())

	probe := &netlink.Netkit{LinkAttrs: netlink.LinkAttrs{Name: "nkprobe"}, Mode: netlink.NETKIT_MODE_L3}
	probe.SetPeerAttrs(&netlink.LinkAttrs{Name: "nkprobep"})

	if err := netlink.LinkAdd(probe); err != nil {
		t.Skipf("creating a netkit pair: %v", err)
	}

	_ = netlink.LinkDel(probe)

	vrf := &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrfprobe"}, Table: 99}
	if err := netlink.LinkAdd(vrf); err != nil {
		t.Skipf("creating a VRF: %v", err)
	}

	_ = netlink.LinkDel(vrf)
}

// addVRF creates a VRF with service addresses on it.
func addVRF(t *testing.T, name string, table uint32, addresses ...string) {
	t.Helper()

	gt := g.NewWithT(t)

	vrf := &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: name}, Table: table}
	gt.Expect(netlink.LinkAdd(vrf)).To(g.Succeed())
	gt.Expect(netlink.LinkSetUp(vrf)).To(g.Succeed())

	for _, addr := range addresses {
		gt.Expect(addAddress(vrf, addr)).To(g.Succeed())
	}
}

func vrfIndex(t *testing.T, name string) int {
	t.Helper()

	vrf, err := netlink.LinkByName(name)
	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())

	return vrf.Attrs().Index
}

func addAddress(device netlink.Link, addr string) error {
	parsed := netip.MustParseAddr(addr)

	return netlink.AddrAdd(device, &netlink.Addr{
		IPNet: &net.IPNet{IP: parsed.AsSlice(), Mask: net.CIDRMask(parsed.BitLen(), parsed.BitLen())},
		Flags: unix.IFA_F_NODAD,
	})
}

// newNetns creates a network namespace and returns a file for it.
func newNetns(t *testing.T) *os.File {
	t.Helper()

	var (
		file *os.File
		err  error
	)

	done := make(chan struct{})

	go func() {
		defer close(done)

		runtime.LockOSThread()

		var origin *os.File
		if origin, err = os.Open("/proc/thread-self/ns/net"); err != nil {
			return
		}
		defer origin.Close()

		if err = unix.Unshare(unix.CLONE_NEWNET); err != nil {
			return
		}

		file, err = os.Open("/proc/thread-self/ns/net")

		// Leave the thread locked if it cannot go back.
		if unix.Setns(int(origin.Fd()), unix.CLONE_NEWNET) == nil {
			runtime.UnlockOSThread()
		}
	}()
	<-done

	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = file.Close() })

	return file
}

func netnsPath(file *os.File) string {
	return fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), file.Fd())
}

func inNetns(netns *os.File, fn func() error) error {
	errs := make(chan error, 1)

	go func() {
		runtime.LockOSThread()

		origin, err := os.Open("/proc/thread-self/ns/net")
		if err != nil {
			errs <- err

			return
		}
		defer origin.Close()

		if err := unix.Setns(int(netns.Fd()), unix.CLONE_NEWNET); err != nil {
			errs <- err

			return
		}

		err = fn()

		// Leave the thread locked if it cannot go back.
		if unix.Setns(int(origin.Fd()), unix.CLONE_NEWNET) == nil {
			runtime.UnlockOSThread()
		}

		errs <- err
	}()

	return <-errs
}

func openTap(netns *os.File, name string) (*os.File, error) {
	var file *os.File

	err := inNetns(netns, func() error {
		fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}

		ifr, err := unix.NewIfreq(name)
		if err != nil {
			return err
		}

		ifr.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI)
		if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
			_ = unix.Close(fd)

			return fmt.Errorf("attaching to tap %s: %w", name, err)
		}

		file = os.NewFile(uintptr(fd), name)

		return nil
	})

	return file, err
}

// vm is a link with a guest network stack behind it.
type vm struct {
	t     *testing.T
	link  *chaindrive.Link
	spec  chaindrive.Spec
	netns *os.File
	guest *os.File
	vmm   *os.File
	// dhcp leaves the addresses and routes of the guest to a DHCP client.
	dhcp bool
}

func guestSpec(name, vrf string, addresses ...string) chaindrive.Spec {
	spec := chaindrive.Spec{HostName: name, VRF: vrf, GuestMAC: guestMAC, Mark: chaindrive.Mark{Mask: 0x00ff0000}}
	for _, addr := range addresses {
		spec.Addresses = append(spec.Addresses, netip.MustParseAddr(addr))
	}

	return spec
}

func newVM(t *testing.T, spec chaindrive.Spec) *vm {
	t.Helper()

	return newVMWith(t, spec, false)
}

// newDHCPVM makes a guest that has no addresses or routes until a DHCP client configures it.
func newDHCPVM(t *testing.T, spec chaindrive.Spec) *vm {
	t.Helper()

	return newVMWith(t, spec, true)
}

func newVMWith(t *testing.T, spec chaindrive.Spec, dhcp bool) *vm {
	t.Helper()

	gt := g.NewWithT(t)

	v := &vm{t: t, netns: newNetns(t), guest: newNetns(t), dhcp: dhcp}
	spec.Namespace = netnsPath(v.netns)
	v.spec = spec

	var err error

	v.link, err = chaindrive.Create(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = v.link.Delete() })

	gt.Expect(inNetns(v.guest, func() error { return v.configureGuest() })).To(g.Succeed())

	tapName := spec.TapName
	if tapName == "" {
		tapName = chaindrive.DefaultTapName
	}

	v.vmm, err = openTap(v.netns, tapName)
	gt.Expect(err).NotTo(g.HaveOccurred())

	guestTap, err := openTap(v.guest, "eth0")
	gt.Expect(err).NotTo(g.HaveOccurred())

	go relay(guestTap, v.vmm)
	go relay(v.vmm, guestTap)

	t.Cleanup(func() {
		_ = guestTap.Close()
		_ = v.vmm.Close()
	})

	return v
}

// configureGuest sets up the guest stack as cloud-init would for a routed
// link: single addresses and an on-link default route through the gateway.
func (v *vm) configureGuest() error {
	tap := &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}, Mode: netlink.TUNTAP_MODE_TAP, Flags: netlink.TUNTAP_NO_PI}
	if err := netlink.LinkAdd(tap); err != nil {
		return err
	}

	eth0, err := netlink.LinkByName("eth0")
	if err != nil {
		return err
	}

	if err := netlink.LinkSetHardwareAddr(eth0, v.spec.GuestMAC); err != nil {
		return err
	}

	if err := os.WriteFile("/proc/sys/net/ipv6/conf/eth0/accept_dad", []byte("0"), 0o644); err != nil {
		return err
	}

	for _, name := range []string{"lo", "eth0"} {
		device, err := netlink.LinkByName(name)
		if err != nil {
			return err
		}

		if err := netlink.LinkSetUp(device); err != nil {
			return err
		}
	}

	if v.dhcp {
		return nil
	}

	if v.spec.Gateway.IsValid() {
		return v.configureOrdinaryGuest(eth0)
	}

	if v.spec.Bridge != "" {
		return v.configureBridgedGuest(eth0)
	}

	for _, addr := range v.spec.Addresses {
		if err := addAddress(eth0, addr.String()); err != nil {
			return err
		}
	}

	gateway4 := &net.IPNet{IP: chaindrive.GatewayIPv4.AsSlice(), Mask: net.CIDRMask(32, 32)}
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: eth0.Attrs().Index, Dst: gateway4, Scope: netlink.SCOPE_LINK}); err != nil {
		return err
	}

	for _, gateway := range []netip.Addr{chaindrive.GatewayIPv4, chaindrive.GatewayIPv6} {
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: eth0.Attrs().Index, Gw: gateway.AsSlice()}); err != nil {
			return fmt.Errorf("default route via %s: %w", gateway, err)
		}
	}

	return nil
}

// configureOrdinaryGuest sets up the guest stack as any distribution can: its IPv4 address
// with the prefix of the link, and a default route through the gateway in that prefix,
// without an on-link route.
func (v *vm) configureOrdinaryGuest(eth0 netlink.Link) error {
	for _, addr := range v.spec.Addresses {
		if !addr.Is4() {
			if err := addAddress(eth0, addr.String()); err != nil {
				return err
			}

			continue
		}

		err := netlink.AddrAdd(eth0, &netlink.Addr{
			IPNet: &net.IPNet{IP: addr.AsSlice(), Mask: net.CIDRMask(v.spec.Gateway.Bits(), 32)},
			Flags: unix.IFA_F_NODAD,
		})
		if err != nil {
			return err
		}
	}

	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: eth0.Attrs().Index, Gw: v.spec.Gateway.Addr().AsSlice()}); err != nil {
		return err
	}

	// IPv6 has the gateway fe80::1, which is on the link as any link-local address is.
	for _, addr := range v.spec.Addresses {
		if !addr.Is4() {
			return netlink.RouteAdd(&netlink.Route{LinkIndex: eth0.Attrs().Index, Gw: chaindrive.GatewayIPv6.AsSlice()})
		}
	}

	return nil
}

// configureBridgedGuest sets up the guest stack of a bridged link: its addresses in the
// prefixes of the segment, /24 and /64, whose router is the first address.
func (v *vm) configureBridgedGuest(eth0 netlink.Link) error {
	for _, addr := range v.spec.Addresses {
		bits := 24
		if addr.Is6() {
			bits = 64
		}

		err := netlink.AddrAdd(eth0, &netlink.Addr{
			IPNet: &net.IPNet{IP: addr.AsSlice(), Mask: net.CIDRMask(bits, addr.BitLen())},
			Flags: unix.IFA_F_NODAD,
		})
		if err != nil {
			return err
		}
	}

	return nil
}

func relay(from, to *os.File) {
	buf := make([]byte, 65536)

	for {
		n, err := from.Read(buf)
		if err != nil {
			return
		}

		_, _ = to.Write(buf[:n])
	}
}

// addGuestAddress adds an address to the guest stack that the link does not
// know.
func (v *vm) addGuestAddress(addr string) {
	g.NewWithT(v.t).Expect(inNetns(v.guest, func() error {
		eth0, err := netlink.LinkByName("eth0")
		if err != nil {
			return err
		}

		return addAddress(eth0, addr)
	})).To(g.Succeed())
}

func (v *vm) dial(network, local, remote string) (net.Conn, error) {
	var conn net.Conn

	err := inNetns(v.guest, func() error {
		dialer := net.Dialer{Timeout: refused}
		if local != "" {
			switch network {
			case "udp":
				dialer.LocalAddr = &net.UDPAddr{IP: net.ParseIP(local)}
			default:
				dialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP(local)}
			}
		}

		var err error
		conn, err = dialer.Dial(network, remote)

		return err
	})

	return conn, err
}

func (v *vm) listen(address string) net.Listener {
	var listener net.Listener

	g.NewWithT(v.t).Expect(inNetns(v.guest, func() error {
		var err error
		listener, err = net.Listen("tcp", address)

		return err
	})).To(g.Succeed())

	v.t.Cleanup(func() { _ = listener.Close() })

	return listener
}

func (v *vm) counters() chaindrive.Counters {
	counters, err := v.link.Counters()
	g.NewWithT(v.t).Expect(err).NotTo(g.HaveOccurred())

	return counters
}

// listenVRF listens on an address in a VRF.
func listenVRF(t *testing.T, vrf, network, address string) net.Listener {
	t.Helper()

	config := net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
		var sockErr error

		err := conn.Control(func(fd uintptr) { sockErr = unix.BindToDevice(int(fd), vrf) })
		if err != nil {
			return err
		}

		return sockErr
	}}

	listener, err := config.Listen(context.Background(), network, address)
	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = listener.Close() })

	return listener
}

// echo serves a listener: each connection gets back what it sends, after an
// optional greeting.
func echo(listener net.Listener, greeting string) {
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			go func() {
				defer conn.Close()

				if greeting != "" {
					_, _ = conn.Write([]byte(greeting))
				}

				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
}

// roundTrip sends size random bytes over a connection to an echo server and
// checks that they come back.
func roundTrip(conn net.Conn, size int) error {
	defer conn.Close()

	return exchange(conn, size)
}

// exchange sends size bytes over an echo connection and checks that they come back, and
// leaves the connection open.
func exchange(conn net.Conn, size int) error {
	data := make([]byte, size)
	_, _ = rand.Read(data)

	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	errs := make(chan error, 1)
	go func() {
		_, err := conn.Write(data)
		errs <- err
	}()

	received := make([]byte, size)
	if _, err := io.ReadFull(conn, received); err != nil {
		return fmt.Errorf("reading back: %w", err)
	}

	if err := <-errs; err != nil {
		return fmt.Errorf("writing: %w", err)
	}

	if !bytes.Equal(data, received) {
		return errors.New("the data came back changed")
	}

	return nil
}

func TestLink_IPv4AndIPv6(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4, serviceIPv6)
	echo(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":7"), "")
	echo(listenVRF(t, "vrf-a", "tcp", "["+serviceIPv6+"]:7"), "")

	guest := newVM(t, guestSpec("nkvm1", "vrf-a", "10.1.0.5", "2001:db8:1::5"))

	for _, remote := range []string{serviceIPv4 + ":7", "[" + serviceIPv6 + "]:7"} {
		conn, err := guest.dial("tcp", "", remote)
		gt.Expect(err).NotTo(g.HaveOccurred(), remote)
		gt.Expect(roundTrip(conn, 4<<20)).To(g.Succeed(), remote)
	}

	counters := guest.counters()
	gt.Expect(counters.ARPReply).NotTo(g.BeZero(), "the guest resolved the IPv4 gateway")
	gt.Expect(counters.NDReply).NotTo(g.BeZero(), "the guest resolved the IPv6 gateway")
	gt.Expect(counters.OutPass).NotTo(g.BeZero())
	gt.Expect(counters.InForward).NotTo(g.BeZero())
	gt.Expect(counters.OutDropSource).To(g.BeZero())

	gt.Expect(guest.link.Check()).To(g.Succeed())
}

func TestLink_spoofedSourcesAreDropped(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4, serviceIPv6)
	echo(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":7"), "")
	echo(listenVRF(t, "vrf-a", "tcp", "["+serviceIPv6+"]:7"), "")

	guest := newVM(t, guestSpec("nkvm1", "vrf-a", "10.1.0.5", "2001:db8:1::5"))
	guest.addGuestAddress("10.1.0.99")
	guest.addGuestAddress("2001:db8:1::99")

	for _, tc := range []struct{ local, remote string }{
		{"10.1.0.99", serviceIPv4 + ":7"},
		{"2001:db8:1::99", "[" + serviceIPv6 + "]:7"},
	} {
		before := guest.counters().OutDropSource

		conn, err := guest.dial("tcp", tc.local, tc.remote)
		if err == nil {
			_ = conn.Close()
		}

		gt.Expect(err).To(g.HaveOccurred(), "a connection from %s", tc.local)
		gt.Expect(guest.counters().OutDropSource).To(g.BeNumerically(">", before), tc.local)
	}
}

// Frames that a guest could write into its tap but a kernel stack would not
// send: other MACs, VLAN tags, other EtherTypes, and truncated packets.
func TestLink_rawFrames(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	guest := newVM(t, guestSpec("nkvm1", "vrf-a", "10.1.0.5"))

	write := func(frame []byte) {
		_, _ = guest.vmm.Write(frame)
	}

	write(ethFrame(chaindrive.GatewayMAC, otherMAC, etherTypeIPv4,
		ipv4Packet("10.1.0.5", serviceIPv4, protoUDP, udpDatagram(1, 2))))
	write(ethFrame(chaindrive.GatewayMAC, guestMAC, etherTypeVLAN,
		append([]byte{0, 10, 0x08, 0x00}, ipv4Packet("10.1.0.5", serviceIPv4, protoUDP, udpDatagram(1, 2))...)))
	write(ethFrame(chaindrive.GatewayMAC, guestMAC, etherTypeLLDP, make([]byte, 46)))
	write(ethFrame(chaindrive.GatewayMAC, guestMAC, etherTypeIPv4, []byte{0x45, 0}))
	write(ethFrame(chaindrive.GatewayMAC, guestMAC, etherTypeIPv6, make([]byte, 10)))
	write(ethFrame(chaindrive.GatewayMAC, guestMAC, etherTypeIPv4, ipv4Packet("10.1.0.5", serviceIPv4, protoTCP, []byte{1})))

	gt.Eventually(guest.counters).Should(g.SatisfyAll(
		g.HaveField("TapDropMAC", uint64(1)),
		g.HaveField("TapDropVLAN", uint64(1)),
		g.HaveField("TapDropL2", g.BeNumerically(">=", 1)),
		g.HaveField("OutDropMalformed", uint64(3)),
		g.HaveField("OutPass", uint64(0)),
	))
}

// Two microVMs of a group share a VIP. A strict reverse-path check would
// pass only the holder that the route points to; the list of allowed
// sources passes both.
func TestLink_sharedVIP(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)

	var holders []*vm

	for i, addr := range []string{"10.1.0.5", "10.1.0.6"} {
		spec := guestSpec(fmt.Sprintf("nkvm%d", i+1), "vrf-a", addr)
		spec.Shared = []netip.Addr{netip.MustParseAddr("10.1.0.100")}
		holders = append(holders, newVM(t, spec))
	}

	outsider := newVM(t, guestSpec("nkvm3", "vrf-a", "10.1.0.7"))

	var nexthops []*netlink.NexthopInfo
	for _, name := range []string{"nkvm1", "nkvm2"} {
		device, err := netlink.LinkByName(name)
		gt.Expect(err).NotTo(g.HaveOccurred())
		nexthops = append(nexthops, &netlink.NexthopInfo{LinkIndex: device.Attrs().Index})
	}

	gt.Expect(netlink.RouteAdd(&netlink.Route{
		Dst: &net.IPNet{IP: net.IPv4(10, 1, 0, 100), Mask: net.CIDRMask(32, 32)}, Table: 10, MultiPath: nexthops,
	})).To(g.Succeed())

	send := func(v *vm) {
		v.addGuestAddress("10.1.0.100")

		conn, err := v.dial("udp", "10.1.0.100", serviceIPv4+":9")
		gt.Expect(err).NotTo(g.HaveOccurred())
		defer conn.Close()

		for range 3 {
			_, _ = conn.Write([]byte("hello"))
		}
	}

	for _, holder := range holders {
		send(holder)
		gt.Eventually(holder.counters).Should(g.HaveField("OutPass", g.BeNumerically(">=", 3)), holder.spec.HostName)
	}

	send(outsider)
	gt.Eventually(outsider.counters).Should(g.HaveField("OutDropSource", g.BeNumerically(">=", 3)))
}

// Two tenants use the same addresses, each in its own VRF, and each reaches
// only its own service.
func TestLink_tenantsWithOverlappingAddresses(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	tenants := []struct {
		vrf   string
		table uint32
		host  string
	}{{"vrf-a", 10, "nkvm1"}, {"vrf-b", 20, "nkvm2"}}

	var guests []*vm

	for _, tenant := range tenants {
		addVRF(t, tenant.vrf, tenant.table, serviceIPv4)
		echo(listenVRF(t, tenant.vrf, "tcp", serviceIPv4+":7"), tenant.vrf)
		guests = append(guests, newVM(t, guestSpec(tenant.host, tenant.vrf, "10.1.0.5")))
	}

	for i, guest := range guests {
		conn, err := guest.dial("tcp", "", serviceIPv4+":7")
		gt.Expect(err).NotTo(g.HaveOccurred())

		greeting := make([]byte, len(tenants[i].vrf))
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = io.ReadFull(conn, greeting)
		_ = conn.Close()

		gt.Expect(err).NotTo(g.HaveOccurred())
		gt.Expect(string(greeting)).To(g.Equal(tenants[i].vrf), "the guest reached its own tenant")
	}
}

// A second link cannot take an address, or a prefix that overlaps one, that
// another link of the segment routes, and leaves nothing behind.
func TestLink_addressInUse(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	newVM(t, guestSpec("nkvm1", "vrf-a", "10.1.0.5"))

	sameAddress := guestSpec("nkvm2", "vrf-a", "10.1.0.5")
	overlapping := guestSpec("nkvm2", "vrf-a", "10.1.0.6")
	overlapping.Routed = []netip.Prefix{prefix("10.1.0.0/24")}

	for name, spec := range map[string]chaindrive.Spec{"same address": sameAddress, "overlapping prefix": overlapping} {
		netns := newNetns(t)
		spec.Namespace = netnsPath(netns)

		_, err := chaindrive.Create(spec)
		gt.Expect(err).To(g.MatchError(chaindrive.ErrAddressInUse), name)
		expectNothingLeft(t, netns, spec)
	}
}

func expectNothingLeft(t *testing.T, netns *os.File, spec chaindrive.Spec) {
	t.Helper()

	gt := g.NewWithT(t)

	_, err := netlink.LinkByName(spec.HostName)
	gt.Expect(err).To(g.HaveOccurred(), "the primary was left behind")

	gt.Expect(inNetns(netns, func() error {
		links, err := netlink.LinkList()
		if err != nil {
			return err
		}

		for _, device := range links {
			if device.Attrs().Name != "lo" {
				return fmt.Errorf("%s was left in the namespace of the microVM", device.Attrs().Name)
			}
		}

		return nil
	})).To(g.Succeed())
}

// A failure in any step of Create undoes the steps before it.
func TestLink_createRollsBack(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)
	gt.Expect(netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "notavrf"}})).To(g.Succeed())
	gt.Expect(netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "taken"}})).To(g.Succeed())

	tests := map[string]struct {
		mutate func(*chaindrive.Spec)
		err    error
	}{
		"segment device is not a VRF": {func(s *chaindrive.Spec) { s.VRF = "notavrf" }, chaindrive.ErrNotVRF},
		"no such VRF":                 {func(s *chaindrive.Spec) { s.VRF = "vrf-z" }, nil},
		"host name taken":             {func(s *chaindrive.Spec) { s.HostName = "taken" }, nil},
		"no such namespace":           {func(s *chaindrive.Spec) { s.Namespace = "/proc/self/fd/9999" }, nil},
	}

	for name, tc := range tests {
		netns := newNetns(t)
		spec := guestSpec("nkvm9", "vrf-a", "10.1.0.5")
		spec.Namespace = netnsPath(netns)
		tc.mutate(&spec)

		_, err := chaindrive.Create(spec)
		gt.Expect(err).To(g.HaveOccurred(), name)

		if tc.err != nil {
			gt.Expect(err).To(g.MatchError(tc.err), name)
		}

		if spec.HostName != "taken" {
			expectNothingLeft(t, netns, spec)
		}
	}

	taken, err := netlink.LinkByName("taken")
	gt.Expect(err).NotTo(g.HaveOccurred(), "a failed create removed a device it did not create")
	gt.Expect(taken.Type()).To(g.Equal("dummy"))

	// A failure once the pair exists removes the pair. The name of the tap
	// is taken by a persistent tap, which a create must not take over.
	netns := newNetns(t)
	gt.Expect(inNetns(netns, func() error {
		return netlink.LinkAdd(&netlink.Tuntap{
			LinkAttrs: netlink.LinkAttrs{Name: chaindrive.DefaultTapName},
			Mode:      netlink.TUNTAP_MODE_TAP, Flags: netlink.TUNTAP_NO_PI,
		})
	})).To(g.Succeed())

	spec := guestSpec("nkvm9", "vrf-a", "10.1.0.5")
	spec.Namespace = netnsPath(netns)
	_, err = chaindrive.Create(spec)
	gt.Expect(err).To(g.HaveOccurred(), "the tap name is taken")

	_, err = netlink.LinkByName("nkvm9")
	gt.Expect(err).To(g.BeAssignableToTypeOf(netlink.LinkNotFoundError{}), "the pair was left behind")
	gt.Expect(inNetns(netns, func() error {
		device, err := netlink.LinkByName(chaindrive.DefaultTapName)
		if err != nil {
			return err
		}

		if device.Type() != "tuntap" {
			return fmt.Errorf("%s is a %s", device.Attrs().Name, device.Type())
		}

		if _, err := netlink.LinkByName(chaindrive.DefaultPeerName); err == nil {
			return errors.New("the peer was left behind")
		}

		return nil
	})).To(g.Succeed(), "a failed create changed a device it did not create")
}

// Once the programs are detached, the pair drops all traffic of the guest:
// the link fails closed.
func TestLink_closeFailsClosed(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	echo(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":7"), "")

	guest := newVM(t, guestSpec("nkvm1", "vrf-a", "10.1.0.5"))

	conn, err := guest.dial("tcp", "", serviceIPv4+":7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(roundTrip(conn, 1024)).To(g.Succeed())

	gt.Expect(guest.link.Close()).To(g.Succeed())
	gt.Expect(guest.link.Check()).To(g.MatchError(chaindrive.ErrClosed))

	conn, err = guest.dial("tcp", "", serviceIPv4+":7")
	if err == nil {
		gt.Expect(roundTrip(conn, 1024)).NotTo(g.Succeed(), "traffic passed after Close")
	}

	primary, err := netlink.LinkByName("nkvm1")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(primary.(*netlink.Netkit).Policy).To(g.Equal(netlink.NETKIT_POLICY_BLACKHOLE))

	gt.Expect(guest.link.Delete()).To(g.Succeed())
	expectNothingLeft(t, guest.netns, guest.spec)
}

// Without its netkit programs, the pair drops what the adapter sends it: the
// default policy, not the adapter, keeps the link closed.
func TestLink_pairDropsWithoutItsPrograms(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	echo(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":7"), "")

	guest := newVM(t, guestSpec("nkvm1", "vrf-a", "10.1.0.5"))
	gt.Expect(chaindrive.DetachPolicy(guest.link)).To(g.Succeed())

	before := guest.counters()

	conn, err := guest.dial("tcp", "", serviceIPv4+":7")
	if err == nil {
		gt.Expect(roundTrip(conn, 1024)).NotTo(g.Succeed(), "traffic passed without the policy programs")
	}

	after := guest.counters()
	gt.Expect(after.TapForward).To(g.BeNumerically(">", before.TapForward), "the adapter sent the frames on")
	gt.Expect(after.OutPass).To(g.Equal(before.OutPass))
}

// A retried Delete does not remove the devices of a link that reuses the
// names.
func TestLink_deleteAgainKeepsANewLink(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)

	netns := newNetns(t)
	spec := guestSpec("nkvm1", "vrf-a", "10.1.0.5")
	spec.Namespace = netnsPath(netns)

	old, err := chaindrive.Create(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(old.Delete()).To(g.Succeed())

	current, err := chaindrive.Create(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = current.Delete() })

	gt.Expect(old.Delete()).To(g.Succeed())
	gt.Expect(current.Check()).To(g.Succeed(), "the second delete removed the new link")

	// The first namespace goes, and the path then names a new namespace,
	// which gets the inode of the first and the same device indexes.
	gt.Expect(current.Delete()).To(g.Succeed())

	inode := func(file *os.File) uint64 {
		var stat unix.Stat_t
		gt.Expect(unix.Fstat(int(file.Fd()), &stat)).To(g.Succeed())

		return stat.Ino
	}
	first := inode(netns)

	placeholder, err := os.Open(os.DevNull)
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = placeholder.Close() })
	gt.Expect(unix.Dup2(int(placeholder.Fd()), int(netns.Fd()))).To(g.Succeed())

	var replacement *os.File
	for range 50 {
		replacement = newNetns(t)
		if inode(replacement) == first {
			break
		}

		time.Sleep(100 * time.Millisecond)
	}

	if inode(replacement) != first {
		t.Log("the kernel did not reuse the inode of the namespace; the path names a new namespace all the same")
	}

	gt.Expect(unix.Dup2(int(replacement.Fd()), int(netns.Fd()))).To(g.Succeed())

	third, err := chaindrive.Create(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = third.Delete() })

	// The first link had the same tap index in the first namespace.
	gt.Expect(old.Delete()).To(g.Succeed())
	gt.Expect(third.Check()).To(g.Succeed(), "a delete removed the tap of a link in a new namespace")
}

// The link enters the namespace of the microVM on threads that it returns
// to their own namespace, so no thread of the process keeps the namespace
// alive.
func TestLink_leavesNoThreadInTheNamespace(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)

	netns := newNetns(t)
	spec := guestSpec("nkvm1", "vrf-a", "10.1.0.5")
	spec.Namespace = netnsPath(netns)

	var stat unix.Stat_t
	gt.Expect(unix.Fstat(int(netns.Fd()), &stat)).To(g.Succeed())
	namespace := fmt.Sprintf("net:[%d]", stat.Ino)

	threadsInNamespace := func() []string {
		var threads []string

		tasks, err := os.ReadDir("/proc/self/task")
		gt.Expect(err).NotTo(g.HaveOccurred())

		for _, task := range tasks {
			if target, _ := os.Readlink("/proc/self/task/" + task.Name() + "/ns/net"); target == namespace {
				threads = append(threads, task.Name())
			}
		}

		return threads
	}

	// Many rounds, so that some land on the main thread.
	for range 20 {
		created, err := chaindrive.Create(spec)
		gt.Expect(err).NotTo(g.HaveOccurred())
		gt.Expect(created.Check()).To(g.Succeed())
		gt.Expect(created.Delete()).To(g.Succeed())
	}

	gt.Eventually(threadsInNamespace).Should(g.BeEmpty())
}

// A virtual IP moves between two microVMs that may both send from it by a
// change of its route, as a routing agent would make it (ADR 1437).
func TestLink_vipMovesByRouteChange(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	const vip = "10.1.0.100"

	addVRF(t, "vrf-a", 10, serviceIPv4)

	var holders []*vm

	for i, addr := range []string{"10.1.0.5", "10.1.0.6"} {
		spec := guestSpec(fmt.Sprintf("nkvm%d", i+1), "vrf-a", addr)
		spec.Shared = []netip.Addr{netip.MustParseAddr(vip)}
		holder := newVM(t, spec)
		holder.addGuestAddress(vip)
		echo(holder.listen(vip+":7000"), spec.HostName)
		holders = append(holders, holder)
	}

	greeting := func() string {
		dialer := net.Dialer{Timeout: refused, Control: func(_, _ string, conn syscall.RawConn) error {
			var sockErr error
			_ = conn.Control(func(fd uintptr) { sockErr = unix.BindToDevice(int(fd), "vrf-a") })

			return sockErr
		}}

		conn, err := dialer.Dial("tcp", vip+":7000")
		if err != nil {
			return ""
		}
		defer conn.Close()

		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, len("nkvm1"))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return ""
		}

		return string(buf)
	}

	route := &netlink.Route{
		Table: 10, Scope: netlink.SCOPE_LINK, Protocol: 186,
		Dst: &net.IPNet{IP: net.ParseIP(vip), Mask: net.CIDRMask(32, 32)},
	}

	for _, holder := range []string{"nkvm1", "nkvm2"} {
		device, err := netlink.LinkByName(holder)
		gt.Expect(err).NotTo(g.HaveOccurred())

		route.LinkIndex = device.Attrs().Index
		gt.Expect(netlink.RouteReplace(route)).To(g.Succeed())

		gt.Expect(greeting()).To(g.Equal(holder), "the VIP is routed to %s", holder)

		for _, v := range holders {
			gt.Expect(v.link.Check()).To(g.Succeed(), "the route of the VIP is the agent's")
		}
	}
}

// netkit clears the mark of a packet that leaves the namespace of the
// microVM, so a process there cannot steer the routing of the host with
// the bits of the mark outside the tenant mask.
func TestLink_markFromTheNamespaceIsCleared(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)

	config := net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
		var sockErr error
		_ = conn.Control(func(fd uintptr) { sockErr = unix.BindToDevice(int(fd), "vrf-a") })

		return sockErr
	}}
	listener, err := config.ListenPacket(context.Background(), "udp", serviceIPv4+":9")
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = listener.Close() })

	guest := newVM(t, guestSpec("nkvm1", "vrf-a", "10.1.0.5"))

	// Marked traffic to the service is prohibited.
	gt.Expect(netlink.RouteAdd(&netlink.Route{
		Dst: &net.IPNet{IP: net.ParseIP(serviceIPv4), Mask: net.CIDRMask(32, 32)}, Table: 100, Type: unix.RTN_PROHIBIT,
	})).To(g.Succeed())

	rule := netlink.NewRule()
	mask := uint32(1)
	rule.Mark, rule.Mask, rule.Table, rule.Priority = 1, &mask, 100, 100
	gt.Expect(netlink.RuleAdd(rule)).To(g.Succeed())

	// A process in the namespace of the microVM writes a datagram of the
	// guest to the peer, with mark 1 on its socket.
	gt.Expect(inNetns(guest.netns, func() error {
		peer, err := netlink.LinkByName(chaindrive.DefaultPeerName)
		if err != nil {
			return err
		}

		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)

		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, 1); err != nil {
			return err
		}

		frame := toPeer(etherTypeIPv4, withChecksum(ipv4Packet("10.1.0.5", serviceIPv4, protoUDP, udpDatagram(5000, 9))))

		return unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{
			Ifindex: peer.Attrs().Index, Protocol: uint16(etherTypeIPv4>>8 | (etherTypeIPv4&0xff)<<8),
		})
	})).To(g.Succeed())

	_ = listener.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, from, err := listener.ReadFrom(make([]byte, 64))
	gt.Expect(err).NotTo(g.HaveOccurred(), "the mark of the namespace reached the routing of the host")
	gt.Expect(from.String()).To(g.Equal("10.1.0.5:5000"))
}

// Check notices when another program is put on a hook of the link, a route
// is removed, or the primary goes down.
func TestLink_checkDetectsChanges(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	spec := guestSpec("nkvm1", "vrf-a", "10.1.0.5")
	spec.Shared = []netip.Addr{netip.MustParseAddr("10.1.0.100")}
	guest := newVM(t, spec)
	gt.Expect(guest.link.Check()).To(g.Succeed())

	primary, err := netlink.LinkByName("nkvm1")
	gt.Expect(err).NotTo(g.HaveOccurred())

	pass, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:         ebpf.SchedCLS,
		AttachType:   ebpf.AttachNetkitPeer,
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
		License:      "MPL-2.0",
	})
	gt.Expect(err).NotTo(g.HaveOccurred())
	defer pass.Close()

	extra, err := link.AttachNetkit(link.NetkitOptions{
		Interface: primary.Attrs().Index, Program: pass, Attach: ebpf.AttachNetkitPeer, Anchor: link.Head(),
	})
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(guest.link.Check()).To(g.MatchError(chaindrive.ErrCheck), "a program in front of the policy")
	gt.Expect(extra.Close()).To(g.Succeed())
	gt.Expect(guest.link.Check()).To(g.Succeed())

	route := &netlink.Route{
		LinkIndex: primary.Attrs().Index, Table: 10, Scope: netlink.SCOPE_LINK,
		Dst: &net.IPNet{IP: net.IPv4(10, 1, 0, 5), Mask: net.CIDRMask(32, 32)},
	}
	gt.Expect(netlink.RouteDel(route)).To(g.Succeed())
	gt.Expect(guest.link.Check()).To(g.MatchError(chaindrive.ErrCheck), "a missing route")

	route.Protocol = netlink.RouteProtocol(chaindrive.RouteProtocol)
	gt.Expect(netlink.RouteAdd(route)).To(g.Succeed())
	gt.Expect(guest.link.Check()).To(g.Succeed())

	gt.Expect(inNetns(guest.netns, func() error {
		peer, err := netlink.LinkByName(chaindrive.DefaultPeerName)
		if err != nil {
			return err
		}

		return addAddress(peer, "10.9.9.9")
	})).To(g.Succeed())
	gt.Expect(guest.link.Check()).To(g.MatchError(chaindrive.ErrCheck), "an address in the namespace of the microVM")

	gt.Expect(inNetns(guest.netns, func() error {
		peer, err := netlink.LinkByName(chaindrive.DefaultPeerName)
		if err != nil {
			return err
		}

		return netlink.AddrDel(peer, &netlink.Addr{IPNet: &net.IPNet{IP: net.IPv4(10, 9, 9, 9), Mask: net.CIDRMask(32, 32)}})
	})).To(g.Succeed())
	gt.Expect(guest.link.Check()).To(g.Succeed())

	stray := &netlink.Route{
		LinkIndex: primary.Attrs().Index, Table: 10, Scope: netlink.SCOPE_LINK,
		Dst: &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
	}
	gt.Expect(netlink.RouteAdd(stray)).To(g.Succeed())
	gt.Expect(guest.link.Check()).To(g.MatchError(chaindrive.ErrCheck), "a route of other traffic to the guest")
	gt.Expect(netlink.RouteDel(stray)).To(g.Succeed())
	gt.Expect(guest.link.Check()).To(g.Succeed())

	stray.Protocol = unix.RTPROT_KERNEL
	gt.Expect(netlink.RouteAdd(stray)).To(g.Succeed())
	gt.Expect(guest.link.Check()).To(g.MatchError(chaindrive.ErrCheck), "a route that claims to be the kernel's")
	gt.Expect(netlink.RouteDel(stray)).To(g.Succeed())

	gt.Expect(netlink.LinkAdd(&netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{Name: "dum0", MasterIndex: vrfIndex(t, "vrf-a")},
	})).To(g.Succeed())
	other, err := netlink.LinkByName("dum0")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(netlink.LinkSetUp(other)).To(g.Succeed())

	multipath := &netlink.Route{
		Table: 10, Dst: &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
		MultiPath: []*netlink.NexthopInfo{{LinkIndex: primary.Attrs().Index}, {LinkIndex: other.Attrs().Index}},
	}
	gt.Expect(netlink.RouteAdd(multipath)).To(g.Succeed())
	gt.Expect(guest.link.Check()).To(g.MatchError(chaindrive.ErrCheck), "a next hop of other traffic to the guest")
	gt.Expect(netlink.RouteDel(multipath)).To(g.Succeed())

	// The route of a shared address belongs to whoever moves it.
	vip := &netlink.Route{
		LinkIndex: primary.Attrs().Index, Table: 10, Scope: netlink.SCOPE_LINK, Protocol: 186,
		Dst: &net.IPNet{IP: net.IPv4(10, 1, 0, 100), Mask: net.CIDRMask(32, 32)},
	}
	gt.Expect(netlink.RouteAdd(vip)).To(g.Succeed())
	gt.Expect(guest.link.Check()).To(g.Succeed(), "a route of a shared address of the guest")
	gt.Expect(netlink.RouteDel(vip)).To(g.Succeed())

	gt.Expect(chaindrive.DeleteRule(guest.link, prefix("169.254.169.254/32"))).To(g.Succeed())
	gt.Expect(guest.link.Check()).To(g.MatchError(chaindrive.ErrCheck), "a rule missing from the map")
	gt.Expect(guest.link.UpdateEgress(&chaindrive.EgressPolicy{Mode: chaindrive.EgressNone})).To(g.Succeed())
	gt.Expect(guest.link.UpdateEgress(nil)).To(g.Succeed())
	gt.Expect(guest.link.Check()).To(g.Succeed(), "an update restores the rules")

	gt.Expect(netlink.LinkSetDown(primary)).To(g.Succeed())
	gt.Expect(guest.link.Check()).To(g.MatchError(chaindrive.ErrCheck), "a primary that is down")
}

// The tenant mark reaches the routing decision of the host: a rule that
// matches the mark sends the traffic of the guest to a table where the
// service is unreachable.
func TestLink_tenantMarkReachesHostRouting(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	echo(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":7"), "")

	spec := guestSpec("nkvm1", "vrf-a", "10.1.0.5")
	spec.Mark = chaindrive.Mark{Value: 0x00420000, Mask: 0x00ff0000}
	guest := newVM(t, spec)

	conn, err := guest.dial("tcp", "", serviceIPv4+":7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(roundTrip(conn, 1024)).To(g.Succeed())

	gt.Expect(netlink.RouteAdd(&netlink.Route{
		Dst: &net.IPNet{IP: net.ParseIP(serviceIPv4), Mask: net.CIDRMask(32, 32)}, Table: 100, Type: unix.RTN_PROHIBIT,
	})).To(g.Succeed())

	rule := netlink.NewRule()
	rule.Mark, rule.Mask, rule.Table, rule.Priority = 0x00420000, func() *uint32 { m := uint32(0x00ff0000); return &m }(), 100, 100
	gt.Expect(netlink.RuleAdd(rule)).To(g.Succeed())

	conn, err = guest.dial("tcp", "", serviceIPv4+":7")
	if err == nil {
		gt.Expect(roundTrip(conn, 1024)).NotTo(g.Succeed(), "the rule on the tenant mark did not apply")
	}

	gt.Expect(netlink.RuleDel(rule)).To(g.Succeed())

	conn, err = guest.dial("tcp", "", serviceIPv4+":7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(roundTrip(conn, 1024)).To(g.Succeed())
}

func TestLink_egressPolicy(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	const public, metadata = "8.8.8.8", "169.254.169.254"

	addVRF(t, "vrf-a", 10, serviceIPv4, public, metadata)

	for _, addr := range []string{serviceIPv4 + ":7", serviceIPv4 + ":8", public + ":7", metadata + ":7"} {
		echo(listenVRF(t, "vrf-a", "tcp", addr), "")
	}

	guest := newVM(t, guestSpec("nkvm1", "vrf-a", "10.1.0.5"))
	echo(guest.listen("10.1.0.5:7000"), "")

	reaches := func(remote string) bool {
		conn, err := guest.dial("tcp", "", remote)
		if err != nil {
			return false
		}

		return roundTrip(conn, 512) == nil
	}

	reachedFromHost := func() bool {
		dialer := net.Dialer{Timeout: refused, Control: func(_, _ string, conn syscall.RawConn) error {
			var sockErr error
			_ = conn.Control(func(fd uintptr) { sockErr = unix.BindToDevice(int(fd), "vrf-a") })

			return sockErr
		}}

		conn, err := dialer.Dial("tcp", "10.1.0.5:7000")
		if err != nil {
			return false
		}

		return roundTrip(conn, 512) == nil
	}

	steps := []struct {
		name   string
		policy *chaindrive.EgressPolicy
		want   map[string]bool
		inward bool
	}{
		{"no policy", nil, map[string]bool{public + ":7": true, serviceIPv4 + ":7": true, metadata + ":7": false}, true},
		{"internet", &chaindrive.EgressPolicy{Mode: chaindrive.EgressInternet},
			map[string]bool{public + ":7": true, serviceIPv4 + ":7": false, metadata + ":7": false}, true},
		{"internet with a port of the service", &chaindrive.EgressPolicy{
			Mode:  chaindrive.EgressInternet,
			Allow: []chaindrive.EgressRule{{Prefix: prefix("10.0.0.0/8"), Ports: []chaindrive.PortRange{tcp(7, 7)}}},
		}, map[string]bool{serviceIPv4 + ":7": true, serviceIPv4 + ":8": false}, true},
		{"empty allow list", &chaindrive.EgressPolicy{Mode: chaindrive.EgressAllowList},
			map[string]bool{public + ":7": false, serviceIPv4 + ":7": false}, true},
		{"none", &chaindrive.EgressPolicy{Mode: chaindrive.EgressNone},
			map[string]bool{public + ":7": false}, false},
	}

	for _, step := range steps {
		gt.Expect(guest.link.UpdateEgress(step.policy)).To(g.Succeed(), step.name)

		for remote, want := range step.want {
			gt.Expect(reaches(remote)).To(g.Equal(want), "%s: %s", step.name, remote)
		}

		gt.Expect(reachedFromHost()).To(g.Equal(step.inward), "%s: a connection from the host", step.name)
	}

	gt.Expect(guest.counters().OutPassReply).NotTo(g.BeZero(), "replies passed the allow list")
	gt.Expect(guest.link.Check()).To(g.Succeed())
}
