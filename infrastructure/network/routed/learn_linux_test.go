package routed_test

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	g "github.com/onsi/gomega"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/core/ports"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/routed"
)

// guestTap is the tap of a link, opened as its VMM opens it: the test is the guest.
type guestTap struct {
	file *os.File
	mac  net.HardwareAddr
}

func openGuestTap(t *testing.T, attachment *ports.RoutedAttachment) *guestTap {
	t.Helper()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	own, err := os.Open("/proc/thread-self/ns/net")
	g.Expect(err).NotTo(g.HaveOccurred())
	defer own.Close()

	target, err := os.Open(attachment.Namespace)
	g.Expect(err).NotTo(g.HaveOccurred())
	defer target.Close()

	g.Expect(unix.Setns(int(target.Fd()), unix.CLONE_NEWNET)).To(g.Succeed())
	defer func() { g.Expect(unix.Setns(int(own.Fd()), unix.CLONE_NEWNET)).To(g.Succeed()) }()

	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	g.Expect(err).NotTo(g.HaveOccurred())

	ifr, err := unix.NewIfreq(attachment.TapName)
	g.Expect(err).NotTo(g.HaveOccurred())
	ifr.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI)
	g.Expect(unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr)).To(g.Succeed())

	mac, err := net.ParseMAC(attachment.MAC)
	g.Expect(err).NotTo(g.HaveOccurred())

	tap := &guestTap{file: os.NewFile(uintptr(fd), attachment.TapName), mac: mac}
	t.Cleanup(func() { _ = tap.file.Close() })

	return tap
}

// arp writes an ARP request or reply of the guest that claims addr.
func (tap *guestTap) arp(oper uint16, addr string, dst net.HardwareAddr) {
	frame := make([]byte, 0, 42)
	frame = append(frame, dst...)
	frame = append(frame, tap.mac...)
	frame = binary.BigEndian.AppendUint16(frame, unix.ETH_P_ARP)
	frame = append(frame, 0, 1, 8, 0, 6, 4)
	frame = binary.BigEndian.AppendUint16(frame, oper)
	frame = append(frame, tap.mac...)
	sender := netip.MustParseAddr(addr).As4()
	frame = append(frame, sender[:]...)
	frame = append(frame, make([]byte, 6)...)
	frame = append(frame, sender[:]...)

	_, err := tap.file.Write(frame)
	g.Expect(err).NotTo(g.HaveOccurred())
}

// announce claims addr with a gratuitous ARP request.
func (tap *guestTap) announce(addr string) {
	tap.arp(1, addr, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
}

// probed reports whether a probe for addr reaches the guest within wait.
func (tap *guestTap) probed(addr string, wait time.Duration) bool {
	target := netip.MustParseAddr(addr).As4()
	buf := make([]byte, 2048)
	deadline := time.Now().Add(wait)

	for time.Now().Before(deadline) {
		_ = tap.file.SetReadDeadline(deadline)

		n, err := tap.file.Read(buf)
		if err != nil {
			return false
		}

		frame := buf[:n]
		if n >= 42 && binary.BigEndian.Uint16(frame[12:14]) == unix.ETH_P_ARP &&
			net.HardwareAddr(frame[22:28]).String() == chaindrive.ProbeMAC.String() &&
			[4]byte(frame[38:42]) == target {
			return true
		}
	}

	return false
}

// learns makes the guest claim addr and answer the probe for it.
func (tap *guestTap) learns(addr string) {
	tap.announce(addr)
	g.Expect(tap.probed(addr, 3*time.Second)).To(g.BeTrue(), "a probe for "+addr)
	tap.arp(2, addr, chaindrive.ProbeMAC)
}

func learned(svc ports.RoutedNetworkService, vm int, t *testing.T, got *ports.RoutedAttachment) func() []string {
	return func() []string {
		state, err := svc.State(context.Background(), ports.RoutedLinkInput{
			VMID: vmidN(t, vm), Network: "ci", HostDeviceName: got.HostDeviceName, Index: got.Index,
		})
		if err != nil {
			return nil
		}

		return state.LearnedSources
	}
}

// TestServiceLearns runs the learner of the service against a guest that the test plays on
// its tap: the guest learns an address that it claims and answers the probe for, never the
// gateway or a DNS server of the network, nor an address of another guest of the network,
// which may not take an address that the first learned either. A detached guest leaves its
// address to the others, and a restarted service learns for the guest of a link that it
// adopted.
func TestServiceLearns(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	_, h := newService(t)
	svc := bridgedService(t, h)
	learn := []string{"10.2.0.0/24"}

	first, err := svc.Attach(ctx, ports.RoutedAttachInput{VMID: vmidN(t, 1), Network: "ci", LearnPrefixes: learn})
	g.Expect(err).NotTo(g.HaveOccurred())
	detachOnCleanup(t, svc, vmidN(t, 1), first)
	tap := openGuestTap(t, first)

	tap.learns("10.2.0.7")
	g.Eventually(learned(svc, 1, t, first), 5*time.Second).Should(g.ContainElement("10.2.0.7"))

	for _, infrastructure := range []string{"10.2.0.1", "10.2.0.53"} {
		tap.announce(infrastructure)
		g.Expect(tap.probed(infrastructure, 1500*time.Millisecond)).To(g.BeFalse(), infrastructure)
	}

	// A second guest, with an address of its own.
	second, err := svc.Attach(ctx, ports.RoutedAttachInput{
		VMID: vmidN(t, 2), Network: "ci", Address: "10.2.0.20/24", LearnPrefixes: learn,
	})
	g.Expect(err).NotTo(g.HaveOccurred())
	other := openGuestTap(t, second)

	other.announce("10.2.0.7")
	g.Expect(other.probed("10.2.0.7", 1500*time.Millisecond)).To(g.BeFalse(), "the address that the first learned")

	tap.announce("10.2.0.20")
	g.Expect(tap.probed("10.2.0.20", 1500*time.Millisecond)).To(g.BeFalse(), "the address of the second")

	_, err = svc.Attach(ctx, ports.RoutedAttachInput{VMID: vmidN(t, 3), Network: "ci", Address: "10.2.0.7/24"})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("another microvm of the network has the address")))

	// The detached guest leaves its address to the others; the first waits out the retry.
	g.Expect(svc.Detach(ctx, detachInputOf(vmidN(t, 2), second))).To(g.Succeed())
	time.Sleep(5 * time.Second)
	tap.learns("10.2.0.20")
	g.Eventually(learned(svc, 1, t, first), 5*time.Second).Should(g.ContainElement("10.2.0.20"))

	// A restarted service adopts the link and learns for its guest.
	routed.StopLearners(svc)

	restarted := bridgedService(t, h)
	_, err = restarted.Attach(ctx, ports.RoutedAttachInput{
		VMID: vmidN(t, 1), Network: "ci", MAC: first.MAC, LearnPrefixes: learn,
		Recorded: true, Gateway: first.Gateway, MTU: first.RouteMTU, Egress: first.Egress,
	})
	g.Expect(err).NotTo(g.HaveOccurred())

	tap.learns("10.2.0.8")
	g.Eventually(learned(restarted, 1, t, first), 5*time.Second).Should(g.ContainElements("10.2.0.7", "10.2.0.20", "10.2.0.8"))
}

// TestAttachBridgedRefusesInfrastructure refuses a static or shared address of a bridged
// guest that is never the address of a guest: the gateway and a DNS server of the network,
// and the network and broadcast addresses of its prefix.
func TestAttachBridgedRefusesInfrastructure(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	_, h := newService(t)
	svc := bridgedService(t, h)

	for _, address := range []string{"10.2.0.1/24", "10.2.0.53/24", "10.2.0.0/24", "10.2.0.255/24"} {
		_, err := svc.Attach(ctx, ports.RoutedAttachInput{VMID: vmidN(t, 1), Network: "ci", Address: models.IPAddressCIDR(address)})
		g.Expect(err).To(g.MatchError(g.ContainSubstring("never the address of a guest")), address)
	}

	_, err := svc.Attach(ctx, ports.RoutedAttachInput{
		VMID: vmidN(t, 1), Network: "ci", Address: "10.2.0.5/24", Shared: []string{"10.2.0.1"},
	})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("never the address of a guest")), "a shared address")
}
