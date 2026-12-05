package chaindrive_test

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	g "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// The IPv6 of the internet of the tests. The uplink and the internet share a /64, and the
// guests have addresses of it, which the uplink answers neighbour solicitations for. The
// addresses are of a global prefix, so that the egress mode internet lets them through;
// they never leave the namespaces of the test.
const (
	uplinkHost6     = "2a01:4f8:ffff:1::1"
	uplinkInternet6 = "2a01:4f8:ffff:1::2"
	guestPrefix6    = "2a01:4f8:ffff:1:ff::/80"
	guestAddress6   = "2a01:4f8:ffff:1:ff::5"
	internetServer6 = "2a01:4f8:ffff:9::9"
)

// addIPv6 gives the internet IPv6, and a TCP echo server at internetServer6 that reports the
// address that each connection came from.
func (in *internet) addIPv6(t *testing.T) chan string {
	t.Helper()

	gt := g.NewWithT(t)

	up, err := netlink.LinkByName("up0")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(netlink.AddrAdd(up, &netlink.Addr{IPNet: ipnet(uplinkHost6 + "/64"), Flags: unix.IFA_F_NODAD})).To(g.Succeed())

	// The operator turns IPv6 forwarding on for the uplink, as the host routes the IPv6 of
	// the guests.
	gt.Expect(os.WriteFile("/proc/sys/net/ipv6/conf/up0/forwarding", []byte("1"), 0o600)).To(g.Succeed())
	gt.Expect(netlink.RouteAdd(&netlink.Route{
		LinkIndex: up.Attrs().Index, Dst: ipnet(internetServer6 + "/128"), Gw: net.ParseIP(uplinkInternet6),
	})).To(g.Succeed())

	remotes := make(chan string, 64)

	var listener net.Listener

	gt.Expect(inNetns(in.netns, func() error {
		wan, err := netlink.LinkByName("wan0")
		if err != nil {
			return err
		}

		if err := netlink.AddrAdd(wan, &netlink.Addr{IPNet: ipnet(uplinkInternet6 + "/64"), Flags: unix.IFA_F_NODAD}); err != nil {
			return err
		}

		lo, err := netlink.LinkByName("lo")
		if err != nil {
			return err
		}

		if err := netlink.AddrAdd(lo, &netlink.Addr{IPNet: ipnet(internetServer6 + "/128"), Flags: unix.IFA_F_NODAD}); err != nil {
			return err
		}

		listener, err = net.Listen("tcp6", "["+internetServer6+"]:7")

		return err
	})).To(g.Succeed())
	t.Cleanup(func() { _ = listener.Close() })

	// A device sends no neighbour solicitation until its link-local address is past duplicate
	// address detection, which takes a second.
	gt.Eventually(func() string {
		out, _ := exec.Command("ip", "-6", "addr", "show", "dev", "up0", "tentative").CombinedOutput()

		var inet []byte

		_ = inNetns(in.netns, func() error {
			inet, _ = exec.Command("ip", "-6", "addr", "show", "dev", "wan0", "tentative").CombinedOutput()

			return nil
		})

		return string(out) + string(inet)
	}, 10*time.Second, 100*time.Millisecond).Should(g.BeEmpty(), "addresses past duplicate address detection")

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			remotes <- conn.RemoteAddr().String()

			go func() {
				defer conn.Close()

				buf := make([]byte, 64<<10)
				for {
					n, err := conn.Read(buf)
					if err != nil {
						return
					}

					if _, err := conn.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()

	return remotes
}

// dialFromInternet dials address from the internet.
func (in *internet) dialFromInternet(address string) error {
	return inNetns(in.netns, func() error {
		conn, err := net.DialTimeout("tcp", address, refused)
		if err != nil {
			return err
		}

		return conn.Close()
	})
}

func newMasquerade6(t *testing.T) *chaindrive.Masquerade {
	t.Helper()

	m, err := chaindrive.NewMasquerade(chaindrive.MasqueradeSpec{
		Uplink: "up0", Address: netip.MustParseAddr(uplinkHost), PinDir: filepath.Join(pinRoot(t), "_masquerade"),
		Prefix6: netip.MustParsePrefix(guestPrefix6), VRF: "vrf-a",
	})
	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = m.Delete() })

	return m
}

func dualStackSpec(m *chaindrive.Masquerade, repliesOnly bool) chaindrive.Spec {
	spec := masqueradeSpec("nkvm1", "10.1.0.5", m)
	spec.Addresses = append(spec.Addresses, netip.MustParseAddr(guestAddress6))
	spec.IngressRepliesOnly = repliesOnly

	return spec
}

// TestLink_forwardsIPv6 runs a dual-stack guest: its IPv6 goes out of the uplink as it is,
// without NAT, and back in to it through the VRF, the uplink answering the neighbour
// solicitations of the internet for its address; its IPv4 goes through the masquerade. The
// internet can open a connection to the guest, which takes any.
func TestLink_forwardsIPv6(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)
	in := newInternet(t)
	remotes6 := in.addIPv6(t)
	m := newMasquerade6(t)
	guest := newVM(t, dualStackSpec(m, false))
	echo(guest.listen("["+guestAddress6+"]:7000"), "")

	conn, err := guest.dial("tcp", "", "["+internetServer6+"]:7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(roundTrip(conn, 4<<20)).To(g.Succeed(), "4 MiB of TCP over IPv6")

	select {
	case remote := <-remotes6:
		gt.Expect(netip.MustParseAddrPort(remote).Addr().String()).To(g.Equal(guestAddress6), "the address of the guest, without NAT")
	case <-time.After(5 * time.Second):
		t.Fatal("the server saw no connection")
	}

	conn, err = guest.dial("tcp", "", internetServer+":7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(roundTrip(conn, 1024)).To(g.Succeed(), "IPv4 through the masquerade")
	gt.Expect(in.remote(t).Addr().String()).To(g.Equal(uplinkHost))

	gt.Expect(in.dialFromInternet("["+guestAddress6+"]:7000")).To(g.Succeed(), "a guest that takes any connection")

	link := guest.counters()
	gt.Expect(link.Fwd6Out).NotTo(g.BeZero())

	uplink, err := m.Counters()
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(uplink.Fwd6In).NotTo(g.BeZero())
	gt.Expect(uplink.NDPProxy).NotTo(g.BeZero(), "the uplink answered for the address of the guest")
}

// TestLink_ingressRepliesOnly runs a guest that gets replies only: the replies of the
// connections that it opens reach it, over IPv4 and IPv6, and so does an ICMP error about
// one; nothing can open a connection to it, from the VRF or from the internet.
func TestLink_ingressRepliesOnly(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	echo(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":7"), "")

	in := newInternet(t)
	in.addIPv6(t)
	m := newMasquerade6(t)

	spec := dualStackSpec(m, true)
	spec.Egress = nil // every destination, so that the service of the VRF is reachable too
	guest := newVM(t, spec)
	echo(guest.listen("10.1.0.5:7000"), "")
	echo(guest.listen("["+guestAddress6+"]:7000"), "")

	// The multicast of the host on the link, such as its MLD reports, is no unsolicited
	// traffic: nothing reaches the guest unasked before anything tries.
	time.Sleep(2 * time.Second)
	gt.Expect(guest.counters().InDropUnsolicited).To(g.BeZero())

	for _, remote := range []string{serviceIPv4 + ":7", "[" + internetServer6 + "]:7", internetServer + ":7"} {
		conn, err := guest.dial("tcp", "", remote)
		gt.Expect(err).NotTo(g.HaveOccurred(), remote)
		gt.Expect(roundTrip(conn, 64<<10)).To(g.Succeed(), "the replies from %s", remote)
	}

	// An ICMP error about a connection of the guest: a port that nothing listens on.
	gt.Expect(inNetns(guest.guest, func() error {
		conn, err := net.Dial("udp", serviceIPv4+":9")
		if err != nil {
			return err
		}
		defer conn.Close()

		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

		for range 3 {
			_, _ = conn.Write([]byte("anyone"))

			if _, err := conn.Read(make([]byte, 16)); errors.Is(err, syscall.ECONNREFUSED) {
				return nil
			}
		}

		return errors.New("the port unreachable did not reach the guest")
	})).To(g.Succeed())

	_, err := dialVRF("vrf-a", "10.1.0.5:7000")
	gt.Expect(err).To(g.HaveOccurred(), "a connection from the VRF")
	gt.Expect(in.dialFromInternet("["+guestAddress6+"]:7000")).NotTo(g.Succeed(), "a connection from the internet")

	gt.Expect(guest.counters().InDropUnsolicited).To(g.BeNumerically(">=", 2))
}

// TestNewMasquerade_needsForwarding refuses a masquerade on an uplink that does not forward,
// IPv4 or, to forward the IPv6 of the guests, IPv6, whose route lookups would fail.
func TestNewMasquerade_needsForwarding(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)
	newInternet(t)

	spec := chaindrive.MasqueradeSpec{
		Uplink: "up0", Address: netip.MustParseAddr(uplinkHost), PinDir: filepath.Join(pinRoot(t), "_masquerade"),
		Prefix6: netip.MustParsePrefix(guestPrefix6), VRF: "vrf-a",
	}

	gt.Expect(os.WriteFile("/proc/sys/net/ipv6/conf/up0/forwarding", []byte("0"), 0o600)).To(g.Succeed())
	_, err := chaindrive.NewMasquerade(spec)
	gt.Expect(err).To(g.MatchError(g.ContainSubstring("net.ipv6.conf.up0.forwarding=1")))

	gt.Expect(os.WriteFile("/proc/sys/net/ipv4/conf/up0/forwarding", []byte("0"), 0o600)).To(g.Succeed())
	_, err = chaindrive.NewMasquerade(spec)
	gt.Expect(err).To(g.MatchError(g.ContainSubstring("net.ipv4.conf.up0.forwarding=1")))
}

// TestNewMasquerade_needsAnUnreachableDefault refuses a masquerade for a VRF without an
// unreachable default, without which it could not tell an address of the VRF from the
// internet.
func TestNewMasquerade_needsAnUnreachableDefault(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)
	newInternet(t)

	spec := chaindrive.MasqueradeSpec{
		Uplink: "up0", Address: netip.MustParseAddr(uplinkHost), VRF: "vrf-a",
		PinDir: filepath.Join(pinRoot(t), "_masquerade"), Prefix6: netip.MustParsePrefix(guestPrefix6),
	}
	gt.Expect(os.WriteFile("/proc/sys/net/ipv6/conf/up0/forwarding", []byte("1"), 0o600)).To(g.Succeed())

	for _, family := range []struct {
		dst, flag string
	}{{"::/0", "ip -6 route add vrf vrf-a unreachable default"}, {"0.0.0.0/0", "ip -4 route add vrf vrf-a unreachable default"}} {
		gt.Expect(netlink.RouteDel(&netlink.Route{
			Dst: ipnet(family.dst), Table: 10, Type: unix.RTN_UNREACHABLE, Priority: 4278198272,
		})).To(g.Succeed())

		_, err := chaindrive.NewMasquerade(spec)
		gt.Expect(err).To(g.MatchError(g.ContainSubstring(family.flag)))
	}
}
