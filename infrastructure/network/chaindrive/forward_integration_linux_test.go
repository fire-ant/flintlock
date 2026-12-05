package chaindrive_test

import (
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	g "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// TestLink_portForward forwards a port of the masquerade to a guest that gets replies only:
// the internet opens a connection to it, from its own address, and the replies leave from the
// port of the forward. Ports that the host may use, and a port of another guest, are refused,
// and the forward goes with Unforward and with Forget.
func TestLink_portForward(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)
	in := newInternet(t)
	m := newMasquerade(t)

	spec := masqueradeSpec("nkvm1", "10.1.0.5", m)
	spec.IngressRepliesOnly = true
	guest := newVM(t, spec)

	remotes := make(chan string, 8)
	listener := guest.listen("10.1.0.5:8000")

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

					_, _ = conn.Write(buf[:n])
				}
			}()
		}
	}()

	primary, err := netlink.LinkByName("nkvm1")
	gt.Expect(err).NotTo(g.HaveOccurred())

	forward := chaindrive.PortForward{
		Protocol: chaindrive.ProtocolTCP, Port: 30080, Guest: netip.MustParseAddr("10.1.0.5"), GuestPort: 8000,
		PrimaryIndex: primary.Attrs().Index,
	}
	gt.Expect(m.Forward(forward)).To(g.Succeed())
	gt.Expect(m.Forward(forward)).To(g.Succeed(), "the same forward again")

	reaches := func() error {
		return inNetns(in.netns, func() error {
			conn, err := net.DialTimeout("tcp", uplinkHost+":30080", refused)
			if err != nil {
				return err
			}

			return roundTrip(conn, 256<<10)
		})
	}

	gt.Expect(reaches()).To(g.Succeed(), "a connection from the internet")

	select {
	case remote := <-remotes:
		gt.Expect(netip.MustParseAddrPort(remote).Addr().String()).To(g.Equal(uplinkInternet), "the address of the peer")
	case <-time.After(5 * time.Second):
		t.Fatal("the guest saw no connection")
	}

	gt.Expect(guest.counters().InDropUnsolicited).To(g.BeZero(), "a forward is no unsolicited traffic")

	uplink, err := m.Counters()
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(uplink.ForwardIn).NotTo(g.BeZero())

	// Ports that the host may use, and a port of another guest, are refused.
	inRange := forward
	inRange.Port = 40000
	gt.Expect(m.Forward(inRange)).To(g.MatchError(g.ContainSubstring("local port range")))

	busy, err := net.Listen("tcp4", ":30081")
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = busy.Close() })

	inUse := forward
	inUse.Port = 30081
	gt.Expect(m.Forward(inUse)).To(g.MatchError(g.ContainSubstring("in use on the host")))

	zero := forward
	zero.Port = 0
	gt.Expect(m.Forward(zero)).To(g.MatchError(g.ContainSubstring("invalid port forward")))

	other := forward
	other.Guest = netip.MustParseAddr("10.1.0.6")
	gt.Expect(m.Forward(other)).To(g.MatchError(g.ContainSubstring("another guest")))

	gt.Expect(m.Unforward(chaindrive.ProtocolTCP, 30080)).To(g.Succeed())
	gt.Expect(reaches()).NotTo(g.Succeed(), "after Unforward")

	gt.Expect(m.Forward(forward)).To(g.Succeed())
	gt.Expect(reaches()).To(g.Succeed())
	gt.Expect(m.Forget(primary.Attrs().Index)).To(g.Succeed())
	gt.Expect(reaches()).NotTo(g.Succeed(), "after Forget")

	// A forward to a link that is gone, which a crash left behind, gives way to a new one.
	stale := other
	stale.PrimaryIndex = 1 << 20
	gt.Expect(m.Forward(stale)).To(g.Succeed())
	gt.Expect(m.Forward(forward)).To(g.Succeed(), "replacing the forward to a link that is gone")
	gt.Expect(reaches()).To(g.Succeed())

	// Another address of the host keeps the port: the forward is of the masquerade's address.
	up, err := netlink.LinkByName("up0")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(netlink.AddrAdd(up, &netlink.Addr{IPNet: ipnet("192.0.2.3/24")})).To(g.Succeed())

	host, err := net.Listen("tcp4", "192.0.2.3:30080")
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = host.Close() })

	accepted := make(chan struct{}, 1)
	go func() {
		if conn, err := host.Accept(); err == nil {
			accepted <- struct{}{}
			_ = conn.Close()
		}
	}()

	gt.Expect(inNetns(in.netns, func() error {
		conn, err := net.DialTimeout("tcp", "192.0.2.3:30080", refused)
		if err == nil {
			_ = conn.Close()
		}

		return err
	})).To(g.Succeed())
	gt.Eventually(accepted, 5*time.Second).Should(g.Receive(), "the host, not the guest, got the connection")
}

// TestLink_portForwardIsNotANATPort gives a masquerade a single port and forwards it: a
// connection of the guest cannot take it, and one of another protocol can.
func TestLink_portForwardIsNotANATPort(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)
	in := newInternet(t)

	m, err := chaindrive.NewMasquerade(chaindrive.MasqueradeSpec{
		Uplink: "up0", Address: netip.MustParseAddr(uplinkHost), VRF: "vrf-a",
		PinDir: filepath.Join(pinRoot(t), "_masquerade"), PortMin: 30080, PortMax: 30080,
	})
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = m.Delete() })

	guest := newVM(t, masqueradeSpec("nkvm1", "10.1.0.5", m))

	primary, err := netlink.LinkByName("nkvm1")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(m.Forward(chaindrive.PortForward{
		Protocol: chaindrive.ProtocolTCP, Port: 30080, Guest: netip.MustParseAddr("10.1.0.5"), GuestPort: 8000,
		PrimaryIndex: primary.Attrs().Index,
	})).To(g.Succeed())

	_, err = guest.dial("tcp", "", internetServer+":7")
	gt.Expect(err).To(g.HaveOccurred(), "the only port is forwarded")

	gt.Expect(guest.counters().NATDrop).NotTo(g.BeZero())
	gt.Expect(guest.counters().NATOut).To(g.BeZero())

	conn, err := guest.dial("udp", "", internetServer+":7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	defer conn.Close()
	_, err = conn.Write([]byte("datagram"))
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(in.remote(t).Port()).To(g.Equal(uint16(30080)), "the port of the other protocol")
}
