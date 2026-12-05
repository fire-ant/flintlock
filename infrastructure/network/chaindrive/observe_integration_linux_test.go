package chaindrive_test

import (
	"net"
	"net/netip"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	g "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// dialVRF dials from the VRF, as a peer of the guest on the host would.
func dialVRF(vrf, address string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: refused, Control: func(_, _ string, conn syscall.RawConn) error {
		var sockErr error
		_ = conn.Control(func(fd uintptr) { sockErr = unix.BindToDevice(int(fd), vrf) })

		return sockErr
	}}

	return dialer.Dial("tcp", address)
}

// TestLink_observe reads what a link keeps of its traffic from its pins, as another process
// would: a drop event for each packet that the policy drops, with its reason and addresses,
// the flows that peers opened, and the bytes either way. A flood of drops costs a counter,
// not events.
func TestLink_observe(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	echo(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":7"), "")

	spec := guestSpec("nkvm1", "vrf-a", "10.1.0.5")
	spec.PinDir = filepath.Join(pinRoot(t), "vm1")
	spec.Egress = &chaindrive.EgressPolicy{Mode: chaindrive.EgressAllowList, Allow: []chaindrive.EgressRule{{
		Prefix: netip.MustParsePrefix(serviceIPv4 + "/32"),
		Ports:  []chaindrive.PortRange{{Protocol: chaindrive.ProtocolTCP, First: 7, Last: 7}},
	}}}
	guest := newVM(t, spec)
	echo(guest.listen("10.1.0.5:7000"), "")

	events, err := chaindrive.WatchPinnedEvents(spec.PinDir)
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = events.Close() })

	received := make(chan chaindrive.DropEvent, 1024)

	go func() {
		for {
			event, err := events.Read()
			if err != nil {
				close(received)

				return
			}

			received <- event
		}
	}()

	// A connection that the policy allows, and one that it denies.
	conn, err := guest.dial("tcp", "", serviceIPv4+":7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(roundTrip(conn, 64<<10)).To(g.Succeed())

	_, err = guest.dial("tcp", "", "10.1.255.2:7")
	gt.Expect(err).To(g.HaveOccurred())

	var denied chaindrive.DropEvent

	gt.Eventually(func() string {
		select {
		case denied = <-received:
		default:
		}

		return denied.Reason
	}, 5*time.Second).Should(g.Equal("out_drop_denied"))
	gt.Expect(denied.Direction).To(g.Equal("out"))
	gt.Expect(denied.Protocol).To(g.Equal(uint8(protoTCP)))
	gt.Expect(denied.Source.Addr().String()).To(g.Equal("10.1.0.5"))
	gt.Expect(denied.Destination.String()).To(g.Equal("10.1.255.2:7"))
	gt.Expect(denied.Time).To(g.BeTemporally("~", time.Now(), 10*time.Second))

	// A connection that a peer opens to the guest is a flow.
	peer, err := dialVRF("vrf-a", "10.1.0.5:7000")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(roundTrip(peer, 64<<10)).To(g.Succeed())

	state, err := chaindrive.ReadPinnedLink(spec.PinDir)
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(state.FlowCapacity).To(g.BeNumerically(">", 0))

	local := peer.LocalAddr().(*net.TCPAddr)
	gt.Expect(state.Flows).To(g.ContainElement(g.And(
		g.HaveField("Protocol", uint8(protoTCP)),
		g.HaveField("Guest", netip.MustParseAddrPort("10.1.0.5:7000")),
		g.HaveField("Peer", netip.AddrPortFrom(netip.MustParseAddr(local.IP.String()).Unmap(), uint16(local.Port))),
		g.HaveField("Idle", g.BeNumerically("<", 5*time.Second)),
	)))
	gt.Expect(state.Counters.OutBytes).To(g.BeNumerically(">=", 64<<10), "the bytes that the guest sent")
	gt.Expect(state.Counters.InBytes).To(g.BeNumerically(">=", 64<<10), "the bytes that the guest got")
	gt.Expect(state.Counters.ByName()).To(g.HaveKeyWithValue("out_drop_denied", state.Counters.OutDropDenied))

	// A flood of drops in a second goes past the budget of events.
	gt.Expect(inNetns(guest.guest, func() error {
		udp, err := net.Dial("udp", "10.1.255.2:9")
		if err != nil {
			return err
		}
		defer udp.Close()

		for range 2000 {
			_, _ = udp.Write([]byte("flood"))
		}

		return nil
	})).To(g.Succeed())

	gt.Eventually(func() uint64 {
		state, _ := chaindrive.ReadPinnedLink(spec.PinDir)

		return state.Counters.EventSkipped
	}, 5*time.Second).Should(g.BeNumerically(">", 0))
}

// TestLink_observeTheMasquerade reads the connections of a guest through the masquerade from
// its pins: the port of the masquerade, the remote, and how long since their last packet.
func TestLink_observeTheMasquerade(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)
	in := newInternet(t)

	pinDir := filepath.Join(pinRoot(t), "_masquerade")
	m, err := chaindrive.NewMasquerade(chaindrive.MasqueradeSpec{
		Uplink: "up0", Address: netip.MustParseAddr(uplinkHost), VRF: "vrf-a", PinDir: pinDir,
	})
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = m.Delete() })

	guest := newVM(t, masqueradeSpec("nkvm1", "10.1.0.5", m))

	conn, err := guest.dial("tcp", "", internetServer+":7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(exchange(conn, 1024)).To(g.Succeed())

	remote := in.remote(t)

	primary, err := netlink.LinkByName("nkvm1")
	gt.Expect(err).NotTo(g.HaveOccurred())

	state, err := chaindrive.ReadPinnedMasquerade(pinDir, primary.Attrs().Index)
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(state.Capacity).To(g.BeNumerically(">", 0))
	gt.Expect(state.Entries).To(g.ContainElement(g.And(
		g.HaveField("Protocol", uint8(protoTCP)),
		g.HaveField("Guest", g.HaveField("Addr()", netip.MustParseAddr("10.1.0.5"))),
		g.HaveField("Remote", netip.MustParseAddrPort(internetServer+":7")),
		g.HaveField("Port", remote.Port()),
		g.HaveField("Idle", g.BeNumerically("<", 5*time.Second)),
	)))
	gt.Expect(state.Counters.NATIn).NotTo(g.BeZero())

	// The time since the last packet starts again with each packet.
	time.Sleep(1500 * time.Millisecond)
	gt.Expect(exchange(conn, 1024)).To(g.Succeed())

	state, err = chaindrive.ReadPinnedMasquerade(pinDir, primary.Attrs().Index)
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(state.Entries).To(g.ContainElement(g.And(
		g.HaveField("Remote", netip.MustParseAddrPort(internetServer+":7")),
		g.HaveField("Idle", g.BeNumerically("<", time.Second)),
	)), "refreshed by the last exchange")

	other, err := chaindrive.ReadPinnedMasquerade(pinDir, primary.Attrs().Index+1000)
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(other.Entries).To(g.BeEmpty(), "the connections of another link")
}
