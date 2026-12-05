package chaindrive_test

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	g "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// The segment of the bridged tests: a bridge with a router in a namespace of its own.
const (
	segmentRouter  = "10.2.0.1"
	segmentRouter6 = "2001:db8:2::1"
	floodMAC       = "02:aa:bb:cc:dd:ee"
)

// newSegment makes the bridge br0 with an MTU, and a router on it in a namespace, with an
// echo server on port 7 of each of its addresses.
func newSegment(t *testing.T, mtu int) *os.File {
	t.Helper()

	gt := g.NewWithT(t)

	bridge := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0", MTU: mtu}}
	gt.Expect(netlink.LinkAdd(bridge)).To(g.Succeed())
	gt.Expect(netlink.LinkSetUp(bridge)).To(g.Succeed())

	router := newNetns(t)
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "br-r0", MTU: mtu, MasterIndex: bridge.Attrs().Index},
		PeerName:  "r0", PeerNamespace: netlink.NsFd(router.Fd()),
	}
	gt.Expect(netlink.LinkAdd(veth)).To(g.Succeed())
	gt.Expect(netlink.LinkSetUp(veth)).To(g.Succeed())

	gt.Expect(inNetns(router, func() error {
		for _, name := range []string{"lo", "r0"} {
			device, err := netlink.LinkByName(name)
			if err != nil {
				return err
			}

			if err := netlink.LinkSetUp(device); err != nil {
				return err
			}
		}

		r0, err := netlink.LinkByName("r0")
		if err != nil {
			return err
		}

		for _, addr := range []string{segmentRouter + "/24", segmentRouter6 + "/64"} {
			parsed, err := netlink.ParseAddr(addr)
			if err != nil {
				return err
			}

			parsed.Flags = unix.IFA_F_NODAD
			if err := netlink.AddrAdd(r0, parsed); err != nil {
				return err
			}
		}

		for _, addr := range []string{segmentRouter, "[" + segmentRouter6 + "]"} {
			listener, err := net.Listen("tcp", addr+":7")
			if err != nil {
				return err
			}

			t.Cleanup(func() { _ = listener.Close() })
			echo(listener, "")
		}

		return nil
	})).To(g.Succeed())

	return router
}

func bridgedGuest(name string, mac net.HardwareAddr, addresses ...string) chaindrive.Spec {
	spec := guestSpec(name, "", addresses...)
	spec.Bridge = "br0"
	spec.GuestMAC = mac

	return spec
}

var secondMAC = net.HardwareAddr{0x02, 0xaa, 0, 0, 0, 0x06}

// reaches dials address from the guest and checks a round trip.
func (v *vm) reaches(address string) error {
	conn, err := v.dial("tcp", "", address)
	if err != nil {
		return err
	}
	defer conn.Close()

	return roundTrip(conn, 256<<10)
}

// TestLink_bridged puts two guests on a bridge with a router: each reaches the router and the
// other guest over IPv4 and IPv6, through the ARP and neighbour discovery of the segment,
// with bulk TCP; an address that is not the guest's reaches nobody and the router does not
// learn it; a frame that the bridge floods for another MAC does not reach a guest; and the
// devices of a link take the MTU of the bridge.
func TestLink_bridged(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	router := newSegment(t, 9000)

	first := newVM(t, bridgedGuest("nkvm1", guestMAC, "10.2.0.5", "2001:db8:2::5"))
	second := newVM(t, bridgedGuest("nkvm2", secondMAC, "10.2.0.6", "2001:db8:2::6"))
	sink(second.listen(":9"))

	primary, err := netlink.LinkByName("nkvm1")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(primary.Attrs().MTU).To(g.Equal(9000), "the MTU of the bridge")

	addrs, err := netlink.AddrList(primary, netlink.FAMILY_ALL)
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(addrs).To(g.BeEmpty(), "a port of the bridge has no address of the host")

	bridge, err := netlink.LinkByName("br0")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(bridge.Attrs().MTU).To(g.Equal(9000), "a port does not lower the MTU of the bridge")

	for _, address := range []string{segmentRouter + ":7", "[" + segmentRouter6 + "]:7"} {
		gt.Eventually(func() error { return first.reaches(address) }, 5*time.Second).Should(g.Succeed(), address)
	}

	for _, address := range []string{"10.2.0.6:9", "[2001:db8:2::6]:9"} {
		gt.Eventually(func() error {
			conn, err := first.dial("tcp", "", address)
			if err != nil {
				return err
			}

			_, err = send(conn, 1<<20)

			return err
		}, 5*time.Second).Should(g.Succeed(), "the other guest at "+address)
	}

	gt.Expect(first.counters()).To(g.SatisfyAll(
		g.HaveField("OutPassNeighbour", g.BeNumerically(">", 0)),
		g.HaveField("OutDropNeighbour", uint64(0)),
	))

	// An address that the link does not know: its IP is dropped, and so is an ARP request
	// that claims it, which the router would otherwise learn the guest's MAC for.
	first.addGuestAddress("10.2.0.9")

	_, err = first.dial("tcp", "10.2.0.9", segmentRouter+":7")
	gt.Expect(err).To(g.HaveOccurred())
	gt.Expect(first.counters().OutDropSource).NotTo(g.BeZero())

	_, err = first.vmm.Write(ethFrame(broadcastMAC, guestMAC, etherTypeARP, arpPacket(1, guestMAC, "10.2.0.9", segmentRouter)))
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Eventually(func() uint64 { return first.counters().OutDropNeighbour }).Should(g.Equal(uint64(1)), "its ARP")

	gt.Expect(inNetns(router, func() error {
		neighbours, err := netlink.NeighList(0, netlink.FAMILY_V4)
		if err != nil {
			return err
		}

		for _, neighbour := range neighbours {
			if neighbour.IP.Equal(net.ParseIP("10.2.0.9")) && neighbour.HardwareAddr != nil {
				return fmt.Errorf("the router learned %s at %s", neighbour.IP, neighbour.HardwareAddr)
			}
		}

		return nil
	})).To(g.Succeed())

	// The router sends to a MAC that the bridge has not learned, which it floods.
	before := second.counters().InDropL2
	gt.Expect(inNetns(router, func() error {
		r0, err := netlink.LinkByName("r0")
		if err != nil {
			return err
		}

		mac, _ := net.ParseMAC(floodMAC)
		if err := netlink.NeighAdd(&netlink.Neigh{
			LinkIndex: r0.Attrs().Index, IP: net.ParseIP("10.2.0.77"), HardwareAddr: mac,
			State: netlink.NUD_PERMANENT, Family: netlink.FAMILY_V4,
		}); err != nil {
			return err
		}

		conn, err := net.Dial("udp", "10.2.0.77:9")
		if err != nil {
			return err
		}
		defer conn.Close()

		_, err = conn.Write([]byte("flood"))

		return err
	})).To(g.Succeed())
	gt.Eventually(func() uint64 { return second.counters().InDropL2 }).Should(g.BeNumerically(">", before))
}

// TestLink_bridgedAdoption pins a bridged link and adopts it: a bridge made again since gets
// the primary back, and a spec of a routed link does not adopt it.
func TestLink_bridgedAdoption(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	newSegment(t, 1500)
	addVRF(t, "vrf-a", 10)

	spec := bridgedGuest("nkvm1", guestMAC, "10.2.0.5")
	spec.PinDir = filepath.Join(pinRoot(t), "vm1")
	guest := newVM(t, spec)

	gt.Eventually(func() error { return guest.reaches(segmentRouter + ":7") }, 5*time.Second).Should(g.Succeed())
	gt.Expect(guest.link.Close()).To(g.Succeed())

	spec.Namespace = guest.spec.Namespace

	routed := spec
	routed.Bridge, routed.VRF = "", "vrf-a"
	_, err := chaindrive.Adopt(routed)
	gt.Expect(err).To(g.HaveOccurred(), "a bridged link is not adopted as a routed one")

	// Nor a routed link as a bridged one.
	other := guestSpec("nkvm2", "vrf-a", "10.1.0.6")
	other.PinDir = filepath.Join(pinRoot(t), "vm2")
	routedGuest := newVM(t, other)
	gt.Expect(routedGuest.link.Close()).To(g.Succeed())

	other.Namespace = routedGuest.spec.Namespace
	other.VRF, other.Bridge = "", "br0"
	_, err = chaindrive.Adopt(other)
	gt.Expect(err).To(g.HaveOccurred(), "a routed link is not adopted as a bridged one")

	// The bridge loses its ports, as when it is made again.
	primary, err := netlink.LinkByName("nkvm1")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(netlink.LinkSetNoMaster(primary)).To(g.Succeed())

	adopted, err := chaindrive.Adopt(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = adopted.Delete() })

	primary, err = netlink.LinkByName("nkvm1")
	gt.Expect(err).NotTo(g.HaveOccurred())

	bridge, err := netlink.LinkByName("br0")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(primary.Attrs().MasterIndex).To(g.Equal(bridge.Attrs().Index), "back on the bridge")
	gt.Eventually(func() error { return guest.reaches(segmentRouter + ":7") }, 5*time.Second).Should(g.Succeed())
}

// TestLink_bridgedLimitsTheBandwidth limits what a guest on a bridge sends and gets to 8
// Mbit/s each: 2 MiB takes about two seconds either way, through the pacing of tap_in and
// guest_in_l2.
func TestLink_bridgedLimitsTheBandwidth(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	router := newSegment(t, 1500)

	var routerSink net.Listener

	gt.Expect(inNetns(router, func() error {
		var err error
		routerSink, err = net.Listen("tcp", segmentRouter+":9")

		return err
	})).To(g.Succeed())
	t.Cleanup(func() { _ = routerSink.Close() })
	sink(routerSink)

	spec := bridgedGuest("nkvm1", guestMAC, "10.2.0.5")
	spec.Limits = &chaindrive.Limits{OutBitsPerSecond: 8 << 20, InBitsPerSecond: 8 << 20}
	guest := newVM(t, spec)
	sink(guest.listen("10.2.0.5:9"))

	const size = 2 << 20

	var out time.Duration

	gt.Eventually(func() error {
		conn, err := guest.dial("tcp", "", segmentRouter+":9")
		if err != nil {
			return err
		}

		out, err = send(conn, size)

		return err
	}, 10*time.Second).Should(g.Succeed())
	gt.Expect(out).To(g.BeNumerically("~", 2*time.Second, 700*time.Millisecond), "what the guest sends")

	var in time.Duration

	gt.Expect(inNetns(router, func() error {
		conn, err := net.Dial("tcp", "10.2.0.5:9")
		if err != nil {
			return err
		}

		in, err = send(conn, size)

		return err
	})).To(g.Succeed())
	gt.Expect(in).To(g.BeNumerically("~", 2*time.Second, 700*time.Millisecond), "what the guest gets")
}

// TestLink_bridgedPairDropsWithoutItsPrograms checks that a bridged pair drops traffic
// without its programs: what the guest sends reaches nobody once the policy programs are gone.
func TestLink_bridgedPairDropsWithoutItsPrograms(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	newSegment(t, 1500)
	guest := newVM(t, bridgedGuest("nkvm1", guestMAC, "10.2.0.5"))
	gt.Eventually(func() error { return guest.reaches(segmentRouter + ":7") }, 5*time.Second).Should(g.Succeed())

	gt.Expect(chaindrive.DetachPolicy(guest.link)).To(g.Succeed())
	gt.Expect(guest.reaches(segmentRouter + ":7")).NotTo(g.Succeed())
}
