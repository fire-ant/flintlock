package chaindrive_test

import (
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	g "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// The internet of the masquerade tests: a namespace behind the uplink of the host, with a
// server at a public address, which the egress mode internet lets through.
const (
	uplinkHost     = "192.0.2.1"
	uplinkInternet = "192.0.2.2"
	internetServer = "9.9.9.9"
)

type internet struct {
	udp     net.PacketConn
	remotes chan string
	// netns is the namespace of the internet.
	netns *os.File
}

// newInternet makes the uplink up0 of the host and the namespace behind it, with a TCP and a
// UDP echo server at internetServer that report the address that each connection came from.
func newInternet(t *testing.T) *internet {
	t.Helper()

	gt := g.NewWithT(t)
	inet := newNetns(t)

	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "up0"}, PeerName: "wan0"}
	gt.Expect(netlink.LinkAdd(veth)).To(g.Succeed())

	wan, err := netlink.LinkByName("wan0")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(netlink.LinkSetNsFd(wan, int(inet.Fd()))).To(g.Succeed())

	up, err := netlink.LinkByName("up0")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(netlink.AddrAdd(up, &netlink.Addr{IPNet: ipnet(uplinkHost + "/24")})).To(g.Succeed())
	gt.Expect(netlink.LinkSetUp(up)).To(g.Succeed())
	gt.Expect(netlink.RouteAdd(&netlink.Route{Gw: net.ParseIP(uplinkInternet)})).To(g.Succeed())

	gt.Expect(inNetns(inet, func() error {
		for name, addr := range map[string]string{"wan0": uplinkInternet + "/24", "lo": internetServer + "/32"} {
			device, err := netlink.LinkByName(name)
			if err != nil {
				return err
			}

			if err := netlink.AddrAdd(device, &netlink.Addr{IPNet: ipnet(addr)}); err != nil {
				return err
			}

			if err := netlink.LinkSetUp(device); err != nil {
				return err
			}
		}

		return nil
	})).To(g.Succeed())

	// The VRF of the guests drops what it does not route, and the masquerade takes that.
	for _, dst := range []string{"0.0.0.0/0", "::/0"} {
		gt.Expect(netlink.RouteAdd(&netlink.Route{
			Dst: ipnet(dst), Table: 10, Type: unix.RTN_UNREACHABLE, Priority: 4278198272,
		})).To(g.Succeed())
	}

	// With CHAINDRIVE_TEST_UPLINK_FILTER set, an empty filter is on the uplink, so that the tests
	// of the masquerade show that it changes nothing.
	if os.Getenv("CHAINDRIVE_TEST_UPLINK_FILTER") != "" {
		filter, err := chaindrive.NewFilter(chaindrive.FilterSpec{
			Uplink: "up0", Mode: chaindrive.FilterMode(os.Getenv("CHAINDRIVE_TEST_UPLINK_FILTER")),
			PinDir: filepath.Join(pinRoot(t), "_filter-up0"),
		})
		gt.Expect(err).NotTo(g.HaveOccurred())
		t.Cleanup(func() { _ = filter.Delete() })
	}

	in := &internet{remotes: make(chan string, 64), netns: inet}

	var (
		tcp net.Listener
		udp net.PacketConn
	)

	gt.Expect(inNetns(inet, func() error {
		var err error
		if tcp, err = net.Listen("tcp", internetServer+":7"); err != nil {
			return err
		}

		udp, err = net.ListenPacket("udp", internetServer+":7")

		return err
	})).To(g.Succeed())

	t.Cleanup(func() { _ = tcp.Close(); _ = udp.Close() })

	in.udp = udp

	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}

			in.remotes <- conn.RemoteAddr().String()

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

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}

			in.remotes <- addr.String()
			_, _ = udp.WriteTo(buf[:n], addr)
		}
	}()

	return in
}

func ipnet(cidr string) *net.IPNet {
	prefix := netip.MustParsePrefix(cidr)

	return &net.IPNet{IP: prefix.Addr().AsSlice(), Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen())}
}

func (in *internet) remote(t *testing.T) netip.AddrPort {
	t.Helper()

	select {
	case remote := <-in.remotes:
		return netip.MustParseAddrPort(remote)
	case <-time.After(5 * time.Second):
		t.Fatal("the server saw no connection")

		return netip.AddrPort{}
	}
}

func newMasquerade(t *testing.T) *chaindrive.Masquerade {
	t.Helper()

	m, err := chaindrive.NewMasquerade(chaindrive.MasqueradeSpec{
		Uplink: "up0", Address: netip.MustParseAddr(uplinkHost), VRF: "vrf-a", PinDir: filepath.Join(pinRoot(t), "_masquerade"),
	})
	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = m.Delete() })

	return m
}

func masqueradeSpec(name, address string, m *chaindrive.Masquerade) chaindrive.Spec {
	spec := ordinarySpec(name, address)
	spec.Masquerade = m
	spec.Egress = &chaindrive.EgressPolicy{Mode: chaindrive.EgressInternet}

	return spec
}

// TestLink_masquerade sends TCP, UDP and ping from a guest in internet mode to a server
// behind the uplink: the server sees the address of the masquerade, on a port outside the
// ephemeral ports of the host, whose address it is, and the replies reach the guest.
func TestLink_masquerade(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)
	in := newInternet(t)
	m := newMasquerade(t)
	guest := newVM(t, masqueradeSpec("nkvm1", "10.1.0.5", m))

	conn, err := guest.dial("tcp", "", internetServer+":7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(roundTrip(conn, 4<<20)).To(g.Succeed(), "4 MiB of TCP through the masquerade")

	remote := in.remote(t)
	gt.Expect(remote.Addr().String()).To(g.Equal(uplinkHost), "the server sees the masquerade")
	gt.Expect(remote.Port()).To(g.BeNumerically(">", 60999), "outside the ephemeral ports of the host")

	udp, err := guest.dial("udp", "", internetServer+":7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(roundTrip(udp, 512)).To(g.Succeed(), "UDP through the masquerade")
	gt.Expect(in.remote(t).Addr().String()).To(g.Equal(uplinkHost))

	gt.Expect(inNetns(guest.guest, func() error {
		return exec.Command("ping", "-c", "2", "-W", "2", internetServer).Run()
	})).To(g.Succeed(), "ping through the masquerade")

	counters := guest.counters()
	gt.Expect(counters.NATOut).NotTo(g.BeZero())
	gt.Expect(counters.NATDrop).To(g.BeZero())

	uplink, err := m.Counters()
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(uplink.NATIn).NotTo(g.BeZero())

	// The host keeps its own traffic: a connection of the host to the server is not taken.
	conn, err = net.DialTimeout("tcp", internetServer+":7", 2*time.Second)
	gt.Expect(err).NotTo(g.HaveOccurred(), "the host itself, through the uplink")
	gt.Expect(roundTrip(conn, 1024)).To(g.Succeed())
}

// TestLink_masqueradeIsolates checks that internet mode keeps guests of a masquerade off the
// network of the uplink, other guests and the host.
func TestLink_masqueradeIsolates(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)
	newInternet(t)
	m := newMasquerade(t)
	first := newVM(t, masqueradeSpec("nkvm1", "10.1.0.5", m))
	second := newVM(t, masqueradeSpec("nkvm2", "10.1.0.6", m))
	echo(second.listen("10.1.0.6:7000"), "")

	for _, remote := range []string{uplinkInternet + ":7", "10.1.0.6:7000", uplinkHost + ":22"} {
		conn, err := first.dial("tcp", "", remote)
		if err == nil {
			_ = conn.Close()
		}

		gt.Expect(err).To(g.HaveOccurred(), remote)
	}

	gt.Expect(first.counters().OutDropDenied).To(g.BeNumerically(">=", 3))
}

// TestLink_masqueradeMapsEachGuest sends from two guests with the same source port: the
// server sees two ports of the masquerade.
func TestLink_masqueradeMapsEachGuest(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)
	in := newInternet(t)
	m := newMasquerade(t)

	ports := map[uint16]bool{}

	for i, address := range []string{"10.1.0.5", "10.1.0.6"} {
		guest := newVM(t, masqueradeSpec("nkvm"+strconv.Itoa(i), address, m))

		conn, err := guest.dial("udp", address+":40000", internetServer+":7")
		gt.Expect(err).NotTo(g.HaveOccurred())
		gt.Expect(roundTrip(conn, 64)).To(g.Succeed())

		ports[in.remote(t).Port()] = true
	}

	gt.Expect(ports).To(g.HaveLen(2), "a port of the masquerade for each guest")
}

// TestLink_masqueradeForgets forgets the connections of a link, through the masquerade and
// through its pins alone, as a detach does without the uplink: a late reply of the server
// to the port of the masquerade no longer reaches the guest.
func TestLink_masqueradeForgets(t *testing.T) {
	for _, tc := range []struct {
		name   string
		forget func(m *chaindrive.Masquerade, pinDir string, primary int) error
	}{
		{"held", func(m *chaindrive.Masquerade, _ string, primary int) error { return m.Forget(primary) }},
		{"pinned", func(_ *chaindrive.Masquerade, pinDir string, primary int) error {
			return chaindrive.ForgetPinned(pinDir, primary)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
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

			conn, err := guest.dial("udp", "", internetServer+":7")
			gt.Expect(err).NotTo(g.HaveOccurred())
			gt.Expect(exchange(conn, 64)).To(g.Succeed())

			port := in.remote(t).Port()

			primary, err := netlink.LinkByName("nkvm1")
			gt.Expect(err).NotTo(g.HaveOccurred())
			gt.Expect(tc.forget(m, pinDir, primary.Attrs().Index)).To(g.Succeed())

			before, err := m.Counters()
			gt.Expect(err).NotTo(g.HaveOccurred())

			// The server answers late, from its own socket, to the port that the masquerade used.
			_, err = in.udp.WriteTo([]byte("late"), &net.UDPAddr{IP: net.ParseIP(uplinkHost), Port: int(port)})
			gt.Expect(err).NotTo(g.HaveOccurred())

			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			_, err = conn.Read(make([]byte, 64))
			gt.Expect(err).To(g.HaveOccurred(), "the late reply reached the guest")

			gt.Eventually(func() uint64 {
				after, _ := m.Counters()

				return after.NATInMiss
			}).Should(g.BeNumerically(">", before.NATInMiss))
		})
	}
}

// TestLink_masqueradeBuiltAgain builds the masquerade again, with new maps, as after its
// uplink was made again, and adopts a link of the same programs: the link takes the maps of
// the new masquerade, and its guest reaches the server through it.
func TestLink_masqueradeBuiltAgain(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)
	newInternet(t)

	root := pinRoot(t)
	spec := chaindrive.MasqueradeSpec{
		Uplink: "up0", Address: netip.MustParseAddr(uplinkHost), VRF: "vrf-a", PinDir: filepath.Join(root, "_masquerade"),
	}

	first, err := chaindrive.NewMasquerade(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())

	linkSpec := masqueradeSpec("nkvm1", "10.1.0.5", first)
	linkSpec.PinDir = filepath.Join(root, "vm1")
	guest := newVM(t, linkSpec)

	conn, err := guest.dial("tcp", "", internetServer+":7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(exchange(conn, 1024)).To(g.Succeed())
	_ = conn.Close()

	gt.Expect(first.Delete()).To(g.Succeed())

	again, err := chaindrive.NewMasquerade(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = again.Delete() })

	gt.Expect(guest.link.Close()).To(g.Succeed())

	linkSpec.Namespace = guest.spec.Namespace
	linkSpec.Masquerade = again
	adopted, err := chaindrive.Adopt(linkSpec)
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = adopted.Delete() })

	conn, err = guest.dial("tcp", "", internetServer+":7")
	gt.Expect(err).NotTo(g.HaveOccurred(), "a connection through the masquerade built again")
	gt.Expect(exchange(conn, 1<<20)).To(g.Succeed())
}

// TestLink_masqueradeKeepsConnections releases and adopts the masquerade, and upgrades the
// programs of the link, with a connection open through the masquerade: it keeps going.
func TestLink_masqueradeKeepsConnections(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)
	newInternet(t)

	root := pinRoot(t)
	spec := chaindrive.MasqueradeSpec{
		Uplink: "up0", Address: netip.MustParseAddr(uplinkHost), VRF: "vrf-a", PinDir: filepath.Join(root, "_masquerade"),
	}

	m, err := chaindrive.NewMasquerade(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())

	restore := chaindrive.SetProgramVersion()
	linkSpec := masqueradeSpec("nkvm1", "10.1.0.5", m)
	linkSpec.PinDir = filepath.Join(root, "vm1")
	guest := newVM(t, linkSpec)
	restore()

	conn, err := guest.dial("tcp", "", internetServer+":7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(exchange(conn, 1<<20)).To(g.Succeed())

	gt.Expect(m.Close()).To(g.Succeed())

	adopted, err := chaindrive.NewMasquerade(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = adopted.Delete() })

	gt.Expect(guest.link.Close()).To(g.Succeed())

	linkSpec.Namespace = guest.spec.Namespace
	linkSpec.Masquerade = adopted
	upgraded, err := chaindrive.Adopt(linkSpec)
	gt.Expect(err).NotTo(g.HaveOccurred())

	gt.Expect(exchange(conn, 1<<20)).To(g.Succeed(), "the connection through the masquerade after both were taken over")
	gt.Expect(upgraded.Delete()).To(g.Succeed())
}

// TestLink_masqueradeLeavesTheVRF sends from a guest of a masquerade to a public address that
// the VRF of the guest routes, as it would the guests of another host, while the main table
// routes everything out of the uplink: the packets stay in the VRF, from the address of the
// guest, and nothing goes through the masquerade.
func TestLink_masqueradeLeavesTheVRF(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	const (
		fabricHost = "198.51.100.1"
		fabricPeer = "198.51.100.2"
		fabricDest = "8.8.4.4"
	)

	addVRF(t, "vrf-a", 10)
	newInternet(t)
	m := newMasquerade(t)

	fabric := newNetns(t)
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "fab0"}, PeerName: "fab1"}
	gt.Expect(netlink.LinkAdd(veth)).To(g.Succeed())

	peer, err := netlink.LinkByName("fab1")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(netlink.LinkSetNsFd(peer, int(fabric.Fd()))).To(g.Succeed())

	vrf, err := netlink.LinkByName("vrf-a")
	gt.Expect(err).NotTo(g.HaveOccurred())

	host, err := netlink.LinkByName("fab0")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(netlink.LinkSetMaster(host, vrf)).To(g.Succeed())
	gt.Expect(netlink.AddrAdd(host, &netlink.Addr{IPNet: ipnet(fabricHost + "/30")})).To(g.Succeed())
	gt.Expect(netlink.LinkSetUp(host)).To(g.Succeed())
	gt.Expect(netlink.RouteAdd(&netlink.Route{
		Dst: ipnet(fabricDest + "/32"), Gw: net.ParseIP(fabricPeer), LinkIndex: host.Attrs().Index, Table: 10,
	})).To(g.Succeed())

	var listener net.Listener

	gt.Expect(inNetns(fabric, func() error {
		for name, addr := range map[string]string{"fab1": fabricPeer + "/30", "lo": fabricDest + "/32"} {
			device, err := netlink.LinkByName(name)
			if err != nil {
				return err
			}

			if err := netlink.AddrAdd(device, &netlink.Addr{IPNet: ipnet(addr)}); err != nil {
				return err
			}

			if err := netlink.LinkSetUp(device); err != nil {
				return err
			}
		}

		if err := netlink.RouteAdd(&netlink.Route{Gw: net.ParseIP(fabricHost)}); err != nil {
			return err
		}

		listener, err = net.Listen("tcp", fabricDest+":7")

		return err
	})).To(g.Succeed())
	t.Cleanup(func() { _ = listener.Close() })

	remotes := make(chan string, 1)

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}

		remotes <- conn.RemoteAddr().String()

		_, _ = io.Copy(conn, conn)
		_ = conn.Close()
	}()

	guest := newVM(t, masqueradeSpec("nkvm1", "10.1.0.5", m))

	conn, err := guest.dial("tcp", "", fabricDest+":7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(roundTrip(conn, 1<<20)).To(g.Succeed())

	select {
	case remote := <-remotes:
		gt.Expect(netip.MustParseAddrPort(remote).Addr().String()).To(g.Equal("10.1.0.5"), "the address of the guest")
	case <-time.After(5 * time.Second):
		t.Fatal("the peer in the VRF saw no connection")
	}

	gt.Expect(guest.counters().NATOut).To(g.BeZero())
}

// TestMasquerade_rebuiltKeepsConnections builds the masquerade again over one pinned at an
// older layout, as an upgrade that changes the masquerade does: it shares the maps of the
// connections, so a connection of a guest through it, and the link that translates it, keep
// working.
func TestMasquerade_rebuiltKeepsConnections(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	shared, err := rebuildUnder(t, chaindrive.MasqueradeLayoutVersion()-1)
	g.NewWithT(t).Expect(shared).To(g.BeTrue(), "the NAT maps are the ones before")
	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred(), "the connection through the masquerade built again")
}

// TestMasquerade_rebuiltOverANewerLayout builds the masquerade again over one pinned at a
// newer layout, whose maps this version may not read: it gets new maps, and the connection
// of a guest through the old one is lost.
func TestMasquerade_rebuiltOverANewerLayout(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	shared, err := rebuildUnder(t, chaindrive.MasqueradeLayoutVersion()+1)
	g.NewWithT(t).Expect(shared).To(g.BeFalse(), "new NAT maps")
	g.NewWithT(t).Expect(err).To(g.HaveOccurred(), "the connection through the masquerade built again")
}

// rebuildUnder pins a masquerade at a layout, opens a connection of a guest through it, and
// builds the masquerade again at the layout of this version. It checks that the masquerade
// was built again, with one program on the uplink, and returns whether the NAT maps are the
// ones before, and the error of the connection after it.
func rebuildUnder(t *testing.T, layout uint64) (bool, error) {
	t.Helper()

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)
	newInternet(t)

	spec := chaindrive.MasqueradeSpec{
		Uplink: "up0", Address: netip.MustParseAddr(uplinkHost), VRF: "vrf-a", PinDir: filepath.Join(pinRoot(t), "_masquerade"),
	}

	restore := chaindrive.SetMasqueradeLayoutVersion(layout)
	m, err := chaindrive.NewMasquerade(spec)
	restore()
	gt.Expect(err).NotTo(g.HaveOccurred())

	guest := newVM(t, masqueradeSpec("nkvm1", "10.1.0.5", m))

	conn, err := guest.dial("tcp", "", internetServer+":7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(exchange(conn, 1024)).To(g.Succeed())

	config, natIn := pinnedMapID(t, spec.PinDir, "map_masq_config"), pinnedMapID(t, spec.PinDir, "map_nat_in")
	gt.Expect(m.Close()).To(g.Succeed())

	rebuilt, err := chaindrive.NewMasquerade(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = rebuilt.Delete() })

	gt.Expect(pinnedMapID(t, spec.PinDir, "map_masq_config")).NotTo(g.Equal(config), "the masquerade is built again")

	up, err := netlink.LinkByName("up0")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(programsOn(t, up.Attrs().Index, ebpf.AttachTCXIngress)).To(g.Equal(1), "the old program is gone")

	shared := pinnedMapID(t, spec.PinDir, "map_nat_in") == natIn

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	return shared, exchange(conn, 1<<16)
}

// pinnedMapID returns the ID of the map pinned in a directory under a name.
func pinnedMapID(t *testing.T, dir, name string) ebpf.MapID {
	t.Helper()

	m, err := ebpf.LoadPinnedMap(filepath.Join(dir, name), &ebpf.LoadPinOptions{ReadOnly: true})
	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())

	defer m.Close()

	info, err := m.Info()
	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())

	id, _ := info.ID()

	return id
}

// TestLink_masqueradeOutlivesALinkLayout takes the masquerade over after the layout of links
// changed, as an upgrade that changes links does: its layout is its own, so it is adopted
// with its connections, not built again.
func TestLink_masqueradeOutlivesALinkLayout(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)
	newInternet(t)

	spec := chaindrive.MasqueradeSpec{
		Uplink: "up0", Address: netip.MustParseAddr(uplinkHost), VRF: "vrf-a", PinDir: filepath.Join(pinRoot(t), "_masquerade"),
	}

	m, err := chaindrive.NewMasquerade(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())

	guest := newVM(t, masqueradeSpec("nkvm1", "10.1.0.5", m))

	conn, err := guest.dial("tcp", "", internetServer+":7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(exchange(conn, 1024)).To(g.Succeed())
	gt.Expect(m.Close()).To(g.Succeed())

	restore := chaindrive.SetLayoutVersion(99)
	adopted, err := chaindrive.NewMasquerade(spec)
	restore()
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = adopted.Delete() })

	gt.Expect(exchange(conn, 1<<20)).To(g.Succeed(), "the connection through the masquerade that was taken over")
}
