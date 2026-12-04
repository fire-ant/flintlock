package microvmlink_test

import (
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	g "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/microvmlink"
)

// The chained tests stand in for the main plugin of a CNI chain: they make
// the device in the namespace of a pod, as a CNI plugin would, and chain an
// adapter to it. A guest stack behind the tap then talks to a service on the
// host through the device.

var chainedServices = []string{"10.255.0.1", "2001:db8:ff::1"}

// As a main plugin with an overlay does, the default routes of the pod have
// room for the encapsulation.
const overlayMTU = 1400

// Kinds of device that a main plugin makes.
const (
	netkitL3 = "netkit L3"
	netkitL2 = "netkit L2"
	veth     = "veth"
)

// podAddress is an address of the pod and the gateway of its family.
type podAddress struct {
	addr, gateway string
}

// mainPlugin makes the device of a pod: a pair with "host0" on the host and
// "eth0" in the namespace of the pod, the addresses and routes of the pod,
// and routes to it on the host. Behind a device that carries Ethernet, the
// host end has the gateway addresses and answers neighbour discovery for
// them, as the ptp plugin does.
type mainPlugin struct {
	device string
	mtu    int
	addrs  []podAddress
}

func (p mainPlugin) l2() bool { return p.device != netkitL3 }

func (p mainPlugin) setUp(t *testing.T, netns *os.File) {
	t.Helper()

	gt := g.NewWithT(t)

	var pair netlink.Link

	switch p.device {
	case veth:
		pair = &netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: "host0", MTU: p.mtu},
			PeerName:  "eth0", PeerNamespace: netlink.NsFd(netns.Fd()),
		}
	default:
		mode := netlink.NETKIT_MODE_L3
		if p.device == netkitL2 {
			mode = netlink.NETKIT_MODE_L2
		}

		netkit := &netlink.Netkit{
			LinkAttrs: netlink.LinkAttrs{Name: "host0", MTU: p.mtu},
			Mode:      mode, Policy: netlink.NETKIT_POLICY_FORWARD, PeerPolicy: netlink.NETKIT_POLICY_FORWARD,
			Scrub: netlink.NETKIT_SCRUB_DEFAULT, PeerScrub: netlink.NETKIT_SCRUB_DEFAULT,
		}
		netkit.SetPeerAttrs(&netlink.LinkAttrs{Name: "eth0", MTU: p.mtu, Namespace: netlink.NsFd(netns.Fd())})
		pair = netkit
	}

	gt.Expect(netlink.LinkAdd(pair)).To(g.Succeed())

	host, err := netlink.LinkByName("host0")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(netlink.LinkSetUp(host)).To(g.Succeed())

	for _, a := range p.addrs {
		if p.l2() {
			gt.Expect(netlink.AddrAdd(host, hostAddr(a.gateway))).To(g.Succeed())
		}

		gt.Expect(netlink.RouteAdd(&netlink.Route{
			LinkIndex: host.Attrs().Index, Scope: netlink.SCOPE_LINK, Dst: hostNet(a.addr),
		})).To(g.Succeed())
	}

	gt.Expect(inNetns(netns, func() error {
		eth0, err := netlink.LinkByName("eth0")
		if err != nil {
			return err
		}

		if err := netlink.LinkSetUp(eth0); err != nil {
			return err
		}

		for _, a := range p.addrs {
			if err := netlink.AddrAdd(eth0, hostAddr(a.addr)); err != nil {
				return err
			}

			if err := netlink.RouteAdd(&netlink.Route{
				LinkIndex: eth0.Attrs().Index, Scope: netlink.SCOPE_LINK, Dst: hostNet(a.gateway),
			}); err != nil {
				return err
			}

			if err := netlink.RouteAdd(&netlink.Route{
				LinkIndex: eth0.Attrs().Index, Gw: net.ParseIP(a.gateway), MTU: overlayMTU,
			}); err != nil {
				return err
			}
		}

		return nil
	})).To(g.Succeed())
}

// hostAddr is a single address, without duplicate address detection.
func hostAddr(addr string) *netlink.Addr {
	return &netlink.Addr{IPNet: hostNet(addr), Flags: unix.IFA_F_NODAD}
}

func hostNet(addr string) *net.IPNet {
	ip := net.ParseIP(addr)
	bits := 128

	if ip.To4() != nil {
		ip, bits = ip.To4(), 32
	}

	return &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
}

// addServices puts the addresses of a service on the host, and echoes on
// port 7 of each.
func addServices(t *testing.T) {
	t.Helper()

	gt := g.NewWithT(t)

	gt.Expect(netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "svc0"}})).To(g.Succeed())
	svc, err := netlink.LinkByName("svc0")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(netlink.LinkSetUp(svc)).To(g.Succeed())

	for _, addr := range chainedServices {
		gt.Expect(netlink.AddrAdd(svc, hostAddr(addr))).To(g.Succeed())

		listener, err := net.Listen("tcp", net.JoinHostPort(addr, "7"))
		gt.Expect(err).NotTo(g.HaveOccurred())
		t.Cleanup(func() { _ = listener.Close() })
		echo(listener, "")
	}
}

// chainedGuest configures a guest stack from the configuration that the
// adapter reports, and relays its frames to the tap, as a VMM would.
func chainedGuest(t *testing.T, netns *os.File, config microvmlink.GuestConfig) *os.File {
	t.Helper()

	gt := g.NewWithT(t)
	guest := newNetns(t)

	gt.Expect(inNetns(guest, func() error {
		tap := &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}, Mode: netlink.TUNTAP_MODE_TAP, Flags: netlink.TUNTAP_NO_PI}
		if err := netlink.LinkAdd(tap); err != nil {
			return err
		}

		eth0, err := netlink.LinkByName("eth0")
		if err != nil {
			return err
		}

		for _, step := range []func() error{
			func() error { return netlink.LinkSetHardwareAddr(eth0, config.MAC) },
			func() error { return netlink.LinkSetMTU(eth0, config.MTU) },
			func() error { return netlink.LinkSetUp(eth0) },
		} {
			if err := step(); err != nil {
				return err
			}
		}

		for _, addr := range config.Addresses {
			if err := netlink.AddrAdd(eth0, &netlink.Addr{IPNet: &net.IPNet{
				IP: addr.Addr().AsSlice(), Mask: net.CIDRMask(addr.Bits(), addr.Addr().BitLen()),
			}, Flags: unix.IFA_F_NODAD}); err != nil {
				return err
			}
		}

		// The routes come on-link first, so they can be added in order.
		for _, route := range config.Routes {
			r := &netlink.Route{LinkIndex: eth0.Attrs().Index, MTU: route.MTU, Dst: &net.IPNet{
				IP: route.Destination.Addr().AsSlice(), Mask: net.CIDRMask(route.Destination.Bits(), route.Destination.Addr().BitLen()),
			}}
			if route.Gateway.IsValid() {
				r.Gw = route.Gateway.AsSlice()
			} else {
				r.Scope = netlink.SCOPE_LINK
			}

			if err := netlink.RouteAdd(r); err != nil {
				return err
			}
		}

		return nil
	})).To(g.Succeed())

	vmm, err := openTap(netns, microvmlink.DefaultTapName)
	gt.Expect(err).NotTo(g.HaveOccurred())

	guestTap, err := openTap(guest, "eth0")
	gt.Expect(err).NotTo(g.HaveOccurred())

	go relay(guestTap, vmm)
	go relay(vmm, guestTap)

	t.Cleanup(func() {
		_ = guestTap.Close()
		_ = vmm.Close()
	})

	return guest
}

// podAddresses lists the global addresses of eth0 in a namespace.
func podAddresses(t *testing.T, netns *os.File) []netip.Prefix {
	t.Helper()

	var prefixes []netip.Prefix

	g.NewWithT(t).Expect(inNetns(netns, func() error {
		eth0, err := netlink.LinkByName("eth0")
		if err != nil {
			return err
		}

		addrs, err := netlink.AddrList(eth0, netlink.FAMILY_ALL)
		if err != nil {
			return err
		}

		for _, addr := range addrs {
			ip, _ := netip.AddrFromSlice(addr.IP)
			// The kernel keeps the IPv6 link-local address of the device.
			if ip = ip.Unmap(); !(ip.Is6() && ip.IsLinkLocalUnicast()) {
				bits, _ := addr.Mask.Size()
				prefixes = append(prefixes, netip.PrefixFrom(ip, bits))
			}
		}

		return nil
	})).To(g.Succeed())

	return prefixes
}

func (p mainPlugin) prefixes() []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(p.addrs))
	for _, a := range p.addrs {
		addr := netip.MustParseAddr(a.addr)
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}

	return prefixes
}

func TestChain(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)

	tests := map[string]mainPlugin{
		"netkit pair in L3 mode": {netkitL3, 1500, []podAddress{{"10.2.0.5", "10.2.0.1"}, {"2001:db8:2::5", "2001:db8:2::1"}}},
		"netkit pair in L2 mode": {netkitL2, 1500, []podAddress{{"10.4.0.5", "10.4.0.1"}, {"2001:db8:4::5", "2001:db8:4::1"}}},
		"veth pair":              {veth, 1450, []podAddress{{"10.3.0.5", "10.3.0.1"}, {"2001:db8:3::5", "2001:db8:3::1"}}},
	}

	for name, plugin := range tests {
		t.Run(name, func(t *testing.T) {
			gt := g.NewWithT(t)

			addServices(t)
			t.Cleanup(func() {
				for _, name := range []string{"svc0", "host0"} {
					if device, err := netlink.LinkByName(name); err == nil {
						_ = netlink.LinkDel(device)
					}
				}
			})

			netns := newNetns(t)
			plugin.setUp(t, netns)

			adapter, err := microvmlink.Chain(microvmlink.ChainSpec{Namespace: netnsPath(netns), Device: "eth0"})
			gt.Expect(err).NotTo(g.HaveOccurred())
			t.Cleanup(func() { _ = adapter.Delete() })
			gt.Expect(adapter.Check()).To(g.Succeed())

			config := adapter.Guest()
			gt.Expect(config.Addresses).To(g.ConsistOf(plugin.prefixes()))
			gt.Expect(config.MTU).To(g.Equal(plugin.mtu))

			for _, route := range config.Routes {
				if route.Destination.Bits() == 0 {
					gt.Expect(route.MTU).To(g.Equal(overlayMTU), "the default routes keep the MTU of the main plugin")
				}
			}

			if plugin.l2() {
				var mac net.HardwareAddr
				gt.Expect(inNetns(netns, func() error {
					eth0, err := netlink.LinkByName("eth0")
					if err == nil {
						mac = eth0.Attrs().HardwareAddr
					}

					return err
				})).To(g.Succeed())
				gt.Expect(config.MAC).To(g.Equal(mac), "the guest takes the MAC of the device")
			}

			gt.Expect(podAddresses(t, netns)).To(g.BeEmpty(), "the namespace keeps no network of its own")

			gt.Expect(inNetns(netns, func() error {
				tap, err := netlink.LinkByName(microvmlink.DefaultTapName)
				if err == nil {
					g.NewWithT(t).Expect(tap.Attrs().MTU).To(g.Equal(plugin.mtu), "the tap has the MTU of the device")
				}

				return err
			})).To(g.Succeed())

			guest := chainedGuest(t, netns, config)

			for i, a := range plugin.addrs {
				// The guest reaches the service through the main plugin.
				var conn net.Conn
				gt.Expect(inNetns(guest, func() error {
					conn, err = (&net.Dialer{Timeout: refused}).Dial("tcp", net.JoinHostPort(chainedServices[i], "7"))

					return err
				})).To(g.Succeed(), "guest to %s", chainedServices[i])
				gt.Expect(roundTrip(conn, 1<<20)).To(g.Succeed())

				// The host reaches the guest.
				var listener net.Listener
				gt.Expect(inNetns(guest, func() error {
					listener, err = net.Listen("tcp", net.JoinHostPort(a.addr, "7000"))

					return err
				})).To(g.Succeed())
				t.Cleanup(func() { _ = listener.Close() })
				echo(listener, "")

				conn, err = (&net.Dialer{Timeout: refused}).Dial("tcp", net.JoinHostPort(a.addr, "7000"))
				gt.Expect(err).NotTo(g.HaveOccurred(), "host to %s", a.addr)
				gt.Expect(roundTrip(conn, 1<<20)).To(g.Succeed())
			}

			counters, err := adapter.Counters()
			gt.Expect(err).NotTo(g.HaveOccurred())
			gt.Expect(counters.TapForward).NotTo(g.BeZero())
			gt.Expect(counters.InForward).NotTo(g.BeZero())

			// Delete gives the device back its addresses and keeps the
			// device, which belongs to the main plugin.
			gt.Expect(adapter.Delete()).To(g.Succeed())
			gt.Expect(podAddresses(t, netns)).To(g.ConsistOf(plugin.prefixes()))
			gt.Expect(inNetns(netns, func() error {
				_, err := netlink.LinkByName(microvmlink.DefaultTapName)

				return err
			})).NotTo(g.Succeed(), "the tap was left behind")
		})
	}
}

func TestChain_options(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)

	cleanup := func(t *testing.T) {
		t.Helper()
		t.Cleanup(func() {
			if device, err := netlink.LinkByName("host0"); err == nil {
				_ = netlink.LinkDel(device)
			}
		})
	}

	ethernet := mainPlugin{veth, 1500, []podAddress{{"10.3.0.5", "10.3.0.1"}}}
	routed := mainPlugin{netkitL3, 1500, []podAddress{{"10.2.0.5", "10.2.0.1"}}}

	inPod := func(t *testing.T, netns *os.File, fn func(eth0 netlink.Link) error) {
		t.Helper()
		g.NewWithT(t).Expect(inNetns(netns, func() error {
			eth0, err := netlink.LinkByName("eth0")
			if err != nil {
				return err
			}

			return fn(eth0)
		})).To(g.Succeed())
	}

	t.Run("a tap that exists already", func(t *testing.T) {
		gt := g.NewWithT(t)
		cleanup(t)

		netns := newNetns(t)
		ethernet.setUp(t, netns)

		first, err := microvmlink.Chain(microvmlink.ChainSpec{Namespace: netnsPath(netns), Device: "eth0"})
		gt.Expect(err).NotTo(g.HaveOccurred())
		t.Cleanup(func() { _ = first.Delete() })

		// A second adapter on the same tap would share it, and its undo
		// would delete the tap of the first.
		_, err = microvmlink.Chain(microvmlink.ChainSpec{Namespace: netnsPath(netns), Device: "eth0"})
		gt.Expect(err).To(g.HaveOccurred())
		gt.Expect(first.Check()).To(g.Succeed(), "the failed chain changed the first adapter")
	})

	t.Run("a device without addresses", func(t *testing.T) {
		gt := g.NewWithT(t)
		cleanup(t)

		netns := newNetns(t)
		ethernet.setUp(t, netns)
		inPod(t, netns, func(eth0 netlink.Link) error { return netlink.AddrDel(eth0, hostAddr("10.3.0.5")) })

		_, err := microvmlink.Chain(microvmlink.ChainSpec{Namespace: netnsPath(netns), Device: "eth0"})
		gt.Expect(err).To(g.MatchError(microvmlink.ErrNoAddresses))
	})

	t.Run("a second Delete leaves a newer adapter alone", func(t *testing.T) {
		gt := g.NewWithT(t)
		cleanup(t)

		netns := newNetns(t)
		ethernet.setUp(t, netns)

		older, err := microvmlink.Chain(microvmlink.ChainSpec{Namespace: netnsPath(netns), Device: "eth0"})
		gt.Expect(err).NotTo(g.HaveOccurred())
		gt.Expect(older.Delete()).To(g.Succeed())

		newer, err := microvmlink.Chain(microvmlink.ChainSpec{Namespace: netnsPath(netns), Device: "eth0"})
		gt.Expect(err).NotTo(g.HaveOccurred())
		t.Cleanup(func() { _ = newer.Delete() })

		gt.Expect(older.Delete()).To(g.Succeed())
		gt.Expect(newer.Check()).To(g.Succeed())
		gt.Expect(podAddresses(t, netns)).To(g.BeEmpty())
	})

	t.Run("routes of other tables and IPv4 link-local addresses", func(t *testing.T) {
		gt := g.NewWithT(t)
		cleanup(t)

		netns := newNetns(t)
		ethernet.setUp(t, netns)

		egress := netip.MustParsePrefix("169.254.172.5/22")
		policyRoute := &net.IPNet{IP: net.IPv4(10, 9, 0, 0), Mask: net.CIDRMask(24, 32)}
		inPod(t, netns, func(eth0 netlink.Link) error {
			if err := netlink.AddrAdd(eth0, &netlink.Addr{IPNet: &net.IPNet{
				IP: egress.Addr().AsSlice(), Mask: net.CIDRMask(egress.Bits(), 32),
			}}); err != nil {
				return err
			}

			return netlink.RouteAdd(&netlink.Route{LinkIndex: eth0.Attrs().Index, Dst: policyRoute, Table: 100})
		})

		tableRoutes := func() int {
			var n int
			inPod(t, netns, func(eth0 netlink.Link) error {
				routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4,
					&netlink.Route{LinkIndex: eth0.Attrs().Index, Table: 100}, netlink.RT_FILTER_OIF|netlink.RT_FILTER_TABLE)
				n = len(routes)

				return err
			})

			return n
		}

		adapter, err := microvmlink.Chain(microvmlink.ChainSpec{Namespace: netnsPath(netns), Device: "eth0"})
		gt.Expect(err).NotTo(g.HaveOccurred())

		gt.Expect(adapter.Guest().Addresses).To(g.ContainElement(egress))
		gt.Expect(podAddresses(t, netns)).To(g.BeEmpty())
		gt.Expect(adapter.Check()).To(g.Succeed())

		gt.Expect(adapter.Delete()).To(g.Succeed())
		gt.Expect(podAddresses(t, netns)).To(g.ContainElement(egress))
		gt.Expect(tableRoutes()).To(g.Equal(1), "the route of table 100 is back")
	})

	t.Run("a wider prefix behind an L3 device", func(t *testing.T) {
		gt := g.NewWithT(t)
		cleanup(t)

		netns := newNetns(t)
		routed.setUp(t, netns)

		wide := netip.MustParsePrefix("10.2.1.5/24")
		inPod(t, netns, func(eth0 netlink.Link) error {
			return netlink.AddrAdd(eth0, &netlink.Addr{IPNet: &net.IPNet{
				IP: wide.Addr().AsSlice(), Mask: net.CIDRMask(wide.Bits(), 32),
			}})
		})

		adapter, err := microvmlink.Chain(microvmlink.ChainSpec{Namespace: netnsPath(netns), Device: "eth0"})
		gt.Expect(err).NotTo(g.HaveOccurred())

		// The guest has no neighbours behind an L3 device: it reaches the
		// rest of the /24 through the gateway.
		gt.Expect(adapter.Guest().Addresses).To(g.ContainElement(netip.MustParsePrefix("10.2.1.5/32")))

		gt.Expect(adapter.Delete()).To(g.Succeed())
		gt.Expect(podAddresses(t, netns)).To(g.ContainElement(wide), "the device gets its prefix back")
	})

	t.Run("GuestMAC behind an L3 device", func(t *testing.T) {
		gt := g.NewWithT(t)
		cleanup(t)

		netns := newNetns(t)
		routed.setUp(t, netns)

		adapter, err := microvmlink.Chain(microvmlink.ChainSpec{
			Namespace: netnsPath(netns), Device: "eth0", GuestMAC: guestMAC,
		})
		gt.Expect(err).NotTo(g.HaveOccurred())
		t.Cleanup(func() { _ = adapter.Delete() })

		gt.Expect(adapter.Guest().MAC).To(g.Equal(guestMAC))
	})

	t.Run("random GuestMAC behind an L3 device", func(t *testing.T) {
		gt := g.NewWithT(t)
		cleanup(t)

		netns := newNetns(t)
		routed.setUp(t, netns)

		adapter, err := microvmlink.Chain(microvmlink.ChainSpec{Namespace: netnsPath(netns), Device: "eth0"})
		gt.Expect(err).NotTo(g.HaveOccurred())
		t.Cleanup(func() { _ = adapter.Delete() })

		mac := adapter.Guest().MAC
		gt.Expect(mac).To(g.HaveLen(6))
		gt.Expect(mac[0]&1).To(g.BeZero(), "unicast")
		gt.Expect(mac[0]&2).NotTo(g.BeZero(), "locally administered")
	})

	t.Run("GuestMAC other than the MAC of an Ethernet device", func(t *testing.T) {
		gt := g.NewWithT(t)
		cleanup(t)

		netns := newNetns(t)
		ethernet.setUp(t, netns)

		_, err := microvmlink.Chain(microvmlink.ChainSpec{
			Namespace: netnsPath(netns), Device: "eth0", GuestMAC: guestMAC,
		})
		gt.Expect(err).To(g.MatchError(microvmlink.ErrInvalidSpec))
		gt.Expect(podAddresses(t, netns)).To(g.ConsistOf(ethernet.prefixes()), "nothing changed")
		gt.Expect(inNetns(netns, func() error {
			_, err := netlink.LinkByName(microvmlink.DefaultTapName)

			return err
		})).NotTo(g.Succeed(), "a tap was left behind")
	})
}

// Only veth and netkit devices can be chained, and a failed chain leaves
// nothing behind.
func TestChain_unsupportedDevice(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	netns := newNetns(t)
	gt.Expect(inNetns(netns, func() error {
		return netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}})
	})).To(g.Succeed())

	_, err := microvmlink.Chain(microvmlink.ChainSpec{Namespace: netnsPath(netns), Device: "eth0"})
	gt.Expect(err).To(g.MatchError(microvmlink.ErrUnsupportedDevice))

	gt.Expect(inNetns(netns, func() error {
		_, err := netlink.LinkByName(microvmlink.DefaultTapName)

		return err
	})).NotTo(g.Succeed(), "the tap was left behind")
}

// Check notices an address put back on the device, and a foreign program
// on its ingress, which would take the frames of the guest before the
// adapter.
func TestChain_checkDetectsChanges(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	netns := newNetns(t)
	mainPlugin{netkitL3, 1500, []podAddress{{"10.2.0.5", "10.2.0.1"}}}.setUp(t, netns)

	adapter, err := microvmlink.Chain(microvmlink.ChainSpec{Namespace: netnsPath(netns), Device: "eth0"})
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = adapter.Delete() })
	gt.Expect(adapter.Check()).To(g.Succeed())

	inPod := func(fn func(eth0 netlink.Link) error) {
		gt.Expect(inNetns(netns, func() error {
			eth0, err := netlink.LinkByName("eth0")
			if err != nil {
				return err
			}

			return fn(eth0)
		})).To(g.Succeed())
	}

	stray := hostAddr("10.9.9.9")
	inPod(func(eth0 netlink.Link) error { return netlink.AddrAdd(eth0, stray) })
	gt.Expect(adapter.Check()).To(g.MatchError(microvmlink.ErrCheck), "an address back on the device")
	inPod(func(eth0 netlink.Link) error { return netlink.AddrDel(eth0, stray) })
	gt.Expect(adapter.Check()).To(g.Succeed())

	pass, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:         ebpf.SchedCLS,
		AttachType:   ebpf.AttachTCXIngress,
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
		License:      "MPL-2.0",
	})
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = pass.Close() })

	var extra link.Link
	inPod(func(eth0 netlink.Link) error {
		extra, err = link.AttachTCX(link.TCXOptions{
			Interface: eth0.Attrs().Index, Program: pass, Attach: ebpf.AttachTCXIngress, Anchor: link.Head(),
		})

		return err
	})
	gt.Expect(adapter.Check()).To(g.MatchError(microvmlink.ErrCheck), "a program in front of the adapter")
	gt.Expect(extra.Close()).To(g.Succeed())
	gt.Expect(adapter.Check()).To(g.Succeed())

	inPod(func(eth0 netlink.Link) error { return netlink.LinkSetMTU(eth0, 1300) })
	gt.Expect(adapter.Check()).To(g.MatchError(microvmlink.ErrCheck), "the MTU of the device changed")
	inPod(func(eth0 netlink.Link) error { return netlink.LinkSetMTU(eth0, 1500) })
	gt.Expect(adapter.Check()).To(g.Succeed())

	route := &netlink.Route{Dst: &net.IPNet{IP: net.IPv4(10, 9, 0, 0), Mask: net.CIDRMask(24, 32)}, Scope: netlink.SCOPE_LINK}
	inPod(func(eth0 netlink.Link) error {
		route.LinkIndex = eth0.Attrs().Index

		return netlink.RouteAdd(route)
	})
	gt.Expect(adapter.Check()).To(g.MatchError(microvmlink.ErrCheck), "a route back on the device")
	inPod(func(netlink.Link) error { return netlink.RouteDel(route) })
	gt.Expect(adapter.Check()).To(g.Succeed())
}
