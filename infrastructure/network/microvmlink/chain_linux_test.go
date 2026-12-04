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

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/microvmlink"
)

// The chained tests stand in for the main plugin of a CNI chain: they make
// the device in the namespace of a pod, as a CNI plugin would, and chain an
// adapter to it. A guest stack behind the tap then talks to a service on the
// host through the device.

const chainedService = "10.255.0.1"

// mainPlugin makes the device of a pod in netns, with the address of the
// pod, and the route to it on the host.
type mainPlugin func(t *testing.T, netns *os.File)

// netkitPlugin makes an L3 netkit pair as Cilium does in netkit mode, but
// with no programs and a primary and peer that forward.
func netkitPlugin(t *testing.T, netns *os.File) {
	t.Helper()

	gt := g.NewWithT(t)

	pair := &netlink.Netkit{
		LinkAttrs:  netlink.LinkAttrs{Name: "lxc1"},
		Mode:       netlink.NETKIT_MODE_L3,
		Policy:     netlink.NETKIT_POLICY_FORWARD,
		PeerPolicy: netlink.NETKIT_POLICY_FORWARD,
		Scrub:      netlink.NETKIT_SCRUB_DEFAULT,
		PeerScrub:  netlink.NETKIT_SCRUB_DEFAULT,
	}
	pair.SetPeerAttrs(&netlink.LinkAttrs{Name: "eth0", Namespace: netlink.NsFd(netns.Fd())})
	gt.Expect(netlink.LinkAdd(pair)).To(g.Succeed())

	host, err := netlink.LinkByName("lxc1")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(netlink.LinkSetUp(host)).To(g.Succeed())
	gt.Expect(netlink.RouteAdd(&netlink.Route{
		LinkIndex: host.Attrs().Index, Scope: netlink.SCOPE_LINK,
		Dst: &net.IPNet{IP: net.IPv4(10, 2, 0, 5), Mask: net.CIDRMask(32, 32)},
	})).To(g.Succeed())

	gt.Expect(inNetns(netns, func() error {
		return configurePod(netip.MustParsePrefix("10.2.0.5/32"), netip.MustParseAddr("10.2.0.1"))
	})).To(g.Succeed())
}

// vethPlugin makes a veth pair as the ptp plugin does: the host end has the
// gateway address of the pod and answers its ARP.
func vethPlugin(t *testing.T, netns *os.File) {
	t.Helper()

	gt := g.NewWithT(t)

	pair := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "veth1", MTU: 1450},
		PeerName:  "eth0", PeerNamespace: netlink.NsFd(netns.Fd()),
	}
	gt.Expect(netlink.LinkAdd(pair)).To(g.Succeed())

	host, err := netlink.LinkByName("veth1")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(netlink.LinkSetUp(host)).To(g.Succeed())
	gt.Expect(addAddress(host, "10.3.0.1")).To(g.Succeed())
	gt.Expect(netlink.RouteAdd(&netlink.Route{
		LinkIndex: host.Attrs().Index, Scope: netlink.SCOPE_LINK,
		Dst: &net.IPNet{IP: net.IPv4(10, 3, 0, 5), Mask: net.CIDRMask(32, 32)},
	})).To(g.Succeed())

	gt.Expect(inNetns(netns, func() error {
		eth0, err := netlink.LinkByName("eth0")
		if err != nil {
			return err
		}

		if err := netlink.LinkSetMTU(eth0, 1450); err != nil {
			return err
		}

		return configurePod(netip.MustParsePrefix("10.3.0.5/32"), netip.MustParseAddr("10.3.0.1"))
	})).To(g.Succeed())
}

// configurePod gives eth0 of the current namespace an address, an on-link
// route to the gateway and a default route through it.
func configurePod(addr netip.Prefix, gateway netip.Addr) error {
	eth0, err := netlink.LinkByName("eth0")
	if err != nil {
		return err
	}

	if err := netlink.LinkSetUp(eth0); err != nil {
		return err
	}

	if err := netlink.AddrAdd(eth0, &netlink.Addr{IPNet: &net.IPNet{
		IP: addr.Addr().AsSlice(), Mask: net.CIDRMask(addr.Bits(), addr.Addr().BitLen()),
	}}); err != nil {
		return err
	}

	if err := netlink.RouteAdd(&netlink.Route{
		LinkIndex: eth0.Attrs().Index, Scope: netlink.SCOPE_LINK,
		Dst: &net.IPNet{IP: gateway.AsSlice(), Mask: net.CIDRMask(32, 32)},
	}); err != nil {
		return err
	}

	// As a main plugin with an overlay does, the default route has room
	// for the encapsulation.
	return netlink.RouteAdd(&netlink.Route{LinkIndex: eth0.Attrs().Index, Gw: gateway.AsSlice(), MTU: overlayMTU})
}

const overlayMTU = 1400

// chainedGuest configures a guest stack from the configuration that the
// adapter reports, and relays its frames to the tap, as a VMM would.
func chainedGuest(t *testing.T, netns *os.File, tapName string, config microvmlink.GuestConfig) *os.File {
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
			}}); err != nil {
				return err
			}
		}

		// The routes come on-link first, so they can be added in order.
		for _, route := range config.Routes {
			r := &netlink.Route{LinkIndex: eth0.Attrs().Index, Dst: &net.IPNet{
				IP: route.Destination.Addr().AsSlice(), Mask: net.CIDRMask(route.Destination.Bits(), route.Destination.Addr().BitLen()),
			}}
			if route.Gateway.IsValid() {
				r.Gw = route.Gateway.AsSlice()
			} else {
				r.Scope = netlink.SCOPE_LINK
			}

			r.MTU = route.MTU

			if err := netlink.RouteAdd(r); err != nil {
				return err
			}
		}

		return nil
	})).To(g.Succeed())

	vmm, err := openTap(netns, tapName)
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

func TestChain(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)

	tests := map[string]struct {
		plugin  mainPlugin
		address string
		mtu     int
		l2      bool
	}{
		"netkit pair in L3 mode": {netkitPlugin, "10.2.0.5", 1500, false},
		"veth pair":              {vethPlugin, "10.3.0.5", 1450, true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			gt := g.NewWithT(t)

			svc := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "svc0"}}
			gt.Expect(netlink.LinkAdd(svc)).To(g.Succeed())
			t.Cleanup(func() { _ = netlink.LinkDel(svc) })
			gt.Expect(netlink.LinkSetUp(svc)).To(g.Succeed())
			gt.Expect(addAddress(svc, chainedService)).To(g.Succeed())

			listener, err := net.Listen("tcp", chainedService+":7")
			gt.Expect(err).NotTo(g.HaveOccurred())
			t.Cleanup(func() { _ = listener.Close() })
			echo(listener, "")

			netns := newNetns(t)
			tc.plugin(t, netns)

			adapter, err := microvmlink.Chain(microvmlink.ChainSpec{Namespace: netnsPath(netns), Device: "eth0"})
			gt.Expect(err).NotTo(g.HaveOccurred())
			t.Cleanup(func() { _ = adapter.Delete() })
			gt.Expect(adapter.Check()).To(g.Succeed())

			config := adapter.Guest()
			gt.Expect(config.Addresses).To(g.ConsistOf(netip.MustParsePrefix(tc.address + "/32")))
			gt.Expect(config.MTU).To(g.Equal(tc.mtu))

			var defaultMTU int
			for _, route := range config.Routes {
				if route.Destination.Bits() == 0 {
					defaultMTU = route.MTU
				}
			}
			gt.Expect(defaultMTU).To(g.Equal(overlayMTU), "the default route keeps the MTU of the main plugin")

			eth0MAC := func() net.HardwareAddr {
				var mac net.HardwareAddr
				gt.Expect(inNetns(netns, func() error {
					eth0, err := netlink.LinkByName("eth0")
					if err == nil {
						mac = eth0.Attrs().HardwareAddr
					}

					return err
				})).To(g.Succeed())

				return mac
			}
			if tc.l2 {
				gt.Expect(config.MAC).To(g.Equal(eth0MAC()), "the guest takes the MAC of the device")
			}

			guest := chainedGuest(t, netns, microvmlink.DefaultTapName, config)

			// The guest reaches the service through the main plugin.
			var conn net.Conn
			gt.Expect(inNetns(guest, func() error {
				conn, err = (&net.Dialer{Timeout: refused}).Dial("tcp", chainedService+":7")

				return err
			})).To(g.Succeed())
			gt.Expect(roundTrip(conn, 1<<20)).To(g.Succeed())

			// The host reaches the guest.
			var guestListener net.Listener
			gt.Expect(inNetns(guest, func() error {
				guestListener, err = net.Listen("tcp", tc.address+":7000")

				return err
			})).To(g.Succeed())
			t.Cleanup(func() { _ = guestListener.Close() })
			echo(guestListener, "")

			conn, err = (&net.Dialer{Timeout: refused}).Dial("tcp", tc.address+":7000")
			gt.Expect(err).NotTo(g.HaveOccurred())
			gt.Expect(roundTrip(conn, 1<<20)).To(g.Succeed())

			counters, err := adapter.Counters()
			gt.Expect(err).NotTo(g.HaveOccurred())
			gt.Expect(counters.TapForward).NotTo(g.BeZero())
			gt.Expect(counters.InForward).NotTo(g.BeZero())

			// The namespace has no network of its own while the adapter
			// holds the addresses of the device.
			gt.Expect(inNetns(netns, func() error {
				eth0, err := netlink.LinkByName("eth0")
				if err != nil {
					return err
				}

				addrs, err := netlink.AddrList(eth0, netlink.FAMILY_V4)
				if err != nil {
					return err
				}

				g.NewWithT(t).Expect(addrs).To(g.BeEmpty())

				return nil
			})).To(g.Succeed())

			// Delete gives the device back its address and keeps the
			// device, which belongs to the main plugin.
			gt.Expect(adapter.Delete()).To(g.Succeed())
			gt.Expect(inNetns(netns, func() error {
				eth0, err := netlink.LinkByName("eth0")
				if err != nil {
					return err
				}

				addrs, err := netlink.AddrList(eth0, netlink.FAMILY_V4)
				if err != nil {
					return err
				}

				g.NewWithT(t).Expect(addrs).To(g.HaveLen(1))

				_, err = netlink.LinkByName(microvmlink.DefaultTapName)
				g.NewWithT(t).Expect(err).To(g.HaveOccurred(), "the tap was left behind")

				return nil
			})).To(g.Succeed())
		})
	}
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
	netkitPlugin(t, netns)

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

	stray := &netlink.Addr{IPNet: &net.IPNet{IP: net.IPv4(10, 9, 9, 9), Mask: net.CIDRMask(32, 32)}}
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
}
