package chaindrive_test

import (
	"context"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	g "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

func ordinarySpec(name, address string) chaindrive.Spec {
	spec := guestSpec(name, "vrf-a", address)
	spec.Gateway = netip.MustParsePrefix("10.1.0.1/24")

	return spec
}

// TestLink_gatewayInThePrefixOfTheGuest runs two guests of one prefix on one host, each set
// up as any distribution can be: an address with the prefix of the link and a default route
// through a gateway in it. Each reaches the service and the other guest, through the host,
// since the adapter answers ARP for the other guest with the MAC of the gateway.
func TestLink_gatewayInThePrefixOfTheGuest(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	echo(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":7"), "")

	first := newVM(t, ordinarySpec("nkvm1", "10.1.0.5"))
	second := newVM(t, ordinarySpec("nkvm2", "10.1.0.6"))
	echo(second.listen("10.1.0.6:7000"), "")

	conn, err := first.dial("tcp", "", serviceIPv4+":7")
	gt.Expect(err).NotTo(g.HaveOccurred(), "the service")
	gt.Expect(roundTrip(conn, 1<<20)).To(g.Succeed())

	conn, err = first.dial("tcp", "", "10.1.0.6:7000")
	gt.Expect(err).NotTo(g.HaveOccurred(), "the other guest of the prefix")
	gt.Expect(roundTrip(conn, 1<<20)).To(g.Succeed())

	gt.Expect(first.counters().ARPReply).To(g.BeNumerically(">=", 2), "the gateway and the other guest")
	gt.Expect(second.counters().InForward).NotTo(g.BeZero(), "the other guest got the traffic through the host")
	gt.Expect(first.link.Check()).To(g.Succeed())
	gt.Expect(second.link.Check()).To(g.Succeed())
}

// TestLink_dhcpClients runs real DHCP clients in guests without addresses: each gets the
// address of its guest with the prefix and gateway of the link, and reaches the service.
// dhcpcd probes for a conflict with ARP before it takes the address, which the adapter must
// not answer.
func TestLink_dhcpClients(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	echo(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":7"), "")

	for i, client := range []struct {
		name string
		args []string
	}{
		{"udhcpc", []string{"-i", "eth0", "-n", "-q", "-f", "-t", "5", "-T", "1", "-s", "/etc/udhcpc/default.script"}},
		{"dhcpcd", []string{"--oneshot", "--ipv4only", "--nobackground", "--noipv4ll", "--timeout", "20", "eth0"}},
	} {
		t.Run(client.name, func(t *testing.T) {
			gt := g.NewWithT(t)

			path, err := exec.LookPath(client.name)
			if err != nil {
				t.Skipf("%s is not installed", client.name)
			}

			address := netip.AddrFrom4([4]byte{10, 1, 0, byte(20 + i)})
			spec := ordinarySpec("nkdhcp"+client.name[:2], address.String())
			spec.DHCP = true
			spec.MTU = 1400
			guest := newDHCPVM(t, spec)

			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()

			var output []byte

			err = inNetns(guest.guest, func() error {
				var err error
				output, err = exec.CommandContext(ctx, path, client.args...).CombinedOutput()

				return err
			})
			t.Logf("%s:\n%s", client.name, output)
			gt.Expect(err).NotTo(g.HaveOccurred())

			gt.Expect(inNetns(guest.guest, func() error {
				eth0, err := netlink.LinkByName("eth0")
				if err != nil {
					return err
				}

				addrs, err := netlink.AddrList(eth0, netlink.FAMILY_V4)
				if err != nil {
					return err
				}

				gt.Expect(addrs).To(g.ContainElement(g.WithTransform(func(a netlink.Addr) string {
					return a.IPNet.String()
				}, g.Equal(address.String()+"/24"))))

				routes, err := netlink.RouteList(eth0, netlink.FAMILY_V4)
				if err != nil {
					return err
				}

				gt.Expect(routes).To(g.ContainElement(g.WithTransform(func(r netlink.Route) string {
					if r.Dst != nil && r.Dst.String() != "0.0.0.0/0" {
						return ""
					}

					return r.Gw.String()
				}, g.Equal("10.1.0.1"))), "a default route through the gateway")

				t.Logf("MTU of eth0 after %s: %d", client.name, eth0.Attrs().MTU)

				return nil
			})).To(g.Succeed())

			conn, err := guest.dial("tcp", "", serviceIPv4+":7")
			gt.Expect(err).NotTo(g.HaveOccurred())
			gt.Expect(roundTrip(conn, 1<<20)).To(g.Succeed())
			gt.Expect(guest.counters().DHCPReply).To(g.BeNumerically(">=", 2), "an offer and an ack")
			gt.Expect(strings.Contains(string(output), "10.1.0.")).To(g.BeTrue())
		})
	}
}

// TestLink_sharedAddressHeldByAnotherGuest runs two guests of a group that share an address
// in their prefix, such as the endpoint of a control plane. The holder has the address and
// a route of the VRF, as a routing agent would add, and the other guest reaches it through
// the host: its adapter answers ARP for the shared address, since another guest holds it.
func TestLink_sharedAddressHeldByAnotherGuest(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)

	const shared = "10.1.0.100"

	firstSpec, holderSpec := ordinarySpec("nkvm1", "10.1.0.5"), ordinarySpec("nkvm2", "10.1.0.6")
	firstSpec.Shared = []netip.Addr{netip.MustParseAddr(shared)}
	holderSpec.Shared = []netip.Addr{netip.MustParseAddr(shared)}

	first := newVM(t, firstSpec)
	holder := newVM(t, holderSpec)
	holder.addGuestAddress(shared)
	echo(holder.listen(shared+":7000"), "")

	primary, err := netlink.LinkByName("nkvm2")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(netlink.RouteAdd(&netlink.Route{
		Dst: ipnet(shared + "/32"), LinkIndex: primary.Attrs().Index, Table: 10,
	})).To(g.Succeed())

	conn, err := first.dial("tcp", "", shared+":7000")
	gt.Expect(err).NotTo(g.HaveOccurred(), "the shared address, which the other guest holds")
	gt.Expect(roundTrip(conn, 1<<20)).To(g.Succeed())
}
