package chaindrive_test

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	g "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// claims collects the claims of a link in a channel until the test ends.
func claims(t *testing.T, link *chaindrive.Link) chan chaindrive.Claim {
	t.Helper()

	reader, err := link.ReadClaims()
	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())

	got := make(chan chaindrive.Claim, 256)

	go func() {
		for {
			claim, err := reader.Read()
			if err != nil {
				return
			}

			got <- claim
		}
	}()

	t.Cleanup(func() { _ = reader.Close() })

	return got
}

// claimOf waits for a claim of addr of a kind, and skips the others.
func claimOf(got chan chaindrive.Claim, addr string, kind chaindrive.ClaimKind) error {
	want := netip.MustParseAddr(addr)
	timeout := time.After(3 * time.Second)

	for {
		select {
		case claim := <-got:
			if claim.Addr == want && claim.Kind == kind {
				return nil
			}
		case <-timeout:
			return fmt.Errorf("no claim of %s of kind %d", addr, kind)
		}
	}
}

// macOfRouter returns the MAC of the router of the segment.
func macOfRouter(t *testing.T, router *os.File) net.HardwareAddr {
	t.Helper()

	var mac net.HardwareAddr

	g.NewWithT(t).Expect(inNetns(router, func() error {
		r0, err := netlink.LinkByName("r0")
		if err != nil {
			return err
		}

		mac = r0.Attrs().HardwareAddr

		return nil
	})).To(g.Succeed())

	return mac
}

// addBridgedAddress gives the guest an address with the prefix of the segment, as DHCP or
// SLAAC would, which the link does not know.
func (v *vm) addBridgedAddress(t *testing.T, addr string, bits int) {
	t.Helper()

	g.NewWithT(t).Expect(inNetns(v.guest, func() error {
		eth0, err := netlink.LinkByName("eth0")
		if err != nil {
			return err
		}

		parsed := netip.MustParseAddr(addr)

		return netlink.AddrAdd(eth0, &netlink.Addr{
			IPNet: &net.IPNet{IP: parsed.AsSlice(), Mask: net.CIDRMask(bits, parsed.BitLen())},
			Flags: unix.IFA_F_NODAD,
		})
	})).To(g.Succeed())
}

// TestLink_learnsSources puts a guest without addresses on a bridge with prefixes to learn
// (ADR 1438). An address that it takes, of either family, reaches nobody and is claimed; the
// claim binds nothing until the guest answers a probe for the address, after which it is a
// source. An address outside the prefixes is neither claimed nor bound, a guest learns at most
// MaxLearnedSources addresses, and an adoption keeps what it learned.
func TestLink_learnsSources(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	router := newSegment(t, 1500)

	spec := bridgedGuest("nkvm1", guestMAC)
	spec.LearnPrefixes = []netip.Prefix{netip.MustParsePrefix("10.2.0.0/24"), netip.MustParsePrefix("2001:db8:2::/64")}
	spec.PinDir = filepath.Join(pinRoot(t), "vm1")
	guest := newVM(t, spec)
	got := claims(t, guest.link)

	// The guest knows the MAC of the router for IPv4 already, so that its first frames from
	// the new address are IP: it claims the address with its traffic. For IPv6, it claims the
	// address with its neighbour solicitation.
	routerMAC := macOfRouter(t, router)
	gt.Expect(inNetns(guest.guest, func() error {
		eth0, err := netlink.LinkByName("eth0")
		if err != nil {
			return err
		}

		return netlink.NeighAdd(&netlink.Neigh{
			LinkIndex: eth0.Attrs().Index, IP: net.ParseIP(segmentRouter), HardwareAddr: routerMAC,
			State: netlink.NUD_PERMANENT, Family: netlink.FAMILY_V4,
		})
	})).To(g.Succeed())

	for _, tc := range []struct {
		addr, router string
		bits         int
	}{
		{"10.2.0.7", segmentRouter + ":7", 24},
		{"2001:db8:2::7", "[" + segmentRouter6 + "]:7", 64},
	} {
		guest.addBridgedAddress(t, tc.addr, tc.bits)

		gt.Expect(guest.reaches(tc.router)).NotTo(g.Succeed(), "an address that is not bound")
		gt.Expect(claimOf(got, tc.addr, chaindrive.ClaimAnnounce)).To(g.Succeed(), "the guest claims "+tc.addr)

		learned, err := guest.link.LearnedSources()
		gt.Expect(err).NotTo(g.HaveOccurred())
		gt.Expect(learned).NotTo(g.ContainElement(netip.MustParseAddr(tc.addr)), "a claim binds nothing")

		gt.Expect(guest.link.Probe(netip.MustParseAddr(tc.addr))).To(g.Succeed())
		gt.Expect(claimOf(got, tc.addr, chaindrive.ClaimReply)).To(g.Succeed(), "the guest answers the probe")

		gt.Expect(guest.link.Bind(netip.MustParseAddr(tc.addr))).To(g.Succeed())
		gt.Eventually(func() error { return guest.reaches(tc.router) }, 5*time.Second).Should(g.Succeed(), tc.addr)
	}

	// An address outside the prefixes to learn.
	outside := netip.MustParseAddr("10.9.0.1")
	gt.Expect(guest.link.Probe(outside)).NotTo(g.Succeed())
	gt.Expect(guest.link.Bind(outside)).NotTo(g.Succeed())

	// The cap on the addresses that a guest learns.
	for i := 2; i < chaindrive.MaxLearnedSources; i++ {
		gt.Expect(guest.link.Bind(netip.AddrFrom4([4]byte{10, 2, 0, byte(100 + i)}))).To(g.Succeed())
	}

	gt.Expect(guest.link.Bind(netip.MustParseAddr("10.2.0.200"))).NotTo(g.Succeed(), "one more than the cap")

	// An adoption keeps what the guest learned, with the prefixes to learn of the link only.
	gt.Expect(guest.link.Close()).To(g.Succeed())

	spec.Namespace = guest.spec.Namespace
	narrower := spec
	narrower.LearnPrefixes = []netip.Prefix{netip.MustParsePrefix("2001:db8:2::/64")}
	_, err := chaindrive.Adopt(narrower)
	gt.Expect(err).To(g.HaveOccurred(), "fewer prefixes to learn than the guest learned of")

	wider := spec
	wider.LearnPrefixes = append(slices.Clone(spec.LearnPrefixes), netip.MustParsePrefix("10.3.0.0/24"))
	_, err = chaindrive.Adopt(wider)
	gt.Expect(err).To(g.HaveOccurred(), "more prefixes to learn")

	adopted, err := chaindrive.Adopt(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = adopted.Delete() })

	learned, err := adopted.LearnedSources()
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(learned).To(g.HaveLen(chaindrive.MaxLearnedSources))
	gt.Expect(guest.reaches(segmentRouter + ":7")).To(g.Succeed())

	state, err := chaindrive.ReadPinnedLink(spec.PinDir)
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(state.LearnedSources).To(g.ContainElements(
		netip.MustParseAddr("10.2.0.7"), netip.MustParseAddr("2001:db8:2::7")))
}

// TestLink_learnsNoSourcesWithoutPrefixes checks that a bridged guest without prefixes to learn
// claims nothing.
func TestLink_learnsNoSourcesWithoutPrefixes(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	newSegment(t, 1500)
	guest := newVM(t, bridgedGuest("nkvm1", guestMAC, "10.2.0.5"))
	got := claims(t, guest.link)

	guest.addBridgedAddress(t, "10.2.0.7", 24)
	_, err := guest.dial("tcp", "10.2.0.7", segmentRouter+":7")
	gt.Expect(err).To(g.HaveOccurred())
	gt.Consistently(got, time.Second).ShouldNot(g.Receive())
}

// TestLink_claimsWithinTheirBudget floods the link with claims to many addresses: it reports
// about a second's budget of them, so that a guest cannot flood the learner.
func TestLink_claimsWithinTheirBudget(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	newSegment(t, 1500)

	spec := bridgedGuest("nkvm1", guestMAC)
	spec.LearnPrefixes = []netip.Prefix{netip.MustParsePrefix("10.2.0.0/16")}
	guest := newVM(t, spec)
	got := claims(t, guest.link)

	for i := range 500 {
		spa := fmt.Sprintf("10.2.%d.%d", 1+i/250, 1+i%250)
		_, err := guest.vmm.Write(ethFrame(broadcastMAC, guestMAC, etherTypeARP, arpPacket(1, guestMAC, spa, segmentRouter)))
		gt.Expect(err).NotTo(g.HaveOccurred())
	}

	time.Sleep(500 * time.Millisecond)
	gt.Expect(len(got)).To(g.BeNumerically("<=", 2*64), "at most the budget of two seconds")
	gt.Expect(len(got)).To(g.BeNumerically(">=", 32))
}

// TestLink_bridgedLayoutReplacement adopts a bridged link that another version pinned: the
// replacement keeps it a port of its bridge with the programs of a bridged link, and gives it
// new maps, so the guest learns its addresses again.
func TestLink_bridgedLayoutReplacement(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	newSegment(t, 1500)

	spec := bridgedGuest("nkvm1", guestMAC, "10.2.0.5")
	spec.LearnPrefixes = []netip.Prefix{netip.MustParsePrefix("10.2.0.0/24")}
	spec.PinDir = filepath.Join(pinRoot(t), "vm1")

	restore := chaindrive.SetLayoutVersion(99)
	guest := newVM(t, spec)
	restore()

	gt.Expect(guest.link.Bind(netip.MustParseAddr("10.2.0.7"))).To(g.Succeed())
	gt.Eventually(func() error { return guest.reaches(segmentRouter + ":7") }, 5*time.Second).Should(g.Succeed())
	gt.Expect(guest.link.Close()).To(g.Succeed())

	spec.Namespace = guest.spec.Namespace
	adopted, err := chaindrive.Adopt(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = adopted.Delete() })

	learned, err := adopted.LearnedSources()
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(learned).To(g.BeEmpty(), "new maps: the guest learns again")

	ids, err := adopted.ProgramIDs()
	gt.Expect(err).NotTo(g.HaveOccurred())

	for i, name := range []string{"tap_in", "guest_out_l2", "guest_in_l2"} {
		prog, err := ebpf.NewProgramFromID(ids[i])
		gt.Expect(err).NotTo(g.HaveOccurred())

		info, err := prog.Info()
		gt.Expect(err).NotTo(g.HaveOccurred())
		gt.Expect(info.Name).To(g.Equal(name))
		_ = prog.Close()
	}

	gt.Expect(guest.reaches(segmentRouter+":7")).To(g.Succeed(), "from its static address")
}
