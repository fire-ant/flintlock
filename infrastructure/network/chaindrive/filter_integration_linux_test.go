package chaindrive_test

import (
	"net"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	g "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// xdpOf returns whether the uplink has an XDP program, and how it is attached.
func xdpOf(t *testing.T, name string) (bool, uint32) {
	t.Helper()

	uplink, err := netlink.LinkByName(name)
	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())

	xdp := uplink.Attrs().Xdp
	if xdp == nil {
		return false, 0
	}

	return xdp.Attached, xdp.AttachMode
}

// TestFilter_onAnUplink puts a filter on the uplink of the host, with a service of the host
// behind it: a blocked source of the internet does not reach the service, the blocklist
// changes in place, the filter keeps filtering after its owner released it, and a filter of
// another mode replaces it. A filter is not put on an uplink with an XDP program of another
// owner, and its deletion leaves the uplink without one. Jumbo frames pass.
func TestFilter_onAnUplink(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	// This test puts filters on the uplink itself.
	t.Setenv("CHAINDRIVE_TEST_UPLINK_FILTER", "")

	in := newInternet(t)

	for _, name := range []string{"up0"} {
		device, err := netlink.LinkByName(name)
		gt.Expect(err).NotTo(g.HaveOccurred())
		gt.Expect(netlink.LinkSetMTU(device, 9000)).To(g.Succeed())
	}

	gt.Expect(inNetns(in.netns, func() error {
		wan, err := netlink.LinkByName("wan0")
		if err != nil {
			return err
		}

		return netlink.LinkSetMTU(wan, 9000)
	})).To(g.Succeed())

	service, err := net.Listen("tcp", uplinkHost+":7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = service.Close() })
	echo(service, "")

	reaches := func() error {
		return inNetns(in.netns, func() error {
			conn, err := net.DialTimeout("tcp", uplinkHost+":7", refused)
			if err != nil {
				return err
			}

			return roundTrip(conn, 1<<20)
		})
	}

	spec := chaindrive.FilterSpec{Uplink: "up0", Mode: chaindrive.FilterNative, PinDir: filepath.Join(pinRoot(t), "_filter-up0")}

	filter, err := chaindrive.NewFilter(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())

	attached, mode := xdpOf(t, "up0")
	gt.Expect(attached).To(g.BeTrue())
	gt.Expect(mode).To(g.BeEquivalentTo(nl.XDP_ATTACHED_DRV), "native")
	gt.Expect(reaches()).To(g.Succeed(), "with jumbo frames")
	gt.Expect(filter.Close()).To(g.Succeed())

	// Blocking the internet, in place.
	spec.Blocked = []netip.Prefix{netip.MustParsePrefix(uplinkInternet + "/32")}
	filter, err = chaindrive.NewFilter(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(reaches()).NotTo(g.Succeed(), "a blocked source")

	counters, err := filter.Counters()
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(counters.DropBlocked).NotTo(g.BeZero())

	// Released, it keeps blocking, as while flintlockd is stopped.
	gt.Expect(filter.Close()).To(g.Succeed())
	gt.Expect(reaches()).NotTo(g.Succeed(), "after the release")

	pinned, err := chaindrive.ReadPinnedFilter(spec.PinDir)
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(pinned.DropBlocked).To(g.BeNumerically(">", counters.DropBlocked))

	spec.Blocked = nil
	filter, err = chaindrive.NewFilter(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(reaches()).To(g.Succeed(), "unblocked")

	// Another mode replaces it.
	gt.Expect(filter.Close()).To(g.Succeed())

	spec.Mode = chaindrive.FilterGeneric
	filter, err = chaindrive.NewFilter(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())

	_, mode = xdpOf(t, "up0")
	gt.Expect(mode).To(g.BeEquivalentTo(nl.XDP_ATTACHED_SKB), "generic")
	gt.Expect(reaches()).To(g.Succeed())

	// Deleted, it leaves no program.
	gt.Expect(filter.Delete()).To(g.Succeed())

	attached, _ = xdpOf(t, "up0")
	gt.Expect(attached).To(g.BeFalse())
	gt.Expect(spec.PinDir).NotTo(g.BeADirectory())

	// An XDP program of another owner stays, and the filter is refused.
	foreign, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.XDP, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 2), asm.Return()},
	})
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = foreign.Close() })

	uplink, err := netlink.LinkByName("up0")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(netlink.LinkSetXdpFdWithFlags(uplink, foreign.FD(), unix.XDP_FLAGS_SKB_MODE)).To(g.Succeed())

	_, err = chaindrive.NewFilter(spec)
	gt.Expect(err).To(g.MatchError(chaindrive.ErrForeignXDP))

	attached, _ = xdpOf(t, "up0")
	gt.Expect(attached).To(g.BeTrue(), "the program of the other owner stays")
	gt.Expect(netlink.LinkSetXdpFdWithFlags(uplink, -1, unix.XDP_FLAGS_SKB_MODE)).To(g.Succeed())

}

// TestFilter_keepsTheMasqueradeNative and TestFilter_keepsTheMasqueradeGeneric put a filter on
// the uplink of a masquerade: the guest still reaches the internet through the masquerade,
// whose tcx program is behind the filter.
func TestFilter_keepsTheMasqueradeNative(t *testing.T) {
	keepsTheMasquerade(t, chaindrive.FilterNative)
}

func TestFilter_keepsTheMasqueradeGeneric(t *testing.T) {
	keepsTheMasquerade(t, chaindrive.FilterGeneric)
}

func keepsTheMasquerade(t *testing.T, mode chaindrive.FilterMode) {
	t.Helper()

	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)
	t.Setenv("CHAINDRIVE_TEST_UPLINK_FILTER", string(mode))

	addVRF(t, "vrf-a", 10)
	newInternet(t)
	m := newMasquerade(t)
	guest := newVM(t, masqueradeSpec("nkvm1", "10.1.0.5", m))

	conn, err := guest.dial("tcp", "", internetServer+":7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(exchange(conn, 1<<20)).To(g.Succeed())
}
