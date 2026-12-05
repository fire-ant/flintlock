package links_test

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	g "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/links"
)

func TestParseUplinkFilter(t *testing.T) {
	g.RegisterTestingT(t)

	filter, err := links.ParseUplinkFilter("eth0,mode=generic,block=198.51.100.0/24,block=2001:db8:bad::/48,syn-source=20,syn-destination=2000")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(filter).To(g.Equal(links.UplinkFilter{
		Uplink: "eth0", Mode: chaindrive.FilterGeneric,
		Blocked:      []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:bad::/48")},
		SYNPerSource: 20, SYNPerDestination: 2000,
	}))

	filter, err = links.ParseUplinkFilter("eth0")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(filter.Mode).To(g.Equal(chaindrive.FilterNative), "native by default")

	for _, value := range []string{
		"", "mode=native", "eth0,mode=offload", "eth0,block=198.51.100.1/24", "eth0,block=nonsense",
		"eth0,syn-source=0", "eth0,syn-destination=-1", "eth0,colour=blue",
	} {
		_, err := links.ParseUplinkFilter(value)
		g.Expect(err).To(g.MatchError(g.ContainSubstring("invalid uplink filter")), value)
	}

	_, err = links.ParseUplinkFilters([]string{"eth0", "eth0,syn-source=5"})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("has a filter already")))
}

func xdpAttached(t *testing.T) bool {
	t.Helper()

	uplink, err := netlink.LinkByName("up0")
	g.Expect(err).NotTo(g.HaveOccurred())

	return uplink.Attrs().Xdp != nil && uplink.Attrs().Xdp.Attached
}

// TestReconcileFilters puts a configured filter on its uplink, which a sweep of the links
// leaves, and takes it off when flintlockd starts without it.
func TestReconcileFilters(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	svc, h := newService(t)
	newUplink(t)

	filters, err := links.ParseUplinkFilters([]string{"up0,mode=generic,block=198.51.100.0/24"})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(links.ReconcileFilters(h.pinRoot, filters)).To(g.Succeed())
	g.Expect(xdpAttached(t)).To(g.BeTrue())

	pinDir := filepath.Join(h.pinRoot, links.FilterPinPrefix+"up0")
	g.Expect(pinDir).To(g.BeADirectory())

	g.Expect(svc.Sweep(context.Background(), nil)).To(g.Succeed())
	g.Expect(pinDir).To(g.BeADirectory(), "a sweep of the links leaves the filter")
	g.Expect(xdpAttached(t)).To(g.BeTrue())

	g.Expect(links.ReconcileFilters(h.pinRoot, filters)).To(g.Succeed(), "taken over again")

	g.Expect(links.ReconcileFilters(h.pinRoot, nil)).To(g.Succeed())
	g.Expect(xdpAttached(t)).To(g.BeFalse(), "removed without it")
	g.Expect(pinDir).NotTo(g.BeADirectory())

	bad, err := links.ParseUplinkFilters([]string{"up9"})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(links.ReconcileFilters(h.pinRoot, bad)).To(g.MatchError(g.ContainSubstring("up9")))
}
