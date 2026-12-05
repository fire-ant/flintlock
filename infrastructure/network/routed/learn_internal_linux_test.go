package routed

import (
	"net/netip"
	"testing"
	"time"

	g "github.com/onsi/gomega"
	"github.com/sirupsen/logrus"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// TestNeverBound refuses each class of address that ADR 1438 never binds, and the addresses of
// the infrastructure of the network, and allows an ordinary address of a prefix to learn. Each
// case has prefixes to learn that hold its address, so that only the rule of its class refuses
// it.
func TestNeverBound(t *testing.T) {
	infrastructure := []netip.Addr{netip.MustParseAddr("10.2.0.1"), netip.MustParseAddr("10.2.0.53")}

	for _, tc := range []struct {
		addr, prefix string
		bound        bool
	}{
		{"10.2.0.7", "10.2.0.0/24", true},
		{"2001:db8:2::7", "2001:db8:2::/64", true},
		{"0.0.0.0", "0.0.0.0/0", false},
		{"::", "::/0", false},
		{"127.0.0.1", "127.0.0.0/8", false},
		{"::1", "::/0", false},
		{"224.0.0.251", "224.0.0.0/4", false},
		{"ff02::1", "ff00::/8", false},
		{"255.255.255.255", "255.255.255.254/31", false},
		{"::ffff:10.2.0.7", "::ffff:0:0/96", false},
		{"169.254.0.7", "169.254.0.0/16", false},
		{"fe80::7", "fe80::/64", false},
		{"10.2.0.0", "10.2.0.0/24", false},
		{"10.2.0.255", "10.2.0.0/24", false},
		{"2001:db8:2::", "2001:db8:2::/64", false},
		{"10.2.0.1", "10.2.0.0/24", false},
		{"10.2.0.53", "10.2.0.0/24", false},
		{"10.3.0.7", "10.2.0.0/24", false},
	} {
		t.Run(tc.addr, func(t *testing.T) {
			prefixes := []netip.Prefix{netip.MustParsePrefix(tc.prefix)}
			reason := neverBound(netip.MustParseAddr(tc.addr), prefixes, infrastructure)

			if tc.bound {
				g.NewWithT(t).Expect(reason).To(g.BeEmpty())
			} else {
				g.NewWithT(t).Expect(reason).NotTo(g.BeEmpty())
			}
		})
	}
}

type fakeProber struct {
	probed, bound []netip.Addr
}

func (f *fakeProber) Probe(addr netip.Addr) error {
	f.probed = append(f.probed, addr)

	return nil
}

func (f *fakeProber) Bind(addr netip.Addr) error {
	f.bound = append(f.bound, addr)

	return nil
}

func testLearner(link *fakeProber, now *time.Time, held ...netip.Addr) *learner {
	return &learner{
		network: "ci", link: link,
		prefixes:       []netip.Prefix{netip.MustParsePrefix("10.2.0.0/24")},
		infrastructure: []netip.Addr{netip.MustParseAddr("10.2.0.1")},
		held: func(addr netip.Addr) bool {
			for _, h := range held {
				if h == addr {
					return true
				}
			}

			return false
		},
		now: func() time.Time { return *now }, log: logrus.NewEntry(logrus.New()),
		outstanding: map[netip.Addr]time.Time{}, tried: map[netip.Addr]time.Time{},
	}
}

func announce(addr string) chaindrive.Claim {
	return chaindrive.Claim{Addr: netip.MustParseAddr(addr), Kind: chaindrive.ClaimAnnounce}
}

func reply(addr string) chaindrive.Claim {
	return chaindrive.Claim{Addr: netip.MustParseAddr(addr), Kind: chaindrive.ClaimReply}
}

// TestLearner binds an address only when the guest answers a probe for it within the window,
// probes an address again only after a while, keeps few probes waiting at once, and refuses
// the addresses that are never bound or that another guest of the network has.
func TestLearner(t *testing.T) {
	gt := g.NewWithT(t)
	now := time.Unix(1000, 0)
	link := &fakeProber{}
	l := testLearner(link, &now, netip.MustParseAddr("10.2.0.9"))

	addr := netip.MustParseAddr("10.2.0.7")

	l.handle(announce("10.2.0.7"))
	gt.Expect(link.probed).To(g.Equal([]netip.Addr{addr}), "a claim is probed")
	gt.Expect(link.bound).To(g.BeEmpty(), "a claim binds nothing")

	l.handle(announce("10.2.0.7"))
	gt.Expect(link.probed).To(g.HaveLen(1), "a probe waits for its answer")
	gt.Expect(link.bound).To(g.BeEmpty(), "an announcement binds nothing, while a probe waits too")

	now = now.Add(time.Second)
	l.handle(reply("10.2.0.7"))
	gt.Expect(link.bound).To(g.Equal([]netip.Addr{addr}), "the answer binds")

	// An answer that no probe asked for binds nothing: it is a claim to probe.
	l.handle(reply("10.2.0.8"))
	gt.Expect(link.bound).To(g.HaveLen(1))
	gt.Expect(link.probed).To(g.ContainElement(netip.MustParseAddr("10.2.0.8")))

	// An answer after the window binds nothing, and the address waits before another probe.
	now = now.Add(3 * time.Second)
	l.handle(reply("10.2.0.8"))
	gt.Expect(link.bound).To(g.HaveLen(1), "an answer after the window")
	probes := len(link.probed)
	gt.Expect(probes).To(g.Equal(2), "the address waits before another probe")

	now = now.Add(retryAfter)
	l.handle(announce("10.2.0.8"))
	gt.Expect(link.probed).To(g.HaveLen(probes+1), "probed again after a while")

	// Never bound, and held by another guest.
	for _, refused := range []string{"10.2.0.1", "10.2.0.255", "10.2.0.9"} {
		l.handle(announce(refused))
		gt.Expect(link.probed).NotTo(g.ContainElement(netip.MustParseAddr(refused)), refused)
	}
}

// TestLearnerKeepsFewProbesWaiting probes at most maxOutstanding addresses at once.
func TestLearnerKeepsFewProbesWaiting(t *testing.T) {
	now := time.Unix(1000, 0)
	link := &fakeProber{}
	l := testLearner(link, &now)

	for i := range 10 {
		l.handle(chaindrive.Claim{Addr: netip.AddrFrom4([4]byte{10, 2, 0, byte(20 + i)})})
	}

	g.NewWithT(t).Expect(link.probed).To(g.HaveLen(maxOutstanding))
}

// TestLearnerRemembersFewAddresses remembers at most maxTried addresses that it tried, so that a
// guest that claims many cannot grow its memory.
func TestLearnerRemembersFewAddresses(t *testing.T) {
	now := time.Unix(1000, 0)
	link := &fakeProber{}
	l := testLearner(link, &now)
	l.prefixes = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	l.held = func(netip.Addr) bool { return true }

	for i := range 2 * maxTried {
		l.handle(chaindrive.Claim{Addr: netip.AddrFrom4([4]byte{10, 2, byte(i / 200), byte(1 + i%200)})})
	}

	g.NewWithT(t).Expect(len(l.tried)).To(g.Equal(maxTried))
}
