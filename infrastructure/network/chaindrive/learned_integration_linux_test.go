package chaindrive_test

import (
	"net"
	"net/netip"
	"testing"
	"time"

	g "github.com/onsi/gomega"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// TestLink_learnsAddresses runs a guest whose allow list has nothing: an address that it
// learns passes for the ports of the rule until its time to live runs out, and a block, of
// the metadata services, passes never.
func TestLink_learnsAddresses(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	echo(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":7"), "")
	echo(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":8"), "")

	spec := guestSpec("nkvm1", "vrf-a", "10.1.0.5")
	spec.Egress = &chaindrive.EgressPolicy{Mode: chaindrive.EgressAllowList}
	guest := newVM(t, spec)

	reaches := func(port string) bool {
		conn, err := guest.dial("tcp", "", serviceIPv4+":"+port)
		if err != nil {
			return false
		}

		return roundTrip(conn, 1024) == nil
	}

	gt.Expect(reaches("7")).To(g.BeFalse(), "before the guest learned it")

	service := netip.MustParseAddr(serviceIPv4)
	tcp7 := []chaindrive.PortRange{{Protocol: chaindrive.ProtocolTCP, First: 7, Last: 7}}
	gt.Expect(guest.link.Learn(service, tcp7, 2*time.Second)).To(g.Succeed())

	gt.Expect(reaches("7")).To(g.BeTrue(), "the port of the rule")
	gt.Expect(reaches("8")).To(g.BeFalse(), "another port")
	gt.Expect(guest.counters().OutPassLearned).NotTo(g.BeZero())

	time.Sleep(2500 * time.Millisecond)
	gt.Expect(reaches("7")).To(g.BeFalse(), "after the time to live")

	// A block decides before what the guest learned.
	metadata := netip.MustParseAddr("169.254.169.254")
	gt.Expect(guest.link.Learn(metadata, nil, time.Minute)).To(g.Succeed())

	before := guest.counters().OutDropBlocked
	gt.Expect(inNetns(guest.guest, func() error {
		conn, err := net.Dial("udp", "169.254.169.254:80")
		if err != nil {
			return err
		}
		defer conn.Close()

		_, err = conn.Write([]byte("metadata"))

		return err
	})).To(g.Succeed())
	gt.Eventually(func() uint64 { return guest.counters().OutDropBlocked }).Should(g.BeNumerically(">", before))
}
