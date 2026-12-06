package chaindrive_test

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	g "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// pinRoot mounts a bpffs for the test, in the mount namespace of the test child.
func pinRoot(t *testing.T) string {
	t.Helper()

	root := t.TempDir()
	g.NewWithT(t).Expect(unix.Mount("bpf", root, "bpf", 0, "")).To(g.Succeed())
	t.Cleanup(func() { _ = unix.Unmount(root, unix.MNT_DETACH) })

	return root
}

// TestLink_pinnedLinkOutlivesItsProcess releases a pinned link, as flintlockd does when it
// stops: its programs stay attached, so the guest keeps its traffic and a spoofed source is
// still dropped. Adopt takes the link over with its state, and Delete leaves nothing pinned.
func TestLink_pinnedLinkOutlivesItsProcess(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	echo(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":7"), "")

	spec := guestSpec("nkvm1", "vrf-a", "10.1.0.5")
	spec.PinDir = filepath.Join(pinRoot(t), "vm1")
	guest := newVM(t, spec)
	guest.addGuestAddress("10.1.0.99")

	conn, err := guest.dial("tcp", "10.1.0.5", serviceIPv4+":7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(roundTrip(conn, 1024)).To(g.Succeed())

	gt.Expect(guest.link.Close()).To(g.Succeed())

	conn, err = guest.dial("tcp", "10.1.0.5", serviceIPv4+":7")
	gt.Expect(err).NotTo(g.HaveOccurred(), "a connection after the process let go of the link")
	gt.Expect(roundTrip(conn, 1024)).To(g.Succeed())

	conn, err = guest.dial("tcp", "10.1.0.99", serviceIPv4+":7")
	if err == nil {
		_ = conn.Close()
	}

	gt.Expect(err).To(g.HaveOccurred(), "a connection from a spoofed source after the process let go of the link")

	spec.Namespace = guest.spec.Namespace
	adopted, err := chaindrive.Adopt(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(adopted.Check()).To(g.Succeed())

	counters, err := adopted.Counters()
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(counters.OutDropSource).To(g.BeNumerically(">", 0), "the counters of the pinned link")
	gt.Expect(counters.OutPass).To(g.BeNumerically(">", 0), "the counters of the pinned link")

	gt.Expect(adopted.Delete()).To(g.Succeed())
	gt.Expect(spec.PinDir).NotTo(g.BeAnExistingFile())
	expectNothingLeft(t, guest.netns, guest.spec)
}

// TestLink_adoptRefusesAnotherLink adopts a pinned link with a spec that it was not built
// for: Adopt fails and leaves the link as it is.
func TestLink_adoptRefusesAnotherLink(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	echo(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":7"), "")

	spec := guestSpec("nkvm1", "vrf-a", "10.1.0.5")
	spec.PinDir = filepath.Join(pinRoot(t), "vm1")
	guest := newVM(t, spec)
	gt.Expect(guest.link.Close()).To(g.Succeed())

	other := spec
	other.Namespace = guest.spec.Namespace
	other.Addresses = append(other.Addresses, guestSpec("", "", "10.1.0.6").Addresses...)

	_, err := chaindrive.Adopt(other)
	gt.Expect(err).To(g.MatchError(g.ContainSubstring("the pinned link does not match")))

	conn, err := guest.dial("tcp", "10.1.0.5", serviceIPv4+":7")
	gt.Expect(err).NotTo(g.HaveOccurred(), "a connection after a failed adoption")
	gt.Expect(roundTrip(conn, 1024)).To(g.Succeed())

	spec.Namespace = guest.spec.Namespace
	adopted, err := chaindrive.Adopt(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(adopted.Delete()).To(g.Succeed())
}

// TestLink_pinDirs checks the pin directories that Create refuses: one that a link is pinned
// in already, and one that is not in a bpffs.
func TestLink_pinDirs(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)

	spec := guestSpec("nkvm1", "vrf-a", "10.1.0.5")
	spec.PinDir = filepath.Join(pinRoot(t), "vm1")
	guest := newVM(t, spec)

	again := guestSpec("nkvm2", "vrf-a", "10.1.0.6")
	again.Namespace = netnsPath(newNetns(t))
	again.PinDir = spec.PinDir
	_, err := chaindrive.Create(again)
	gt.Expect(err).To(g.MatchError(g.ContainSubstring("pinned in the pin directory already")))

	again.PinDir = filepath.Join(t.TempDir(), "vm2")
	_, err = chaindrive.Create(again)
	gt.Expect(err).To(g.MatchError(g.ContainSubstring("not in a bpffs")))

	_, err = os.Stat(filepath.Join(spec.PinDir, "link_guest_out"))
	gt.Expect(err).NotTo(g.HaveOccurred(), "the pins of the first link")
	gt.Expect(guest.link.Check()).To(g.Succeed())
}

// TestLink_adoptReplacesAnotherLayout adopts a link pinned at another layout version, and
// one whose layout version is not pinned, as when the process stopped while it pinned the
// link: Adopt gives each a new instance of the programs and maps, and the guest keeps its
// traffic.
func TestLink_adoptReplacesAnotherLayout(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	echo(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":7"), "")

	spec := guestSpec("nkvm1", "vrf-a", "10.1.0.5")
	spec.PinDir = filepath.Join(pinRoot(t), "vm1")

	restore := chaindrive.SetLayoutVersion(99)
	guest := newVM(t, spec)
	restore()

	before, err := guest.link.ProgramIDs()
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(guest.link.Close()).To(g.Succeed())
	spec.Namespace = guest.spec.Namespace

	replaced, err := chaindrive.Adopt(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())

	after, err := replaced.ProgramIDs()
	gt.Expect(err).NotTo(g.HaveOccurred())

	for i := range after {
		gt.Expect(after[i]).NotTo(g.Equal(before[i]), "program %d of the new instance", i)
	}

	gt.Expect(replaced.Check()).To(g.Succeed(), "one program on each hook, the maps of the spec")
	gt.Expect(filepath.Join(spec.PinDir, "next")).NotTo(g.BeAnExistingFile())

	conn, err := guest.dial("tcp", "10.1.0.5", serviceIPv4+":7")
	gt.Expect(err).NotTo(g.HaveOccurred(), "a connection after the replacement")
	gt.Expect(roundTrip(conn, 1024)).To(g.Succeed())

	// The replacement pinned the layout of this version: the next adoption takes it over.
	gt.Expect(replaced.Close()).To(g.Succeed())
	gt.Expect(os.Remove(filepath.Join(spec.PinDir, "layout"))).To(g.Succeed())

	again, err := chaindrive.Adopt(spec)
	gt.Expect(err).NotTo(g.HaveOccurred(), "a link whose layout version is not pinned")
	gt.Expect(again.Check()).To(g.Succeed())
	gt.Expect(again.Delete()).To(g.Succeed())
	expectNothingLeft(t, guest.netns, guest.spec)
}

// TestLink_replacementCarriesFlows replaces the link of a guest that takes replies only
// while it has a connection open, and checks that the peer can send on it first: the new
// instance shares the flow maps of the old one. A link pinned at a layout newer than this
// version gets new flow maps, as this version may not read its own, and the peer cannot.
func TestLink_replacementCarriesFlows(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)

	older := chaindrive.LayoutVersion() - 1
	g.NewWithT(t).Expect(older).To(g.BeNumerically(">=", chaindrive.FlowsSince()))

	for _, tc := range []struct {
		name    string
		pinned  uint64
		carried bool
		// The cases share a network namespace, so each has its own VRF and guest.
		vrf   string
		table uint32
		guest string
	}{
		{name: "older layout", pinned: older, carried: true, vrf: "vrf-a", table: 10, guest: "nkvm1"},
		{name: "newer layout", pinned: chaindrive.LayoutVersion() + 1, vrf: "vrf-b", table: 11, guest: "nkvm2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gt := g.NewWithT(t)

			addVRF(t, tc.vrf, tc.table, serviceIPv4)
			listener := listenVRF(t, tc.vrf, "tcp", serviceIPv4+":7")

			accepted := make(chan net.Conn, 1)
			go func() {
				conn, err := listener.Accept()
				if err == nil {
					accepted <- conn
				}
			}()

			spec := guestSpec(tc.guest, tc.vrf, "10.1.0.5")
			spec.PinDir = filepath.Join(pinRoot(t), tc.guest)
			spec.IngressRepliesOnly = true

			restore := chaindrive.SetLayoutVersion(tc.pinned)
			guest := newVM(t, spec)
			restore()

			conn, err := guest.dial("tcp", "10.1.0.5", serviceIPv4+":7")
			gt.Expect(err).NotTo(g.HaveOccurred())
			defer conn.Close()

			peer := <-accepted
			defer peer.Close()

			// The guest opens the connection and the peer answers, through the old instance.
			gt.Expect(sendOver(conn, peer, "hello")).To(g.Succeed())
			gt.Expect(sendOver(peer, conn, "hello back")).To(g.Succeed())

			gt.Expect(guest.link.Close()).To(g.Succeed())
			spec.Namespace = guest.spec.Namespace

			replaced, err := chaindrive.Adopt(spec)
			gt.Expect(err).NotTo(g.HaveOccurred())
			defer replaced.Delete()

			// The peer sends first, through the new instance.
			err = sendOver(peer, conn, "after the replacement")
			if tc.carried {
				gt.Expect(err).NotTo(g.HaveOccurred(), "the peer reaches the guest on its connection")
			} else {
				gt.Expect(err).To(g.HaveOccurred(), "the new instance has no flows of a newer layout")
			}
		})
	}
}

// sendOver writes a message on one end of a connection and reads it on the other, within a
// second.
func sendOver(from, to net.Conn, message string) error {
	if _, err := from.Write([]byte(message)); err != nil {
		return err
	}

	if err := to.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}

	buf := make([]byte, len(message))
	if _, err := io.ReadFull(to, buf); err != nil {
		return err
	}

	if string(buf) != message {
		return fmt.Errorf("read %q, want %q", buf, message)
	}

	return nil
}

// programsOn counts the programs on a hook of a device.
func programsOn(t *testing.T, ifindex int, attach ebpf.AttachType) int {
	t.Helper()

	result, err := link.QueryPrograms(link.QueryOptions{Target: ifindex, Attach: attach})
	g.NewWithT(t).Expect(err).NotTo(g.HaveOccurred())

	return len(result.Programs)
}

// TestLink_replacementIsMakeBeforeBreak stops a replacement after the new programs are
// attached and pinned beside the old ones, as a crash would, and checks that the new ones
// decide: the old instance passes the guest and the new one, built for a policy of no
// egress, drops it. The next adoption ends the replacement, and leaves one instance.
func TestLink_replacementIsMakeBeforeBreak(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	echo(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":7"), "")

	spec := guestSpec("nkvm1", "vrf-a", "10.1.0.5")
	spec.PinDir = filepath.Join(pinRoot(t), "vm1")
	guest := newVM(t, spec)
	gt.Expect(guest.link.Close()).To(g.Succeed())

	conn, err := guest.dial("tcp", "10.1.0.5", serviceIPv4+":7")
	gt.Expect(err).NotTo(g.HaveOccurred(), "the old instance passes the guest")
	gt.Expect(roundTrip(conn, 1024)).To(g.Succeed())

	// A link whose layout version is not pinned gets a new instance.
	gt.Expect(os.Remove(filepath.Join(spec.PinDir, "layout"))).To(g.Succeed())

	closed := spec
	closed.Namespace = guest.spec.Namespace
	closed.Egress = &chaindrive.EgressPolicy{Mode: chaindrive.EgressNone}

	restore := chaindrive.SetAfterStage(errors.New("stopped"))
	_, err = chaindrive.Adopt(closed)
	restore()
	gt.Expect(err).To(g.MatchError("stopped"))

	primary, err := netlink.LinkByName("nkvm1")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(programsOn(t, primary.Attrs().Index, ebpf.AttachNetkitPeer)).To(g.Equal(2), "the old and the new program")
	gt.Expect(filepath.Join(spec.PinDir, "next", "layout")).To(g.BeAnExistingFile(), "the new instance is completely pinned")

	conn, err = guest.dial("tcp", "10.1.0.5", serviceIPv4+":7")
	if err == nil {
		gt.Expect(roundTrip(conn, 1024)).NotTo(g.Succeed(), "the new instance, in front, decides")
	}

	staged, err := link.LoadPinnedLink(filepath.Join(spec.PinDir, "next", "link_guest_out"), nil)
	gt.Expect(err).NotTo(g.HaveOccurred())

	stagedInfo, err := staged.Info()
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(staged.Close()).To(g.Succeed())

	adopted, err := chaindrive.Adopt(closed)
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(adopted.Check()).To(g.Succeed(), "one program on each hook, the rules of the new policy")

	ids, err := adopted.ProgramIDs()
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(ids[1]).To(g.Equal(stagedInfo.Program), "the adoption ended the replacement with the staged instance")
	gt.Expect(filepath.Join(spec.PinDir, "next")).NotTo(g.BeAnExistingFile())

	conn, err = guest.dial("tcp", "10.1.0.5", serviceIPv4+":7")
	if err == nil {
		gt.Expect(roundTrip(conn, 1024)).NotTo(g.Succeed(), "the new instance after the replacement")
	}

	gt.Expect(adopted.Delete()).To(g.Succeed())
	expectNothingLeft(t, guest.netns, guest.spec)
}

// TestLink_adoptKeepsTheSamePrograms adopts a link that this version pinned: its programs
// stay, since the same object loaded again has the same instructions.
func TestLink_adoptKeepsTheSamePrograms(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)

	spec := guestSpec("nkvm1", "vrf-a", "10.1.0.5")
	spec.PinDir = filepath.Join(pinRoot(t), "vm1")
	guest := newVM(t, spec)

	before, err := guest.link.ProgramIDs()
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(guest.link.Close()).To(g.Succeed())

	spec.Namespace = guest.spec.Namespace
	adopted, err := chaindrive.Adopt(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())

	after, err := adopted.ProgramIDs()
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(after).To(g.Equal(before))
	gt.Expect(adopted.Delete()).To(g.Succeed())
}

// TestLink_adoptUpgradesThePrograms adopts a link that another version of the programs
// pinned, as after an upgrade of flintlockd: the programs of this version take the place of
// the old ones on their links, an open connection of the guest survives, and the counters
// keep counting.
func TestLink_adoptUpgradesThePrograms(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	echo(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":7"), "")

	spec := guestSpec("nkvm1", "vrf-a", "10.1.0.5")
	spec.PinDir = filepath.Join(pinRoot(t), "vm1")

	restore := chaindrive.SetProgramVersion()
	guest := newVM(t, spec)
	restore()

	conn, err := guest.dial("tcp", "10.1.0.5", serviceIPv4+":7")
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(exchange(conn, 1024)).To(g.Succeed())

	before, err := guest.link.ProgramIDs()
	gt.Expect(err).NotTo(g.HaveOccurred())

	passed := guest.counters().OutPass
	gt.Expect(guest.link.Close()).To(g.Succeed())

	spec.Namespace = guest.spec.Namespace
	adopted, err := chaindrive.Adopt(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())

	after, err := adopted.ProgramIDs()
	gt.Expect(err).NotTo(g.HaveOccurred())

	for i := range after {
		gt.Expect(after[i]).NotTo(g.Equal(before[i]), "program %d is replaced", i)
	}

	gt.Expect(roundTrip(conn, 1024)).To(g.Succeed(), "the connection opened before the upgrade")

	counters, err := adopted.Counters()
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(counters.OutPass).To(g.BeNumerically(">", passed), "the counters of the old programs")
	gt.Expect(adopted.Check()).To(g.Succeed())
	gt.Expect(adopted.Delete()).To(g.Succeed())
}

// TestLink_adoptRefusesAnotherGuest adopts a pinned link with the spec of another guest MAC:
// the frozen configuration of its programs differs, so Adopt refuses it.
func TestLink_adoptRefusesAnotherGuest(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10)

	spec := guestSpec("nkvm1", "vrf-a", "10.1.0.5")
	spec.PinDir = filepath.Join(pinRoot(t), "vm1")
	guest := newVM(t, spec)

	before, err := guest.link.ProgramIDs()
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(guest.link.Close()).To(g.Succeed())

	other := spec
	other.Namespace = guest.spec.Namespace
	other.GuestMAC = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x42}

	_, err = chaindrive.Adopt(other)
	gt.Expect(err).To(g.MatchError(g.ContainSubstring("frozen configuration")))

	spec.Namespace = guest.spec.Namespace
	adopted, err := chaindrive.Adopt(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())

	after, err := adopted.ProgramIDs()
	gt.Expect(err).NotTo(g.HaveOccurred())
	gt.Expect(after).To(g.Equal(before), "the refused adoption changed nothing")
	gt.Expect(adopted.Delete()).To(g.Succeed())
}

// TestLink_adoptPutsThePolicyOfTheSpecInPlace adopts a link whose rules are not those of the
// spec, as after a crash between an update of the link and the record of the new policy:
// the adoption puts the policy of the spec in place, whichever it is, instead of refusing.
func TestLink_adoptPutsThePolicyOfTheSpecInPlace(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	echo(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":7"), "")

	allow := &chaindrive.EgressPolicy{Mode: chaindrive.EgressAllowList, Allow: []chaindrive.EgressRule{{
		Prefix: netip.MustParsePrefix(serviceIPv4 + "/32"),
		Ports:  []chaindrive.PortRange{{Protocol: chaindrive.ProtocolTCP, First: 7, Last: 7}},
	}}}
	none := &chaindrive.EgressPolicy{Mode: chaindrive.EgressNone}

	spec := guestSpec("nkvm1", "vrf-a", "10.1.0.5")
	spec.PinDir = filepath.Join(pinRoot(t), "vm1")
	spec.Egress = allow
	guest := newVM(t, spec)

	reaches := func() error {
		conn, err := guest.dial("tcp", "", serviceIPv4+":7")
		if err != nil {
			return err
		}

		return roundTrip(conn, 1024)
	}

	gt.Expect(reaches()).To(g.Succeed())

	// The link gets another policy, and flintlockd stops before it records it.
	gt.Expect(guest.link.UpdateEgress(none)).To(g.Succeed())
	gt.Expect(reaches()).NotTo(g.Succeed())
	gt.Expect(guest.link.Close()).To(g.Succeed())

	spec.Namespace = guest.spec.Namespace
	adopted, err := chaindrive.Adopt(spec)
	gt.Expect(err).NotTo(g.HaveOccurred(), "the policy of the spec, which the link no longer has")
	gt.Expect(adopted.Check()).To(g.Succeed())
	gt.Expect(reaches()).To(g.Succeed())
	gt.Expect(adopted.Close()).To(g.Succeed())

	spec.Egress = none
	adopted, err = chaindrive.Adopt(spec)
	gt.Expect(err).NotTo(g.HaveOccurred(), "the new policy, which the link does not have yet")
	gt.Expect(reaches()).NotTo(g.Succeed())
	gt.Expect(adopted.Delete()).To(g.Succeed())
}
