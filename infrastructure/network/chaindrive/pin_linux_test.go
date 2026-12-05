package chaindrive_test

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	g "github.com/onsi/gomega"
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

// TestLink_adoptChecksTheLayout adopts a link pinned at another layout version, and one
// whose layout version is not pinned, as when the process stopped while it pinned the link:
// Adopt takes over neither, and leaves both as they are.
func TestLink_adoptChecksTheLayout(t *testing.T) {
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

	gt.Expect(guest.link.Close()).To(g.Succeed())
	spec.Namespace = guest.spec.Namespace

	_, err := chaindrive.Adopt(spec)
	gt.Expect(err).To(g.MatchError(g.ContainSubstring("another layout")))
	gt.Expect(err).To(g.MatchError(g.ContainSubstring("version 99")))

	gt.Expect(os.Remove(filepath.Join(spec.PinDir, "layout"))).To(g.Succeed())

	_, err = chaindrive.Adopt(spec)
	gt.Expect(err).To(g.MatchError(g.ContainSubstring("not completely pinned")))

	conn, err := guest.dial("tcp", "10.1.0.5", serviceIPv4+":7")
	gt.Expect(err).NotTo(g.HaveOccurred(), "a connection after the refused adoptions")
	gt.Expect(roundTrip(conn, 1024)).To(g.Succeed())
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
