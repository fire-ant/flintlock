package links_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	g "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/core/ports"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/links"
)

// The tests build real links. Each runs in a child process in a new network namespace,
// which stands for the host, and a new mount namespace for the mounts of the namespaces of
// the microVMs, so that it changes no network or mount of the machine. They need root,
// netkit and VRF support, and skip without them.

const (
	childEnv = "ROUTED_TEST_CHILD"
	vrfName  = "vrf-test"
	vrfTable = 100
)

func inOwnNetns(t *testing.T) bool {
	t.Helper()

	if os.Getenv(childEnv) == "1" {
		// Mounts in the new mount namespace do not propagate to the machine.
		g.NewWithT(t).Expect(unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")).To(g.Succeed())

		return true
	}

	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}

	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), childEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET | syscall.CLONE_NEWNS}

	output, err := cmd.CombinedOutput()
	if errors.Is(err, syscall.EPERM) {
		t.Skipf("creating a network namespace: %v", err)
	}

	t.Logf("child output:\n%s", output)

	if strings.Contains(string(output), "--- SKIP") {
		t.Skip("the child skipped")
	}

	if err != nil {
		t.Fatalf("the child failed: %v", err)
	}

	return false
}

// host is the configuration of a routed service, so that a test can start another service
// on it, as flintlockd does after a restart.
type host struct {
	namespaceDir string
	pinRoot      string
}

func (h host) service() ports.LinkService {
	return links.New(&links.Config{
		NamespaceDir: h.namespaceDir,
		PinRoot:      h.pinRoot,
		Networks: []links.Network{{
			Name: "infra", VRF: vrfName, RouteMTU: 1450, Mark: chaindrive.Mark{Value: 0x10000, Mask: 0xff0000},
			Gateway: netip.MustParsePrefix("10.100.1.1/24"),
		}},
	})
}

// pinRoot mounts a bpffs for the test, in the mount namespace of the test child.
func pinRoot(t *testing.T) string {
	t.Helper()

	root := t.TempDir()
	g.Expect(unix.Mount("bpf", root, "bpf", 0, "")).To(g.Succeed())
	t.Cleanup(func() { _ = unix.Unmount(root, unix.MNT_DETACH) })

	return root
}

func newService(t *testing.T) (ports.LinkService, host) {
	t.Helper()

	probe := &netlink.Netkit{LinkAttrs: netlink.LinkAttrs{Name: "nkprobe"}, Mode: netlink.NETKIT_MODE_L3}
	probe.SetPeerAttrs(&netlink.LinkAttrs{Name: "nkprobep"})

	if err := netlink.LinkAdd(probe); err != nil {
		t.Skipf("creating a netkit pair: %v", err)
	}

	_ = netlink.LinkDel(probe)

	vrf := &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: vrfName}, Table: vrfTable}
	if err := netlink.LinkAdd(vrf); err != nil {
		t.Skipf("creating a VRF: %v", err)
	}

	g.Expect(netlink.LinkSetUp(vrf)).To(g.Succeed())

	h := host{namespaceDir: t.TempDir(), pinRoot: pinRoot(t)}

	return h.service(), h
}

func vmid(t *testing.T) models.VMID {
	t.Helper()

	id, err := models.NewVMID("vm", "ns", "01J0000000000000000000TEST")
	g.Expect(err).NotTo(g.HaveOccurred())

	return *id
}

// linksIn returns the names of the links of the network namespace at path.
func linksIn(t *testing.T, path string) []string {
	t.Helper()

	names := []string{}
	errs := make(chan error, 1)

	go func() {
		runtime.LockOSThread()

		origin, err := os.Open("/proc/thread-self/ns/net")
		if err != nil {
			errs <- err

			return
		}
		defer origin.Close()

		target, err := os.Open(path)
		if err != nil {
			errs <- err

			return
		}
		defer target.Close()

		if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
			errs <- err

			return
		}

		links, err := netlink.LinkList()
		for _, link := range links {
			names = append(names, link.Attrs().Name)
		}

		if unix.Setns(int(origin.Fd()), unix.CLONE_NEWNET) == nil {
			runtime.UnlockOSThread()
		}

		errs <- err
	}()

	g.Expect(<-errs).To(g.Succeed())

	return names
}

func detachInput(t *testing.T, attachment *ports.LinkAttachment) ports.LinkDetachInput {
	t.Helper()

	return detachInputOf(vmid(t), attachment)
}

// detachInputOf is the input that detaches the attachment of the microVM vm.
func detachInputOf(vm models.VMID, attachment *ports.LinkAttachment) ports.LinkDetachInput {
	return ports.LinkDetachInput{VMID: vm, HostDeviceName: attachment.HostDeviceName, Namespace: attachment.Namespace}
}

// pinsOf returns the names of the pins of the link of the test microVM.
func pinsOf(t *testing.T, h host) []string {
	t.Helper()

	id := vmid(t)

	entries, err := os.ReadDir(filepath.Join(h.pinRoot, id.UID()))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	g.Expect(err).NotTo(g.HaveOccurred())

	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}

	return names
}

func TestAttachAndDetach(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	svc, h := newService(t)

	attachment, err := svc.Attach(ctx, ports.LinkAttachInput{
		VMID: vmid(t), Network: "infra", Address: "10.100.1.2/24", MAC: "02:00:00:00:00:09",
	})
	g.Expect(err).NotTo(g.HaveOccurred())

	g.Expect(attachment.HostDeviceName).To(g.MatchRegexp("^flnk[0-9a-f]{11}$"))
	g.Expect(attachment.Namespace).To(g.Equal(filepath.Join(h.namespaceDir, "flintlock-01J0000000000000000000TEST")))
	g.Expect(svc.Holds(ctx, attachment.HostDeviceName)).To(g.BeTrue())
	g.Expect(pinsOf(t, h)).To(g.ConsistOf("link_tap_in", "link_guest_out", "link_guest_in",
		"map_sources", "map_rules", "map_flows", "map_counters", "map_events", "map_event_budget", "map_out_flows", "map_limits", "map_limit_state", "map_learned", "map_learnable", "map_claims", "map_claim_budget", "layout"))
	g.Expect(attachment.TapName).To(g.Equal(chaindrive.DefaultTapName))
	g.Expect(attachment.MAC).To(g.Equal("02:00:00:00:00:09"))
	g.Expect(attachment.RouteMTU).To(g.Equal(1450))

	primary, err := netlink.LinkByName(attachment.HostDeviceName)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(attachment.Index).To(g.Equal(primary.Attrs().Index))

	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4,
		&netlink.Route{Table: vrfTable, LinkIndex: primary.Attrs().Index},
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_OIF)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(routes).To(g.ContainElement(g.WithTransform(func(r netlink.Route) string {
		return r.Dst.String()
	}, g.Equal("10.100.1.2/32"))))

	g.Expect(linksIn(t, attachment.Namespace)).To(g.ContainElements(chaindrive.DefaultTapName, chaindrive.DefaultPeerName))

	exists, err := svc.Exists(ctx, detachInput(t, attachment))
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(exists).To(g.BeTrue())

	g.Expect(svc.Detach(ctx, detachInput(t, attachment))).To(g.Succeed())

	_, err = netlink.LinkByName(attachment.HostDeviceName)
	g.Expect(err).To(g.BeAssignableToTypeOf(netlink.LinkNotFoundError{}))
	g.Expect(attachment.Namespace).NotTo(g.BeAnExistingFile())
	g.Expect(pinsOf(t, h)).To(g.BeEmpty())
	g.Expect(svc.Holds(ctx, attachment.HostDeviceName)).To(g.BeFalse())

	exists, err = svc.Exists(ctx, detachInput(t, attachment))
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(exists).To(g.BeFalse())

	g.Expect(svc.Detach(ctx, detachInput(t, attachment))).To(g.Succeed(), "detaching twice")
}

// TestDetachAfterRestart detaches a link that another service built and pinned, as after a
// restart of flintlockd: the link, its pins and the namespace go.
func TestDetachAfterRestart(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	before, h := newService(t)

	attachment, err := before.Attach(ctx, ports.LinkAttachInput{VMID: vmid(t), Network: "infra", Address: "10.100.1.2/24"})
	g.Expect(err).NotTo(g.HaveOccurred())

	mac, err := net.ParseMAC(attachment.MAC)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(mac[0]&1).To(g.BeZero(), "a generated MAC is unicast")
	g.Expect(mac[0]&2).NotTo(g.BeZero(), "a generated MAC is locally administered")

	// A service without networks still detaches the links of earlier ones.
	after := links.New(&links.Config{NamespaceDir: h.namespaceDir, PinRoot: h.pinRoot})
	g.Expect(after.Holds(ctx, attachment.HostDeviceName)).To(g.BeFalse())
	g.Expect(after.Detach(ctx, detachInput(t, attachment))).To(g.Succeed())

	_, err = netlink.LinkByName(attachment.HostDeviceName)
	g.Expect(err).To(g.BeAssignableToTypeOf(netlink.LinkNotFoundError{}))
	g.Expect(attachment.Namespace).NotTo(g.BeAnExistingFile())
	g.Expect(pinsOf(t, h)).To(g.BeEmpty())
}

// TestAttachReplacesLeftNamespace attaches an interface whose namespace an earlier attach
// left without a link.
func TestAttachReplacesLeftNamespace(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	svc, _ := newService(t)
	input := ports.LinkAttachInput{VMID: vmid(t), Network: "infra", Address: "10.100.1.2/24"}

	first, err := svc.Attach(ctx, input)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(svc.Detach(ctx, ports.LinkDetachInput{VMID: vmid(t), HostDeviceName: first.HostDeviceName})).
		To(g.Succeed())
	g.Expect(first.Namespace).To(g.BeAnExistingFile())

	second, err := svc.Attach(ctx, input)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(second.Namespace).To(g.Equal(first.Namespace))
	g.Expect(linksIn(t, second.Namespace)).To(g.ContainElement(chaindrive.DefaultTapName))
	g.Expect(svc.Detach(ctx, detachInput(t, second))).To(g.Succeed())
}

// TestAttachAdoptsAfterRestart attaches an interface again with a new service, as the attach
// step does after a restart of flintlockd, while the VMM keeps the namespace: the service
// adopts the pinned link, with its devices and programs, and does not build it again.
func TestAttachAdoptsAfterRestart(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	before, h := newService(t)
	input := ports.LinkAttachInput{VMID: vmid(t), Network: "infra", Address: "10.100.1.2/24"}

	first, err := before.Attach(ctx, input)
	g.Expect(err).NotTo(g.HaveOccurred())

	// The open namespace stands for the VMM.
	vmm, err := os.Open(first.Namespace)
	g.Expect(err).NotTo(g.HaveOccurred())

	defer vmm.Close()

	after := h.service()
	g.Expect(after.Holds(ctx, first.HostDeviceName)).To(g.BeFalse())

	input.MAC = first.MAC
	second, err := after.Attach(ctx, input)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(*second).To(g.Equal(*first), "the attachment of the adopted link")
	g.Expect(after.Holds(ctx, second.HostDeviceName)).To(g.BeTrue())
	g.Expect(netnsInode(t, second.Namespace)).To(g.Equal(netnsInode(t, fmt.Sprintf("/proc/self/fd/%d", vmm.Fd()))),
		"the namespace of the VMM")

	g.Expect(after.Detach(ctx, detachInput(t, second))).To(g.Succeed())
	g.Expect(pinsOf(t, h)).To(g.BeEmpty())
}

// TestAttachRefusesAnotherPinnedLink attaches an interface with a spec that its pinned link
// was not built for, as when the network of a running microVM changed: the attach fails and
// leaves the link and its pins as they are.
func TestAttachRefusesAnotherPinnedLink(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	before, h := newService(t)
	input := ports.LinkAttachInput{VMID: vmid(t), Network: "infra", Address: "10.100.1.2/24"}

	first, err := before.Attach(ctx, input)
	g.Expect(err).NotTo(g.HaveOccurred())

	after := h.service()
	input.MAC = first.MAC
	input.Address = "10.100.1.3/24"

	_, err = after.Attach(ctx, input)
	g.Expect(err).To(g.MatchError(g.ContainSubstring("adopting the pinned link")))

	primary, err := netlink.LinkByName(first.HostDeviceName)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(primary.Attrs().Index).To(g.Equal(first.Index), "the link is the one built first")
	g.Expect(pinsOf(t, h)).To(g.HaveLen(17))
	g.Expect(after.Holds(ctx, first.HostDeviceName)).To(g.BeFalse())

	g.Expect(after.Detach(ctx, detachInput(t, first))).To(g.Succeed())
}

// TestAttachRebuildsALinkThatIsGone attaches an interface whose pinned link lost its devices,
// as when an operator deleted its primary: the stale pins go and the link is built again.
func TestAttachRebuildsALinkThatIsGone(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	before, h := newService(t)
	input := ports.LinkAttachInput{VMID: vmid(t), Network: "infra", Address: "10.100.1.2/24"}

	first, err := before.Attach(ctx, input)
	g.Expect(err).NotTo(g.HaveOccurred())

	primary, err := netlink.LinkByName(first.HostDeviceName)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(netlink.LinkDel(primary)).To(g.Succeed())

	after := h.service()
	input.MAC = first.MAC

	second, err := after.Attach(ctx, input)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(second.Index).NotTo(g.Equal(first.Index), "a new link")
	g.Expect(pinsOf(t, h)).To(g.HaveLen(17))
	g.Expect(after.Detach(ctx, detachInput(t, second))).To(g.Succeed())
}

func netnsInode(t *testing.T, path string) uint64 {
	t.Helper()

	var stat unix.Stat_t
	g.Expect(unix.Stat(path, &stat)).To(g.Succeed())

	return stat.Ino
}

// TestDetachRefusesOtherDevices detaches a primary whose name is not of flintlock.
func TestDetachRefusesOtherDevices(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	svc, _ := newService(t)

	err := svc.Detach(context.Background(), ports.LinkDetachInput{HostDeviceName: vrfName})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("not a netkit primary of flintlock")))

	_, err = netlink.LinkByName(vrfName)
	g.Expect(err).NotTo(g.HaveOccurred())
}

func TestAttachRejects(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	svc, h := newService(t)

	_, err := svc.Attach(ctx, ports.LinkAttachInput{VMID: vmid(t), Network: "other", Address: "10.100.1.2/24"})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("unknown network")))

	_, err = svc.Attach(ctx, ports.LinkAttachInput{VMID: vmid(t), Network: "infra"})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("needs a static address")))

	// A link that chaindrive refuses leaves no namespace behind.
	_, err = svc.Attach(ctx, ports.LinkAttachInput{VMID: vmid(t), Network: "infra", Address: "10.100.1.2/24", MAC: "01:00:00:00:00:01"})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("building the link")))

	entries, err := os.ReadDir(h.namespaceDir)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(entries).To(g.BeEmpty())
	g.Expect(pinsOf(t, h)).To(g.BeEmpty())
}

// TestSweepRemovesTheLinksOfMicroVMsThatAreGone sweeps with one of two attached microVMs
// live: the link, pins and namespace of the other go, and the live one keeps its link.
func TestSweepRemovesTheLinksOfMicroVMsThatAreGone(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	svc, h := newService(t)

	live, err := models.NewVMID("live", "ns", "01J0000000000000000000LIVE")
	g.Expect(err).NotTo(g.HaveOccurred())

	gone, err := models.NewVMID("gone", "ns", "01J0000000000000000000GONE")
	g.Expect(err).NotTo(g.HaveOccurred())

	kept, err := svc.Attach(ctx, ports.LinkAttachInput{VMID: *live, Network: "infra", Address: "10.100.1.2/24"})
	g.Expect(err).NotTo(g.HaveOccurred())

	swept, err := svc.Attach(ctx, ports.LinkAttachInput{VMID: *gone, Network: "infra", Address: "10.100.1.3/24"})
	g.Expect(err).NotTo(g.HaveOccurred())

	g.Expect(svc.Sweep(ctx, []string{live.UID()})).To(g.Succeed())

	_, err = netlink.LinkByName(swept.HostDeviceName)
	g.Expect(err).To(g.BeAssignableToTypeOf(netlink.LinkNotFoundError{}))
	g.Expect(filepath.Join(h.pinRoot, gone.UID())).NotTo(g.BeAnExistingFile())
	g.Expect(swept.Namespace).NotTo(g.BeAnExistingFile())

	_, err = netlink.LinkByName(kept.HostDeviceName)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(filepath.Join(h.pinRoot, live.UID(), "layout")).To(g.BeAnExistingFile())
	g.Expect(svc.Holds(ctx, kept.HostDeviceName)).To(g.BeTrue())

	g.Expect(svc.Sweep(ctx, []string{live.UID()})).To(g.Succeed(), "sweeping again")
	g.Expect(svc.Detach(ctx, ports.LinkDetachInput{
		VMID: *live, HostDeviceName: kept.HostDeviceName, Namespace: kept.Namespace,
	})).To(g.Succeed())
}

// TestAttachKeepsWhatTheGuestGot restarts the service with a network whose gateway, MTU,
// egress policy and DNS servers changed, and attaches an interface again with what its guest
// got first, as the attach step does from its status: the link is adopted as the guest knows
// it, and not refused for the new configuration of the network.
func TestAttachKeepsWhatTheGuestGot(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	_, h := newService(t)

	before, err := links.ParseRoutedNetwork(vrfName + "=" + vrfName +
		",mtu=1450,gateway=10.100.1.1/24,egress=internet,dns=10.100.0.53")
	g.Expect(err).NotTo(g.HaveOccurred())
	before.Name = "sandbox"

	after, err := links.ParseRoutedNetwork(vrfName + "=" + vrfName +
		",mtu=9000,gateway=10.100.0.1/16,egress=none,dns=10.100.0.54")
	g.Expect(err).NotTo(g.HaveOccurred())
	after.Name = "sandbox"

	first := links.New(&links.Config{NamespaceDir: h.namespaceDir, PinRoot: h.pinRoot, Networks: []links.Network{before}})
	input := ports.LinkAttachInput{VMID: vmid(t), Network: "sandbox", Address: "10.100.1.2/24"}

	got, err := first.Attach(ctx, input)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(got.Gateway).To(g.Equal("10.100.1.1/24"))
	g.Expect(got.RouteMTU).To(g.Equal(1450))
	g.Expect(got.Egress).To(g.Equal("internet;allow=10.100.0.53/32:udp:53+tcp:53"))
	g.Expect(got.Nameservers).To(g.Equal([]string{"10.100.0.53"}))

	restarted := links.New(&links.Config{NamespaceDir: h.namespaceDir, PinRoot: h.pinRoot, Networks: []links.Network{after}})

	recorded := input
	recorded.MAC, recorded.Recorded = got.MAC, true
	recorded.Gateway, recorded.MTU, recorded.Egress, recorded.Nameservers = got.Gateway, got.RouteMTU, got.Egress, got.Nameservers

	again, err := restarted.Attach(ctx, recorded)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(again.Index).To(g.Equal(got.Index), "adopted, not built again")
	g.Expect(*again).To(g.Equal(*got))
	g.Expect(restarted.Detach(ctx, detachInput(t, again))).To(g.Succeed())
}

func vmidN(t *testing.T, i int) models.VMID {
	t.Helper()

	id, err := models.NewVMID(fmt.Sprintf("vm%d", i), "ns", fmt.Sprintf("01J00000000000000000ALLOC%d", i))
	g.Expect(err).NotTo(g.HaveOccurred())

	return *id
}

// detachOnCleanup detaches an attachment when the test ends, so that the mounts of its
// namespace do not keep the temporary directory of the test.
func detachOnCleanup(t *testing.T, svc ports.LinkService, vmid models.VMID, got *ports.LinkAttachment) {
	t.Helper()

	t.Cleanup(func() {
		_ = svc.Detach(context.Background(), ports.LinkDetachInput{
			VMID: vmid, HostDeviceName: got.HostDeviceName, Namespace: got.Namespace,
		})
	})
}

func allocatingService(h host) ports.LinkService {
	return links.New(&links.Config{NamespaceDir: h.namespaceDir, PinRoot: h.pinRoot, Networks: []links.Network{{
		Name: "sandbox", VRF: vrfName, Gateway: netip.MustParsePrefix("10.100.1.1/29"), Allocate: true,
		Mark: chaindrive.Mark{Mask: 0xff0000},
	}}})
}

// TestAttachAllocates attaches interfaces without addresses on a network that allocates:
// each gets the first address that no link of the network has, an attach after a crash that
// lost the status gets the address of the link it built, and the address of a detached link
// is given again.
func TestAttachAllocates(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	_, h := newService(t)
	svc := allocatingService(h)

	attach := func(svc ports.LinkService, i int) *ports.LinkAttachment {
		got, err := svc.Attach(ctx, ports.LinkAttachInput{VMID: vmidN(t, i), Network: "sandbox"})
		g.Expect(err).NotTo(g.HaveOccurred())
		detachOnCleanup(t, svc, vmidN(t, i), got)

		return got
	}

	first, second := attach(svc, 1), attach(svc, 2)
	g.Expect(first.Address).To(g.Equal("10.100.1.2/29"), "the first address but the gateway")
	g.Expect(second.Address).To(g.Equal("10.100.1.3/29"))

	// The status of the first was lost: a new service gives it the address of its link.
	recovered := attach(allocatingService(h), 1)
	g.Expect(recovered.Address).To(g.Equal(first.Address))
	g.Expect(recovered.Index).To(g.Equal(first.Index), "adopted, not built again")

	g.Expect(svc.Detach(ctx, ports.LinkDetachInput{
		VMID: vmidN(t, 1), HostDeviceName: first.HostDeviceName, Namespace: first.Namespace,
	})).To(g.Succeed())

	third := attach(svc, 3)
	g.Expect(third.Address).To(g.Equal("10.100.1.2/29"), "the address of the detached link")

	// 10.100.1.0/29 has six host addresses, one of them the gateway; .7 is the last.
	fourth, fifth, sixth := attach(svc, 4), attach(svc, 5), attach(svc, 6)
	g.Expect([]string{fourth.Address, fifth.Address, sixth.Address}).To(g.Equal(
		[]string{"10.100.1.4/29", "10.100.1.5/29", "10.100.1.6/29"}))

	_, err := svc.Attach(ctx, ports.LinkAttachInput{VMID: vmidN(t, 7), Network: "sandbox"})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("no free address")))
}

// TestAttachAllocatesConcurrently attaches interfaces at once: each gets an address of its own.
func TestAttachAllocatesConcurrently(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	_, h := newService(t)
	svc := links.New(&links.Config{NamespaceDir: h.namespaceDir, PinRoot: h.pinRoot, Networks: []links.Network{{
		Name: "sandbox", VRF: vrfName, Gateway: netip.MustParsePrefix("10.100.1.1/24"), Allocate: true,
		Mark: chaindrive.Mark{Mask: 0xff0000},
	}}})

	const n = 8

	addresses := make(chan string, n)
	errs := make(chan error, n)

	for i := range n {
		go func() {
			got, err := svc.Attach(ctx, ports.LinkAttachInput{VMID: vmidN(t, i), Network: "sandbox"})
			if err != nil {
				errs <- err

				return
			}

			detachOnCleanup(t, svc, vmidN(t, i), got)
			addresses <- got.Address
		}()
	}

	seen := map[string]bool{}

	for range n {
		select {
		case err := <-errs:
			t.Fatalf("an attach failed: %v", err)
		case address := <-addresses:
			g.Expect(seen).NotTo(g.HaveKey(address), "an address given twice")
			seen[address] = true
		}
	}
}

// newUplink makes the uplink of the host for a masquerade: a veth with an address and the
// default route of the main table through it.
func newUplink(t *testing.T) {
	t.Helper()

	uplink := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "up0"}, PeerName: "wan0"}
	g.Expect(netlink.LinkAdd(uplink)).To(g.Succeed())

	link, err := netlink.LinkByName("up0")
	g.Expect(err).NotTo(g.HaveOccurred())

	addr, err := netlink.ParseAddr("192.0.2.1/24")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(netlink.AddrAdd(link, addr)).To(g.Succeed())
	g.Expect(netlink.LinkSetUp(link)).To(g.Succeed())
	g.Expect(netlink.RouteAdd(&netlink.Route{
		LinkIndex: link.Attrs().Index, Gw: net.ParseIP("192.0.2.2"), Flags: int(netlink.FLAG_ONLINK),
	})).To(g.Succeed())

	// The VRF drops what it does not route, and the masquerade takes that.
	for _, dst := range []string{"0.0.0.0/0", "::/0"} {
		_, prefix, err := net.ParseCIDR(dst)
		g.Expect(err).NotTo(g.HaveOccurred())
		g.Expect(netlink.RouteAdd(&netlink.Route{
			Dst: prefix, Table: vrfTable, Type: unix.RTN_UNREACHABLE, Priority: 4278198272,
		})).To(g.Succeed())
	}
}

func masqueradingService(h host) ports.LinkService {
	return links.New(&links.Config{NamespaceDir: h.namespaceDir, PinRoot: h.pinRoot, Networks: []links.Network{{
		Name: "sandbox", VRF: vrfName, Gateway: netip.MustParsePrefix("10.100.1.1/24"), Allocate: true,
		Mark: chaindrive.Mark{Mask: 0xff0000}, Masquerade: &links.Masquerade{Uplink: "up0"},
	}}})
}

// uplinkPrograms returns the IDs of the programs on the tcx ingress of the uplink.
func uplinkPrograms(t *testing.T) []ebpf.ProgramID {
	t.Helper()

	uplink, err := netlink.LinkByName("up0")
	g.Expect(err).NotTo(g.HaveOccurred())

	result, err := link.QueryPrograms(link.QueryOptions{Target: uplink.Attrs().Index, Attach: ebpf.AttachTCXIngress})
	g.Expect(err).NotTo(g.HaveOccurred())

	ids := []ebpf.ProgramID{}
	for _, prog := range result.Programs {
		ids = append(ids, prog.ID)
	}

	return ids
}

// TestAttachMasquerades attaches an interface on a network with a masquerade: the masquerade
// is built with the first attach, on the uplink, pinned beside the links, and kept by a sweep
// and a detach; the attachment records it; a restarted service takes it over without a second
// program on the uplink; and an interface attached first without it keeps it off.
func TestAttachMasquerades(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	_, h := newService(t)
	newUplink(t)

	svc := masqueradingService(h)
	g.Expect(uplinkPrograms(t)).To(g.BeEmpty(), "no masquerade before an attach")

	first, err := svc.Attach(ctx, ports.LinkAttachInput{VMID: vmidN(t, 1), Network: "sandbox"})
	g.Expect(err).NotTo(g.HaveOccurred())
	detachOnCleanup(t, svc, vmidN(t, 1), first)
	g.Expect(first.Masquerade).To(g.BeTrue())
	g.Expect(uplinkPrograms(t)).To(g.HaveLen(1))
	g.Expect(filepath.Join(h.pinRoot, "_masquerade-sandbox", "layout")).To(g.BeAnExistingFile())

	live := vmidN(t, 1)
	g.Expect(svc.Sweep(ctx, []string{live.UID()})).To(g.Succeed())
	g.Expect(filepath.Join(h.pinRoot, "_masquerade-sandbox", "layout")).To(g.BeAnExistingFile(), "kept by a sweep")

	// An interface whose guest was attached without the masquerade keeps it off.
	without, err := svc.Attach(ctx, ports.LinkAttachInput{
		VMID: vmidN(t, 2), Network: "sandbox", Address: "10.100.1.9/24", Recorded: true, Masquerade: false,
	})
	g.Expect(err).NotTo(g.HaveOccurred())
	detachOnCleanup(t, svc, vmidN(t, 2), without)
	g.Expect(without.Masquerade).To(g.BeFalse())

	// A restarted service takes the masquerade over with the first attach.
	restarted := masqueradingService(h)
	recorded := ports.LinkAttachInput{
		VMID: vmidN(t, 1), Network: "sandbox", Address: models.IPAddressCIDR(first.Address), MAC: first.MAC, Recorded: true,
		Gateway: first.Gateway, MTU: first.RouteMTU, Egress: first.Egress, Masquerade: true,
	}
	again, err := restarted.Attach(ctx, recorded)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(again.Index).To(g.Equal(first.Index), "adopted, not built again")
	g.Expect(again.Masquerade).To(g.BeTrue())
	g.Expect(uplinkPrograms(t)).To(g.HaveLen(1), "taken over, not attached twice")

	state, err := restarted.State(ctx, ports.LinkInput{
		VMID: vmidN(t, 1), Network: "sandbox", HostDeviceName: again.HostDeviceName, Index: again.Index,
	})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(state.NATCapacity).To(g.Equal(65536), "the masquerade of the network")

	g.Expect(restarted.Detach(ctx, detachInput(t, again))).To(g.Succeed())
	g.Expect(uplinkPrograms(t)).To(g.HaveLen(1), "kept by a detach")
}

// TestDetachDoesNotBuildAMasquerade detaches an interface of a network whose masquerade was
// never built, with an uplink that is not there: the detach succeeds and builds nothing.
func TestDetachDoesNotBuildAMasquerade(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	_, h := newService(t)

	network := links.Network{
		Name: "sandbox", VRF: vrfName, Gateway: netip.MustParsePrefix("10.100.1.1/24"),
		Mark: chaindrive.Mark{Mask: 0xff0000}, Masquerade: &links.Masquerade{Uplink: "missing0"},
	}
	svc := links.New(&links.Config{NamespaceDir: h.namespaceDir, PinRoot: h.pinRoot, Networks: []links.Network{network}})

	// An IPv6 guest is attached without the masquerade, which is IPv4.
	got, err := svc.Attach(ctx, ports.LinkAttachInput{VMID: vmid(t), Network: "sandbox", Address: "fd00::2/128"})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(got.Masquerade).To(g.BeFalse())

	g.Expect(svc.Detach(ctx, detachInput(t, got))).To(g.Succeed())
	g.Expect(filepath.Join(h.pinRoot, "_masquerade-sandbox")).NotTo(g.BeAnExistingFile())
}

// TestAttachNeedsAGatewayForIPv4 attaches guests to a routed network without a gateway: an
// IPv4 guest is refused, since it would need an on-link route that not every network tool
// of a guest configures (ADR 1437); an IPv6 guest, whose gateway is fe80::1, is attached; and
// an IPv4 link recorded before is attached again with what it had.
func TestAttachNeedsAGatewayForIPv4(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	_, h := newService(t)

	network := links.Network{Name: "v6", VRF: vrfName, Mark: chaindrive.Mark{Mask: 0xff0000}}
	svc := links.New(&links.Config{NamespaceDir: h.namespaceDir, PinRoot: h.pinRoot, Networks: []links.Network{network}})

	_, err := svc.Attach(ctx, ports.LinkAttachInput{VMID: vmidN(t, 1), Network: "v6", Address: "10.100.1.2/32"})
	g.Expect(err).To(g.MatchError(links.ErrNeedsGateway))

	got, err := svc.Attach(ctx, ports.LinkAttachInput{VMID: vmidN(t, 2), Network: "v6", Address: "fd00::2/128"})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(got.Gateway).To(g.BeEmpty())
	g.Expect(svc.Detach(ctx, detachInputOf(vmidN(t, 2), got))).To(g.Succeed())

	recorded, err := svc.Attach(ctx, ports.LinkAttachInput{
		VMID: vmidN(t, 3), Network: "v6", Address: "10.100.1.3/32", Recorded: true, MTU: 1450,
	})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(recorded.Gateway).To(g.BeEmpty())
	g.Expect(svc.Detach(ctx, detachInputOf(vmidN(t, 3), recorded))).To(g.Succeed())
}

// TestDetachForgetsWithoutTheUplink detaches a guest of a masquerade after a restart, with
// the uplink gone: the detach forgets its connections through the pins of the masquerade, and
// succeeds.
func TestDetachForgetsWithoutTheUplink(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	_, h := newService(t)
	newUplink(t)

	got, err := masqueradingService(h).Attach(ctx, ports.LinkAttachInput{VMID: vmidN(t, 1), Network: "sandbox"})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(got.Masquerade).To(g.BeTrue())

	uplink, err := netlink.LinkByName("up0")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(netlink.LinkDel(uplink)).To(g.Succeed())

	restarted := masqueradingService(h)
	g.Expect(restarted.Detach(ctx, ports.LinkDetachInput{
		VMID: vmidN(t, 1), HostDeviceName: got.HostDeviceName, Namespace: got.Namespace,
	})).To(g.Succeed())
}

// TestSweepRemovesTheMasqueradeOfANetworkWithoutOne restarts the service with the network
// without masquerade=: a guest that has the masquerade is refused, with what to do, and the
// sweep removes the masquerade from the uplink and its pins.
func TestSweepRemovesTheMasqueradeOfANetworkWithoutOne(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	_, h := newService(t)
	newUplink(t)

	got, err := masqueradingService(h).Attach(ctx, ports.LinkAttachInput{VMID: vmidN(t, 1), Network: "sandbox"})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(uplinkPrograms(t)).To(g.HaveLen(1))

	without := links.New(&links.Config{NamespaceDir: h.namespaceDir, PinRoot: h.pinRoot, Networks: []links.Network{{
		Name: "sandbox", VRF: vrfName, Gateway: netip.MustParsePrefix("10.100.1.1/24"), Allocate: true,
		Mark: chaindrive.Mark{Mask: 0xff0000},
	}}})
	detachOnCleanup(t, without, vmidN(t, 1), got)

	_, err = without.Attach(ctx, ports.LinkAttachInput{
		VMID: vmidN(t, 1), Network: "sandbox", Address: models.IPAddressCIDR(got.Address), MAC: got.MAC,
		Recorded: true, Gateway: got.Gateway, MTU: got.RouteMTU, Egress: got.Egress, Masquerade: true,
	})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("give the network masquerade= again")))

	live := vmidN(t, 1)
	g.Expect(without.Sweep(ctx, []string{live.UID()})).To(g.Succeed())
	g.Expect(uplinkPrograms(t)).To(g.BeEmpty(), "the masquerade is off the uplink")
	g.Expect(filepath.Join(h.pinRoot, "_masquerade-sandbox")).NotTo(g.BeAnExistingFile())
	g.Expect(filepath.Join(h.pinRoot, live.UID(), "layout")).To(g.BeAnExistingFile(), "the link of the live microVM stays")
}

// TestAttachSources attaches an interface with a shared address and a routed prefix: the
// network routes the prefix to the guest and leaves the route of the shared address to
// whoever moves it. A network that allocates refuses them in the prefix of its gateway.
func TestAttachSources(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	svc, h := newService(t)

	got, err := svc.Attach(ctx, ports.LinkAttachInput{
		VMID: vmid(t), Network: "infra", Address: "10.100.1.2/24",
		Shared: []string{"10.100.1.100"}, Routed: []string{"10.244.1.0/24"},
	})
	g.Expect(err).NotTo(g.HaveOccurred())
	detachOnCleanup(t, svc, vmid(t), got)

	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: vrfTable}, netlink.RT_FILTER_TABLE)
	g.Expect(err).NotTo(g.HaveOccurred())

	destinations := map[string]int{}
	for _, route := range routes {
		if route.Dst != nil {
			destinations[route.Dst.String()] = route.LinkIndex
		}
	}

	g.Expect(destinations).To(g.HaveKeyWithValue("10.244.1.0/24", got.Index), "the routed prefix goes to the guest")
	g.Expect(destinations).NotTo(g.HaveKey("10.100.1.100/32"), "the shared address is routed by whoever moves it")

	for _, input := range []ports.LinkAttachInput{
		{VMID: vmidN(t, 1), Network: "sandbox", Shared: []string{"10.100.1.5"}},
		{VMID: vmidN(t, 2), Network: "sandbox", Routed: []string{"10.100.1.0/28"}},
	} {
		_, err := allocatingService(h).Attach(ctx, input)
		g.Expect(err).To(g.MatchError(g.ContainSubstring("the network allocates the addresses of this prefix")))
	}
}

// TestUpdateEgress attaches an interface with a policy of its own, changes it on the held
// link, goes back to the policy of the network, and adopts the link after a restart with
// the policy of the spec, which the recorded one does not hold.
func TestUpdateEgress(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	svc, h := newService(t)

	allow := &models.EgressPolicy{Mode: models.EgressAllow, Allow: []models.EgressRule{{
		Prefix: "10.0.0.0/8", Ports: []models.PortRange{{Protocol: models.ProtocolTCP, First: 443, Last: 443}},
	}}}

	got, err := svc.Attach(ctx, ports.LinkAttachInput{
		VMID: vmid(t), Network: "infra", Address: "10.100.1.2/24", Policy: &models.EgressPolicy{Mode: models.EgressNone},
	})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(got.Egress).To(g.Equal("none"))

	update := func(svc ports.LinkService, policy *models.EgressPolicy) (string, error) {
		return svc.UpdateEgress(ctx, ports.LinkPolicyInput{
			VMID: vmid(t), Network: "infra", HostDeviceName: got.HostDeviceName, Policy: policy,
		})
	}

	g.Expect(update(svc, allow)).To(g.Equal("allow;allow=10.0.0.0/8:tcp:443"))
	g.Expect(update(svc, nil)).To(g.BeEmpty(), "the network has no policy")
	g.Expect(update(svc, allow)).To(g.Equal("allow;allow=10.0.0.0/8:tcp:443"))

	restarted := h.service()
	_, err = update(restarted, allow)
	g.Expect(err).To(g.MatchError(g.ContainSubstring("does not hold")), "nothing is held before an adoption")

	// The link has the allow list, and the spec has none since, which flintlockd saved but
	// did not put in place before it stopped.
	again, err := restarted.Attach(ctx, ports.LinkAttachInput{
		VMID: vmid(t), Network: "infra", Address: "10.100.1.2/24", MAC: got.MAC,
		Recorded: true, Gateway: got.Gateway, MTU: got.RouteMTU, Egress: "allow;allow=10.0.0.0/8:tcp:443",
		Policy: &models.EgressPolicy{Mode: models.EgressNone},
	})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(again.Index).To(g.Equal(got.Index), "adopted, not built again")
	g.Expect(again.Egress).To(g.Equal("none"))
	g.Expect(restarted.Detach(ctx, detachInput(t, again))).To(g.Succeed())
}

// writeFrame writes an Ethernet frame into the tap of a link, as its guest would, from the
// network namespace of the microVM.
func writeFrame(t *testing.T, namespace, tap string, frame []byte) {
	t.Helper()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	own, err := os.Open("/proc/thread-self/ns/net")
	g.Expect(err).NotTo(g.HaveOccurred())
	defer own.Close()

	target, err := os.Open(namespace)
	g.Expect(err).NotTo(g.HaveOccurred())
	defer target.Close()

	g.Expect(unix.Setns(int(target.Fd()), unix.CLONE_NEWNET)).To(g.Succeed())
	defer func() { g.Expect(unix.Setns(int(own.Fd()), unix.CLONE_NEWNET)).To(g.Succeed()) }()

	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR, 0)
	g.Expect(err).NotTo(g.HaveOccurred())
	defer unix.Close(fd)

	ifr, err := unix.NewIfreq(tap)
	g.Expect(err).NotTo(g.HaveOccurred())
	ifr.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI)
	g.Expect(unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr)).To(g.Succeed())

	_, err = unix.Write(fd, frame)
	g.Expect(err).NotTo(g.HaveOccurred())
}

// TestStateAndEvents reads the counters of a link and watches its drops with two watchers,
// which share one reader of its events: both get a drop, one goes, the other still gets
// drops, and a new watcher can start after both went.
func TestStateAndEvents(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	svc, _ := newService(t)

	got, err := svc.Attach(ctx, ports.LinkAttachInput{VMID: vmid(t), Network: "infra", Address: "10.100.1.2/24"})
	g.Expect(err).NotTo(g.HaveOccurred())
	detachOnCleanup(t, svc, vmid(t), got)

	input := ports.LinkInput{VMID: vmid(t), Network: "infra", HostDeviceName: got.HostDeviceName, Index: got.Index}

	// A frame from a MAC that is not the guest's, which the adapter drops.
	frame := make([]byte, 60)
	copy(frame, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x08, 0x00})
	drop := func() { writeFrame(t, got.Namespace, got.TapName, frame) }

	watch := func(ctx context.Context) <-chan ports.LinkEvent {
		events := make(chan ports.LinkEvent, 64)

		go func() {
			_ = svc.WatchEvents(ctx, input, func(event ports.LinkEvent) error {
				events <- event

				return nil
			})
		}()

		return events
	}

	receives := func(events <-chan ports.LinkEvent) {
		g.Eventually(func() string {
			drop()

			select {
			case event := <-events:
				g.Expect(event.Direction).To(g.Equal("tap"))
				g.Expect(event.Source).To(g.BeEmpty(), "a frame has no addresses")

				return event.Reason
			case <-time.After(100 * time.Millisecond):
				return ""
			}
		}, 5*time.Second).Should(g.Equal("tap_drop_mac"))
	}

	firstCtx, stopFirst := context.WithCancel(ctx)
	secondCtx, stopSecond := context.WithCancel(ctx)

	first, second := watch(firstCtx), watch(secondCtx)
	receives(first)
	receives(second)

	// One drop reaches both watchers: they share the reader of the link, where two readers
	// would each take some of the events.
	time.Sleep(200 * time.Millisecond)

	for _, events := range []<-chan ports.LinkEvent{first, second} {
		for len(events) > 0 {
			<-events
		}
	}

	drop()

	for _, events := range []<-chan ports.LinkEvent{first, second} {
		g.Eventually(events, 2*time.Second).Should(g.Receive(g.HaveField("Reason", "tap_drop_mac")))
	}

	stopFirst()
	receives(second)
	stopSecond()

	thirdCtx, stopThird := context.WithCancel(ctx)
	defer stopThird()
	receives(watch(thirdCtx))

	state, err := svc.State(ctx, input)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(state.Counters["tap_drop_mac"]).To(g.BeNumerically(">=", 3))
	g.Expect(state.Counters).To(g.HaveKey("out_bytes"))
	g.Expect(state.FlowCapacity).To(g.BeNumerically(">", 0))
	g.Expect(state.NATCapacity).To(g.BeZero(), "the network has no masquerade")
}

func dualStackService(h host, repliesOnly bool) ports.LinkService {
	return links.New(&links.Config{NamespaceDir: h.namespaceDir, PinRoot: h.pinRoot, Networks: []links.Network{{
		Name: "sandbox", VRF: vrfName, Gateway: netip.MustParsePrefix("10.100.1.1/24"), Allocate: true,
		Prefix6: netip.MustParsePrefix("2a01:4f8:ffff:1:ff::/80"), IngressRepliesOnly: repliesOnly,
		Mark: chaindrive.Mark{Mask: 0xff0000},
	}}})
}

// TestAttachDualStack attaches new guests of a network with an IPv6 prefix: each gets an
// IPv6 address of it too, routed in the VRF, and gets replies only as the network says. A
// restarted service adopts a link with what the guest got first, and a guest attached
// before the network had the prefix gets none.
func TestAttachDualStack(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	_, h := newService(t)
	svc := dualStackService(h, true)

	first, err := svc.Attach(ctx, ports.LinkAttachInput{VMID: vmidN(t, 1), Network: "sandbox"})
	g.Expect(err).NotTo(g.HaveOccurred())
	detachOnCleanup(t, svc, vmidN(t, 1), first)
	g.Expect(first.Address).To(g.Equal("10.100.1.2/24"))
	g.Expect(first.Address6).To(g.Equal("2a01:4f8:ffff:1:ff::1"))
	g.Expect(first.RepliesOnly).To(g.BeTrue())

	second, err := svc.Attach(ctx, ports.LinkAttachInput{VMID: vmidN(t, 2), Network: "sandbox"})
	g.Expect(err).NotTo(g.HaveOccurred())
	detachOnCleanup(t, svc, vmidN(t, 2), second)
	g.Expect(second.Address6).To(g.Equal("2a01:4f8:ffff:1:ff::2"))

	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: vrfTable}, netlink.RT_FILTER_TABLE)
	g.Expect(err).NotTo(g.HaveOccurred())

	linkedTo := map[string]int{}
	for _, route := range routes {
		if route.Dst != nil {
			linkedTo[route.Dst.String()] = route.LinkIndex
		}
	}

	g.Expect(linkedTo).To(g.HaveKeyWithValue("2a01:4f8:ffff:1:ff::1/128", first.Index))

	// The network gets replies only for new guests: the first keeps what it got.
	restarted := dualStackService(h, false)
	again, err := restarted.Attach(ctx, ports.LinkAttachInput{
		VMID: vmidN(t, 1), Network: "sandbox", Address: models.IPAddressCIDR(first.Address), MAC: first.MAC,
		Recorded: true, Gateway: first.Gateway, MTU: first.RouteMTU, Egress: first.Egress,
		Address6: first.Address6, RepliesOnly: first.RepliesOnly,
	})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(again.Index).To(g.Equal(first.Index), "adopted, not built again")
	g.Expect(again.RepliesOnly).To(g.BeTrue())
	g.Expect(again.Address6).To(g.Equal(first.Address6))

	// A guest recorded without an IPv6 address gets none.
	old, err := restarted.Attach(ctx, ports.LinkAttachInput{
		VMID: vmidN(t, 3), Network: "sandbox", Address: "10.100.1.9/24", Recorded: true,
	})
	g.Expect(err).NotTo(g.HaveOccurred())
	detachOnCleanup(t, restarted, vmidN(t, 3), old)
	g.Expect(old.Address6).To(g.BeEmpty())
	g.Expect(old.RepliesOnly).To(g.BeFalse())
}

// TestUpdateLimits attaches an interface with a rate limit, and changes and lifts it on the
// held link.
func TestUpdateLimits(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	svc, h := newService(t)

	got, err := svc.Attach(ctx, ports.LinkAttachInput{
		VMID: vmid(t), Network: "infra", Address: "10.100.1.2/24",
		RateLimit: &models.RateLimit{EgressBitsPerSecond: 8 << 20},
	})
	g.Expect(err).NotTo(g.HaveOccurred())
	detachOnCleanup(t, svc, vmid(t), got)

	update := func(svc ports.LinkService, limit *models.RateLimit) error {
		return svc.UpdateLimits(ctx, ports.LinkLimitsInput{VMID: vmid(t), HostDeviceName: got.HostDeviceName, RateLimit: limit})
	}

	g.Expect(update(svc, &models.RateLimit{IngressBitsPerSecond: 16 << 20, EgressPacketsPerSecond: 100})).To(g.Succeed())
	g.Expect(update(svc, nil)).To(g.Succeed())
	g.Expect(update(svc, &models.RateLimit{EgressBitsPerSecond: 1000})).NotTo(g.Succeed())
	g.Expect(update(h.service(), nil)).To(g.MatchError(g.ContainSubstring("does not hold")))
}

// fakeUpstream answers A queries with the addresses of names, with a time to live of 30
// seconds, on 127.0.0.1:5354.
func fakeUpstream(t *testing.T, names map[string]string) {
	t.Helper()

	lo, err := netlink.LinkByName("lo")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(netlink.LinkSetUp(lo)).To(g.Succeed())

	conn, err := net.ListenPacket("udp", "127.0.0.1:5354")
	g.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		buf := make([]byte, 512)

		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}

			var query dnsmessage.Message
			if query.Unpack(buf[:n]) != nil || len(query.Questions) != 1 {
				continue
			}

			answer := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: query.ID, Response: true, RecursionAvailable: true},
				Questions: query.Questions,
			}

			if addr, ok := names[query.Questions[0].Name.String()]; ok {
				answer.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{
						Name: query.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30,
					},
					Body: &dnsmessage.AResource{A: netip.MustParseAddr(addr).As4()},
				}}
			}

			packed, err := answer.Pack()
			if err == nil {
				_, _ = conn.WriteTo(packed, from)
			}
		}
	}()
}

func dnsQuery(name string) []byte {
	query := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
		}},
	}

	packed, err := query.Pack()
	g.Expect(err).NotTo(g.HaveOccurred())

	return packed
}

// TestDNSProxyLearns resolves names through the DNS proxy of a network as a guest whose
// allow list has a rule by name: the link of the guest learns the address of that name, for
// the ports of the rule, and not those of other names or of other askers. The proxy also
// serves DNS at its address in the VRF.
func TestDNSProxyLearns(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	_, h := newService(t)
	fakeUpstream(t, map[string]string{"api.test.": "10.200.0.7", "other.test.": "10.200.0.8"})

	vrf, err := netlink.LinkByName(vrfName)
	g.Expect(err).NotTo(g.HaveOccurred())
	proxyAddr, err := netlink.ParseAddr("10.100.0.53/32")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(netlink.AddrAdd(vrf, proxyAddr)).To(g.Succeed())

	network, err := links.ParseRoutedNetwork(vrfName + "=" + vrfName + ",gateway=10.100.1.1/24,egress=allow," +
		"allow=api.test:tcp:443,dnsproxy=10.100.0.53,upstream=127.0.0.1:5354")
	g.Expect(err).NotTo(g.HaveOccurred())
	network.Name = "sandbox"

	svc := links.New(&links.Config{NamespaceDir: h.namespaceDir, PinRoot: h.pinRoot, Networks: []links.Network{network}})

	got, err := svc.Attach(ctx, ports.LinkAttachInput{VMID: vmid(t), Network: "sandbox", Address: "10.100.1.2/24"})
	g.Expect(err).NotTo(g.HaveOccurred())
	detachOnCleanup(t, svc, vmid(t), got)
	g.Expect(got.Nameservers).To(g.Equal([]string{"10.100.0.53"}), "the guest resolves with the proxy")

	guest := netip.MustParseAddr("10.100.1.2")
	for _, name := range []string{"api.test.", "other.test."} {
		answer, err := links.ResolveAs(svc, "sandbox", guest, dnsQuery(name))
		g.Expect(err).NotTo(g.HaveOccurred())

		var message dnsmessage.Message
		g.Expect(message.Unpack(answer)).To(g.Succeed())
		g.Expect(message.Answers).To(g.HaveLen(1), name)
	}

	_, err = links.ResolveAs(svc, "sandbox", netip.MustParseAddr("10.100.1.99"), dnsQuery("api.test."))
	g.Expect(err).NotTo(g.HaveOccurred(), "another asker gets an answer, and teaches no link")

	id := vmid(t)
	state, err := chaindrive.ReadPinnedLink(filepath.Join(h.pinRoot, id.UID()))
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(state.Learned).To(g.HaveLen(1), "the address of the name that the rule allows")
	g.Expect(state.Learned[0].Addr).To(g.Equal(netip.MustParseAddr("10.200.0.7")))
	g.Expect(state.Learned[0].Ports).To(g.Equal([]chaindrive.PortRange{{Protocol: chaindrive.ProtocolTCP, First: 443, Last: 443}}))
	g.Expect(state.Learned[0].ExpiresIn).To(g.BeNumerically("~", 35*time.Second, 2*time.Second))

	// The proxy serves DNS at its address in the VRF.
	dialer := net.Dialer{Timeout: 2 * time.Second, Control: func(_, _ string, conn syscall.RawConn) error {
		var sockErr error
		_ = conn.Control(func(fd uintptr) { sockErr = unix.BindToDevice(int(fd), vrfName) })

		return sockErr
	}}
	conn, err := dialer.Dial("udp", "10.100.0.53:53")
	g.Expect(err).NotTo(g.HaveOccurred())
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Write(dnsQuery("other.test."))
	g.Expect(err).NotTo(g.HaveOccurred())

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	g.Expect(err).NotTo(g.HaveOccurred())

	var message dnsmessage.Message
	g.Expect(message.Unpack(buf[:n])).To(g.Succeed())
	g.Expect(message.Answers).To(g.HaveLen(1))
}

// TestAttachForwardsPorts attaches a guest with a port forward on a network with a
// masquerade: the masquerade forwards the port to it, and the detach removes the forward,
// whether the service holds the masquerade or reaches it through its pins. A network without a
// masquerade, and a guest without an IPv4 address, refuse port forwards.
func TestAttachForwardsPorts(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	svc, h := newService(t)
	newUplink(t)

	web := []models.PortForward{{Protocol: models.ProtocolTCP, Port: 30080, GuestPort: 8000}}
	masquerading := masqueradingService(h)

	got, err := masquerading.Attach(ctx, ports.LinkAttachInput{VMID: vmidN(t, 1), Network: "sandbox", PortForwards: web})
	g.Expect(err).NotTo(g.HaveOccurred())

	pinDir := filepath.Join(h.pinRoot, "_masquerade-sandbox")
	state, err := chaindrive.ReadPinnedMasquerade(pinDir, 0)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(state.Forwards).To(g.ConsistOf(chaindrive.PortForward{
		Protocol: chaindrive.ProtocolTCP, Port: 30080, Guest: netip.MustParseAddr("10.100.1.2"), GuestPort: 8000,
		PrimaryIndex: got.Index,
	}))

	g.Expect(masquerading.Detach(ctx, detachInputOf(vmidN(t, 1), got))).To(g.Succeed())

	state, err = chaindrive.ReadPinnedMasquerade(pinDir, 0)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(state.Forwards).To(g.BeEmpty(), "removed with the link")

	// A restarted service, which has not built the masquerade, removes them through its pins.
	got, err = masquerading.Attach(ctx, ports.LinkAttachInput{VMID: vmidN(t, 2), Network: "sandbox", PortForwards: web})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(masqueradingService(h).Detach(ctx, detachInputOf(vmidN(t, 2), got))).To(g.Succeed())

	state, err = chaindrive.ReadPinnedMasquerade(pinDir, 0)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(state.Forwards).To(g.BeEmpty(), "removed through the pins")

	v6only := vmidN(t, 3)
	_, err = masquerading.Attach(ctx, ports.LinkAttachInput{
		VMID: v6only, Network: "sandbox", Address: "2001:db8::5/128", PortForwards: web,
	})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("port forwards need the masquerade")))
	g.Expect(filepath.Join(h.namespaceDir, "flintlock-"+v6only.UID())).NotTo(g.BeAnExistingFile())

	refused := vmid(t)
	_, err = svc.Attach(ctx, ports.LinkAttachInput{
		VMID: refused, Network: "infra", Address: "10.100.1.2/24", PortForwards: web,
	})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("port forwards need the masquerade")))
	g.Expect(filepath.Join(h.namespaceDir, "flintlock-"+refused.UID())).NotTo(g.BeAnExistingFile(),
		"refused before the link is built")
}

// bridgedService is a service with the network infra and the bridged network ci, on
// the bridge br-ci, whose router is 10.2.0.1.
func bridgedService(t *testing.T, h host) ports.LinkService {
	t.Helper()

	if _, err := netlink.LinkByName("br-ci"); err != nil {
		bridge := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-ci"}}
		g.Expect(netlink.LinkAdd(bridge)).To(g.Succeed())
		g.Expect(netlink.LinkSetUp(bridge)).To(g.Succeed())
	}

	networks, err := links.ParseNetworks(
		[]string{"infra=" + vrfName + ",mark=0x10000"}, []string{"ci=br-ci,gateway=10.2.0.1/24,dns=10.2.0.53", "lab=br-ci"})
	g.Expect(err).NotTo(g.HaveOccurred())

	return links.New(&links.Config{NamespaceDir: h.namespaceDir, PinRoot: h.pinRoot, Networks: networks})
}

// TestAttachBridged attaches a guest to a bridged network: its primary is a port of the
// bridge, the VRF has no route to it, and the attachment records the router of the segment.
// A restarted service adopts it, a sweep treats it as any link, and allow rules by name, which
// need a DNS proxy, are refused at the attach and at an update.
func TestAttachBridged(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	_, h := newService(t)
	svc := bridgedService(t, h)

	got, err := svc.Attach(ctx, ports.LinkAttachInput{VMID: vmidN(t, 1), Network: "ci", Address: "10.2.0.5/24"})
	g.Expect(err).NotTo(g.HaveOccurred())
	detachOnCleanup(t, svc, vmidN(t, 1), got)
	g.Expect(got.Bridged).To(g.BeTrue())
	g.Expect(got.Gateway).To(g.Equal("10.2.0.1/24"), "the router of the segment")
	g.Expect(got.Masquerade).To(g.BeFalse())

	primary, err := netlink.LinkByName(got.HostDeviceName)
	g.Expect(err).NotTo(g.HaveOccurred())

	bridge, err := netlink.LinkByName("br-ci")
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(primary.Attrs().MasterIndex).To(g.Equal(bridge.Attrs().Index), "a port of the bridge")

	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: vrfTable}, netlink.RT_FILTER_TABLE)
	g.Expect(err).NotTo(g.HaveOccurred())

	for _, route := range routes {
		g.Expect(route.LinkIndex).NotTo(g.Equal(primary.Attrs().Index), "no route of the VRF to a bridged guest")
	}

	_, err = svc.Attach(ctx, ports.LinkAttachInput{VMID: vmidN(t, 2), Network: "ci", Address: "10.2.0.6/16"})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("the prefix of the network is /24")))

	// A guest that configures itself, as from a DHCP server of the segment, needs no gateway
	// of the network.
	own, err := svc.Attach(ctx, ports.LinkAttachInput{
		VMID: vmidN(t, 4), Network: "lab", Address: "10.2.0.8/24", CallerNetworkConfig: true,
	})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(svc.Detach(ctx, detachInputOf(vmidN(t, 4), own))).To(g.Succeed())

	byName := &models.EgressPolicy{Mode: models.EgressAllow, Allow: []models.EgressRule{{FQDN: "api.example.com"}}}

	_, err = svc.Attach(ctx, ports.LinkAttachInput{
		VMID: vmidN(t, 3), Network: "ci", Address: "10.2.0.7/24", Policy: byName,
	})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("needs the DNS proxy")))

	_, err = svc.UpdateEgress(ctx, ports.LinkPolicyInput{
		VMID: vmidN(t, 1), Network: "ci", HostDeviceName: got.HostDeviceName, Policy: byName,
	})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("needs the DNS proxy")))

	// A restarted service adopts the link.
	restarted := bridgedService(t, h)
	adopted, err := restarted.Attach(ctx, ports.LinkAttachInput{
		VMID: vmidN(t, 1), Network: "ci", Address: "10.2.0.5/24", MAC: got.MAC,
		Recorded: true, Gateway: got.Gateway, MTU: got.RouteMTU, Egress: got.Egress,
	})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(adopted.Index).To(g.Equal(got.Index), "the same primary")
	g.Expect(restarted.Holds(ctx, got.HostDeviceName)).To(g.BeTrue())

	state, err := restarted.State(ctx, ports.LinkInput{
		VMID: vmidN(t, 1), Network: "ci", HostDeviceName: got.HostDeviceName, Index: got.Index,
	})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(state.Counters).To(g.HaveKey("out_drop_neighbour"))

	g.Expect(restarted.Sweep(ctx, nil)).To(g.Succeed())
	g.Expect(netlink.LinkByName(got.HostDeviceName)).Error().To(g.HaveOccurred(), "swept as any link")
}

// TestAllowByNameNeedsTheProxy refuses allow rules by name on a network without a DNS
// proxy, at the attach and at an update.
func TestAllowByNameNeedsTheProxy(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	svc, _ := newService(t)
	byName := &models.EgressPolicy{Mode: models.EgressAllow, Allow: []models.EgressRule{{FQDN: "api.example.com"}}}

	_, err := svc.Attach(ctx, ports.LinkAttachInput{VMID: vmid(t), Network: "infra", Address: "10.100.1.2/24", Policy: byName})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("needs the DNS proxy")))

	got, err := svc.Attach(ctx, ports.LinkAttachInput{VMID: vmid(t), Network: "infra", Address: "10.100.1.2/24"})
	g.Expect(err).NotTo(g.HaveOccurred())
	detachOnCleanup(t, svc, vmid(t), got)

	_, err = svc.UpdateEgress(ctx, ports.LinkPolicyInput{
		VMID: vmid(t), Network: "infra", HostDeviceName: got.HostDeviceName, Policy: byName,
	})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("needs the DNS proxy")))
}

// TestAttachLearning attaches a guest without an address that learns its addresses to a
// bridged network, and refuses prefixes to learn on a network and a bridged guest
// with neither an address nor prefixes to learn.
func TestAttachLearning(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	_, h := newService(t)
	svc := bridgedService(t, h)

	got, err := svc.Attach(ctx, ports.LinkAttachInput{
		VMID: vmidN(t, 1), Network: "ci", LearnPrefixes: []string{"10.2.0.0/24", "2001:db8:2::/64"},
	})
	g.Expect(err).NotTo(g.HaveOccurred())
	detachOnCleanup(t, svc, vmidN(t, 1), got)

	state, err := svc.State(ctx, ports.LinkInput{
		VMID: vmidN(t, 1), Network: "ci", HostDeviceName: got.HostDeviceName, Index: got.Index,
	})
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(state.LearnedSources).To(g.BeEmpty(), "nothing learned yet")

	_, err = svc.Attach(ctx, ports.LinkAttachInput{VMID: vmidN(t, 2), Network: "ci"})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("static address")))

	_, err = svc.Attach(ctx, ports.LinkAttachInput{
		VMID: vmidN(t, 3), Network: "infra", Address: "10.100.1.2/24", LearnPrefixes: []string{"10.100.1.0/24"},
	})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("only the guest of a bridged network learns")))
}
