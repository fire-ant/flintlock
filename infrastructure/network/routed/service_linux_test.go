package routed_test

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	g "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/core/ports"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/routed"
)

// The tests build real links. Each runs in a child process in a new network namespace,
// which stands for the host, so that it changes no network of the machine. They need root,
// netkit and VRF support, and skip without root.

const (
	childEnv = "ROUTED_TEST_CHILD"
	vrfName  = "vrf-test"
	vrfTable = 100
)

func inOwnNetns(t *testing.T) bool {
	t.Helper()

	if os.Getenv(childEnv) == "1" {
		return true
	}

	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}

	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), childEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}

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

func newService(t *testing.T) (ports.RoutedNetworkService, string) {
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

	dir := t.TempDir()

	return routed.New(&routed.Config{
		NamespaceDir: dir,
		Networks: []routed.Network{{
			Name: "infra", VRF: vrfName, RouteMTU: 1450, Mark: chaindrive.Mark{Value: 0x10000, Mask: 0xff0000},
		}},
	}), dir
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

func detachInput(attachment *ports.RoutedAttachment) ports.RoutedDetachInput {
	return ports.RoutedDetachInput{HostDeviceName: attachment.HostDeviceName, Namespace: attachment.Namespace}
}

func TestAttachAndDetach(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	svc, dir := newService(t)

	attachment, err := svc.Attach(ctx, ports.RoutedAttachInput{
		VMID: vmid(t), Network: "infra", Address: "10.100.1.2/24", MAC: "02:00:00:00:00:09",
	})
	g.Expect(err).NotTo(g.HaveOccurred())

	g.Expect(attachment.HostDeviceName).To(g.HavePrefix("flnk"))
	g.Expect(len(attachment.HostDeviceName)).To(g.BeNumerically("<=", 15))
	g.Expect(attachment.Namespace).To(g.Equal(filepath.Join(dir, "flintlock-01J0000000000000000000TEST")))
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

	exists, err := svc.Exists(ctx, detachInput(attachment))
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(exists).To(g.BeTrue())

	g.Expect(svc.Detach(ctx, detachInput(attachment))).To(g.Succeed())

	_, err = netlink.LinkByName(attachment.HostDeviceName)
	g.Expect(err).To(g.BeAssignableToTypeOf(netlink.LinkNotFoundError{}))
	g.Expect(attachment.Namespace).NotTo(g.BeAnExistingFile())

	exists, err = svc.Exists(ctx, detachInput(attachment))
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(exists).To(g.BeFalse())

	g.Expect(svc.Detach(ctx, detachInput(attachment))).To(g.Succeed(), "detaching twice")
}

// TestDetachAfterRestart detaches a link that another service built, as after a restart of
// flintlockd.
func TestDetachAfterRestart(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	before, dir := newService(t)

	attachment, err := before.Attach(ctx, ports.RoutedAttachInput{VMID: vmid(t), Network: "infra", Address: "10.100.1.2/24"})
	g.Expect(err).NotTo(g.HaveOccurred())

	mac, err := net.ParseMAC(attachment.MAC)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(mac[0]&1).To(g.BeZero(), "a generated MAC is unicast")
	g.Expect(mac[0]&2).NotTo(g.BeZero(), "a generated MAC is locally administered")

	after := routed.New(&routed.Config{NamespaceDir: dir})
	g.Expect(after.Detach(ctx, detachInput(attachment))).To(g.Succeed())

	_, err = netlink.LinkByName(attachment.HostDeviceName)
	g.Expect(err).To(g.BeAssignableToTypeOf(netlink.LinkNotFoundError{}))
	g.Expect(attachment.Namespace).NotTo(g.BeAnExistingFile())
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
	input := ports.RoutedAttachInput{VMID: vmid(t), Network: "infra", Address: "10.100.1.2/24"}

	first, err := svc.Attach(ctx, input)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(svc.Detach(ctx, ports.RoutedDetachInput{HostDeviceName: first.HostDeviceName})).To(g.Succeed())
	g.Expect(first.Namespace).To(g.BeAnExistingFile())

	second, err := svc.Attach(ctx, input)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(second.Namespace).To(g.Equal(first.Namespace))
	g.Expect(linksIn(t, second.Namespace)).To(g.ContainElement(chaindrive.DefaultTapName))
	g.Expect(svc.Detach(ctx, detachInput(second))).To(g.Succeed())
}

func TestAttachRejects(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	g.RegisterTestingT(t)

	ctx := context.Background()
	svc, dir := newService(t)

	_, err := svc.Attach(ctx, ports.RoutedAttachInput{VMID: vmid(t), Network: "other", Address: "10.100.1.2/24"})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("unknown routed network")))

	_, err = svc.Attach(ctx, ports.RoutedAttachInput{VMID: vmid(t), Network: "infra"})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("needs a static address")))

	// A link that chaindrive refuses leaves no namespace behind.
	_, err = svc.Attach(ctx, ports.RoutedAttachInput{VMID: vmid(t), Network: "infra", Address: "10.100.1.2/24", MAC: "01:00:00:00:00:01"})
	g.Expect(err).To(g.MatchError(g.ContainSubstring("building the routed link")))

	entries, err := os.ReadDir(dir)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(entries).To(g.BeEmpty())
}
