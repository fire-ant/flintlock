//go:build e2e
// +build e2e

package e2e_test

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	. "github.com/onsi/gomega"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/liquidmetal-dev/flintlock/api/services/microvm/v1alpha1"
	"github.com/liquidmetal-dev/flintlock/api/types"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
	u "github.com/liquidmetal-dev/flintlock/test/e2e/utils"
)

const (
	// previousFlintlockdEnv is the path of an earlier build of flintlockd, which the upgrade
	// test builds the links of a microVM with, and previousCommitEnv the commit it was built
	// from, for the log.
	previousFlintlockdEnv = "E2E_FLINTLOCKD_PREVIOUS"
	previousCommitEnv     = "E2E_FLINTLOCKD_PREVIOUS_COMMIT"

	upgradeStreamPort = "8090"
	upgradeMarker     = "flintlock-e2e upgrade"
	// upgradeChunk is what the stream of the upgrade test sends every upgradeTick.
	upgradeChunk = 1024
	upgradeTick  = 100 * time.Millisecond
)

// TestE2EUpgrade runs the links of a microVM through two real builds of flintlockd (ADR
// 1439): an earlier build, from E2E_FLINTLOCKD_PREVIOUS, builds the link, then this build
// adopts it, the earlier build adopts it back, and this build adopts it again. The guest of a
// network that takes replies only holds a TCP stream from the host open all the while.
//
// After each change of build, the test checks what the kernel holds, not what flintlockd
// logs, which is the same for every outcome:
//   - a link pinned at another layout is replaced: every pinned map is a new one, but for the
//     flow maps, which this build shares with an instance of an older layout;
//   - a link pinned at the same layout is taken over: every pinned map is the one before;
//   - the pin directory has the pins of the build that adopted it, and nothing else;
//   - each hook of the link runs the program of its pin, and no other.
func TestE2EUpgrade(t *testing.T) {
	RegisterTestingT(t)

	previous := os.Getenv(previousFlintlockdEnv)
	if previous == "" {
		t.Skipf("NOT RUN: set %s to the path of an earlier build of flintlockd to test upgrades", previousFlintlockdEnv)
	}

	if environmentLeftRunning {
		t.Skip("a previous test left its environment running, use -run to run this test on its own")
	}

	environmentLeftRunning = params.SkipTeardown || params.SkipDelete

	Expect(previous).To(BeAnExistingFile())
	log.Printf("TEST INFO: the earlier flintlockd is %s, built from %q", previous, os.Getenv(previousCommitEnv))

	mountBPFFS(t)

	log.Printf("TEST STEP: making VRF %s with address %s", routedVRF, routedHostAddress)
	run(t, "ip", "link", "add", routedVRF, "type", "vrf", "table", routedVRFTable)
	defer func() { _ = exec.Command("ip", "link", "del", routedVRF).Run() }()
	run(t, "ip", "link", "set", routedVRF, "up")
	run(t, "ip", "addr", "add", routedHostAddress+"/32", "dev", routedVRF)

	stream := newUpgradeStream(t)
	defer stream.close()

	r := u.NewRunner(params, "--routed-network",
		fmt.Sprintf("%s=%s,mtu=%s,gateway=%s/16,ingress=replies", routedNetwork, routedVRF, routedRouteMTU, routedGateway))
	defer func() {
		log.Println("TEST STEP: cleaning up running processes")
		r.Teardown()
	}()

	log.Println("TEST STEP: performing setup")
	r.Setup()

	current := r.FlintlockdBinary()

	for _, provider := range params.Providers {
		t.Run(provider.Name, func(t *testing.T) {
			RegisterTestingT(t)
			runUpgrade(t, &r, stream, provider, previous, current)
		})
	}

	// The deferred cleanups fail the test itself, not the last subtest.
	RegisterTestingT(t)
}

// runUpgrade creates a microVM with the earlier build, and changes the build of flintlockd
// three times under it. It leaves this build running.
func runUpgrade(t *testing.T, r *u.Runner, stream *upgradeStream, provider u.Provider, previous, current string) {
	t.Helper()

	const statePath = "/var/lib/flintlock/vm/%s/%s/%s"

	r.StopFlintlockd()
	client := r.StartFlintlockdBinary(previous)

	mvmID, mvmNS := "mvm-upgrade-"+provider.Name, "ns-upgrade"
	spec, err := u.NewMicroVMSpec(provider, mvmID, mvmNS, upgradeStreamCommand())
	Expect(err).NotTo(HaveOccurred())

	iface := spec.Interfaces[0]
	iface.DeviceId = "eth0"
	iface.Network = pointy(routedNetwork)
	spec.Interfaces = []*types.NetworkInterface{iface}
	guestIP, _, _ := strings.Cut(iface.Address.Address, "/")

	log.Printf("TEST STEP: creating MicroVM %s with %s, with the earlier flintlockd", mvmID, guestIP)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	created, err := client.CreateMicroVM(ctx, &v1alpha1.CreateMicroVMRequest{Microvm: spec})
	Expect(err).NotTo(HaveOccurred())

	uid := *created.Microvm.Spec.Uid
	stateDir := fmt.Sprintf(statePath, mvmNS, mvmID, uid)
	defer func() { cleanupOnFailure(t, client, provider, stateDir, mvmNS, uid) }()

	var (
		vmmPid  int
		primary string
	)

	Eventually(func(g Gomega) error {
		pid, err := u.VerifyVMM(stateDir, provider)
		g.Expect(err).NotTo(HaveOccurred())

		vmmPid = pid

		res := u.GetMVM(client, uid)
		g.Expect(res.Microvm.Status.State).To(Equal(types.MicroVMStatus_CREATED))

		primary = res.Microvm.Status.NetworkInterfaces["eth0"].GetHostDeviceName()

		return nil
	}, "120s").Should(Succeed())

	waitForBoot(provider, stateDir, mvmID, mvmNS, vmmPid, bootTimeout)

	log.Println("TEST STEP: waiting for the guest to open the stream from the host")
	Eventually(stream.connections(guestIP), "120s", "2s").Should(BeNumerically(">=", 1))
	stream.expectFlowing(guestIP, "the stream through the link of the earlier flintlockd")

	pins := filepath.Join(linkPinRoot, uid)
	namespace := "/run/netns/flintlock-" + uid
	built := snapshotLink(t, pins, primary, namespace)
	log.Printf("TEST INFO: the earlier flintlockd pinned layout %d: %v", built.layout, built.pins)

	upgraded, client := changeBuild(t, r, stream, uid, guestIP, current, "this flintlockd", true, primary, pins, namespace, built)
	Expect(upgraded.layout).NotTo(Equal(built.layout), "the builds pin different layouts, so the test replaces the link")
	expectStatus(client, uid, primary)

	downgraded, client := changeBuild(t, r, stream, uid, guestIP, previous, "the earlier flintlockd", false, primary, pins, namespace, upgraded)
	Expect(downgraded.pins).To(Equal(built.pins), "the pins of the earlier flintlockd, and nothing else")

	again, client := changeBuild(t, r, stream, uid, guestIP, current, "this flintlockd", true, primary, pins, namespace, downgraded)
	Expect(again.pins).To(Equal(upgraded.pins), "the pins of this flintlockd, and nothing else")
	expectStatus(client, uid, primary)

	Expect(u.PidRunning(vmmPid)).To(BeTrue())

	saveArtefacts(t, stateDir)

	if params.SkipDelete {
		return
	}

	log.Println("TEST STEP: deleting the MicroVM with this flintlockd")
	Expect(u.DeleteMVM(client, uid)).To(Succeed())

	Eventually(func(g Gomega) error {
		g.Expect(stateDir).NotTo(BeAnExistingFile())
		g.Expect(u.PidRunning(vmmPid)).To(BeFalse())
		g.Expect(exec.Command("ip", "link", "show", primary).Run()).To(HaveOccurred(), "the primary is gone")
		g.Expect(pins).NotTo(BeAnExistingFile())

		return nil
	}, "120s").Should(Succeed())
}

// changeBuild stops flintlockd, keeps the guest's stream flowing while it is stopped, starts
// the build at bin and waits for it to adopt the link, and checks the link that the new
// build holds against the one before.
func changeBuild(
	t *testing.T, r *u.Runner, stream *upgradeStream, uid, guest, bin, name string, carriesFlows bool,
	primary, pins, namespace string, before linkSnapshot,
) (linkSnapshot, v1alpha1.MicroVMClient) {
	t.Helper()

	r.StopFlintlockd()
	Expect(stream.expectFlowing(guest, "the stream while flintlockd is stopped")).
		To(BeTrue(), "the guest keeps its connection while flintlockd is stopped")

	gap := stream.resetGap(guest)
	log.Printf("TEST STEP: starting %s, which adopts the link %s", name, primary)
	client := r.StartFlintlockdBinary(bin)
	Eventually(r.FlintlockdOutput, "120s", "2s").Should(ContainSubstring("adopted the pinned routed link " + primary))

	after := snapshotLink(t, pins, primary, namespace)
	log.Printf("TEST INFO: %s holds layout %d: %v", name, after.layout, after.pins)

	if after.layout == before.layout {
		log.Println("TEST STEP: verifying that the link was taken over: its maps are the ones before")
		Expect(after.maps).To(Equal(before.maps))
	} else {
		log.Println("TEST STEP: verifying that the link was replaced: each of its maps is a new one, but for the " +
			"flow maps that this build shares")
		for pin, id := range after.maps {
			old, ok := before.maps[pin]
			if !ok {
				continue
			}

			if carriesFlows && (pin == "map_flows" || pin == "map_out_flows") {
				Expect(id).To(Equal(old), "map %s is shared", pin)
			} else {
				Expect(id).NotTo(Equal(old), "map %s is new", pin)
			}
		}
	}

	Expect(after.pins).NotTo(ContainElement(HavePrefix("next")), "no replacement is left half done")
	after.expectHooksRunPins()

	// A replacement by this build shares the flow maps of the instance that it replaces, so
	// the guest keeps its connection. The earlier build starts with no flows, so a network
	// that takes replies only drops what the peer of a connection sends until the guest
	// sends on it again: a connection on which the guest only waits may stall for good, and
	// the guest opens it again.
	logDrops(client, uid)
	watch := watchDrops(client, uid)
	kept := stream.expectFlowing(guest, "the stream after "+name+" adopted the link")
	watch.stop()
	logDrops(client, uid)
	logDropEvents(watch)
	log.Printf("TEST INFO: after %s adopted the link, the guest kept its connection: %t; the longest the "+
		"guest acknowledged nothing: %s (while flintlockd was stopped: %s)", name, kept, stream.resetGap(guest), gap)

	if carriesFlows {
		Expect(kept).To(BeTrue(), "the guest keeps its connection through a replacement by %s", name)
	}

	return after, client
}

// logDrops logs the counters of the link of a microVM that count dropped packets.
func logDrops(client v1alpha1.MicroVMClient, uid string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	state, err := client.GetNetworkState(ctx, &v1alpha1.GetNetworkStateRequest{Uid: uid})
	if err != nil || len(state.GetInterfaces()) == 0 {
		log.Printf("TEST INFO: no network state: %v", err)

		return
	}

	drops := map[string]uint64{}
	for name, value := range state.GetInterfaces()[0].GetCounters() {
		if strings.Contains(name, "drop") && value > 0 {
			drops[name] = value
		}
	}

	log.Printf("TEST INFO: the link counts the drops %v", drops)
}

// logDropEvents logs the packets that a watch saw dropped, counted by what they were.
func logDropEvents(watch dropWatch) {
	seen := map[string]int{}

	for {
		select {
		case event := <-watch.events:
			seen[fmt.Sprintf("%s %s %s %s>%s", event.GetReason(), event.GetDirection(), event.GetProtocol(),
				event.GetSource(), event.GetDestination())]++

			continue
		default:
		}

		break
	}

	log.Printf("TEST INFO: the link dropped %v", seen)
}

// expectStatus checks that the running flintlockd serves the microVM and the network.
func expectStatus(client v1alpha1.MicroVMClient, uid, primary string) {
	res := u.GetMVM(client, uid)
	Expect(res.Microvm.Status.State).To(Equal(types.MicroVMStatus_CREATED))
	Expect(res.Microvm.Status.NetworkInterfaces["eth0"].GetHostDeviceName()).To(Equal(primary))

	info, err := client.ServerInfo(context.Background(), &emptypb.Empty{})
	Expect(err).NotTo(HaveOccurred())
	Expect(info.GetNetworks()).To(ContainElement(HaveField("Name", routedNetwork)))
}

// linkSnapshot is what the kernel holds of the link of a microVM.
type linkSnapshot struct {
	layout uint64
	// pins are the names in the pin directory, with those of its subdirectories.
	pins []string
	// maps are the IDs of the pinned maps, by the name of their pins.
	maps map[string]ebpf.MapID
	// pinned are the IDs of the programs of the pinned links, by the name of their pins, and
	// attached the IDs of the programs on their hooks.
	pinned, attached map[string][]ebpf.ProgramID
}

func snapshotLink(t *testing.T, dir, primary, namespace string) linkSnapshot {
	t.Helper()

	snap := linkSnapshot{
		maps: map[string]ebpf.MapID{}, pinned: map[string][]ebpf.ProgramID{}, attached: map[string][]ebpf.ProgramID{},
	}

	Expect(filepath.WalkDir(dir, func(path string, _ os.DirEntry, err error) error {
		if err != nil || path == dir {
			return err
		}

		rel, _ := filepath.Rel(dir, path)
		snap.pins = append(snap.pins, rel)

		return nil
	})).To(Succeed())
	slices.Sort(snap.pins)

	for _, pin := range snap.pins {
		path := filepath.Join(dir, pin)

		switch {
		case pin == "layout":
			marker, err := ebpf.LoadPinnedMap(path, &ebpf.LoadPinOptions{ReadOnly: true})
			Expect(err).NotTo(HaveOccurred())
			Expect(marker.Lookup(uint32(0), &snap.layout)).To(Succeed())
			marker.Close()
		case strings.HasPrefix(pin, "map_"):
			m, err := ebpf.LoadPinnedMap(path, &ebpf.LoadPinOptions{ReadOnly: true})
			Expect(err).NotTo(HaveOccurred())
			info, err := m.Info()
			Expect(err).NotTo(HaveOccurred())
			id, _ := info.ID()
			snap.maps[pin] = id
			m.Close()
		case strings.HasPrefix(pin, "link_"):
			// The kernel opens no link read-only.
			l, err := link.LoadPinnedLink(path, nil)
			Expect(err).NotTo(HaveOccurred())
			info, err := l.Info()
			Expect(err).NotTo(HaveOccurred())
			snap.pinned[pin] = append(snap.pinned[pin], info.Program)
			l.Close()
		}
	}

	primaryLink, err := net.InterfaceByName(primary)
	Expect(err).NotTo(HaveOccurred())

	snap.attached["link_guest_out"] = attachedPrograms(primaryLink.Index, ebpf.AttachNetkitPeer)
	snap.attached["link_guest_in"] = attachedPrograms(primaryLink.Index, ebpf.AttachNetkitPrimary)
	snap.attached["link_tap_in"] = inNamespace(namespace, func() []ebpf.ProgramID {
		tap, err := net.InterfaceByName(chaindrive.DefaultTapName)
		Expect(err).NotTo(HaveOccurred())

		return attachedPrograms(tap.Index, ebpf.AttachTCXIngress)
	})

	return snap
}

// expectHooksRunPins checks that each hook of the link runs the program of its pinned link,
// and no other program, such as one of a build before.
func (snap linkSnapshot) expectHooksRunPins() {
	for pin, attached := range snap.attached {
		Expect(attached).To(Equal(snap.pinned[pin]), "the programs on the hook of %s", pin)
	}
}

func attachedPrograms(ifindex int, attach ebpf.AttachType) []ebpf.ProgramID {
	result, err := link.QueryPrograms(link.QueryOptions{Target: ifindex, Attach: attach})
	Expect(err).NotTo(HaveOccurred())

	ids := []ebpf.ProgramID{}
	for _, prog := range result.Programs {
		ids = append(ids, prog.ID)
	}

	return ids
}

// inNamespace runs fn on a thread in the network namespace at path.
func inNamespace[T any](path string, fn func() T) T {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	own, err := os.Open("/proc/thread-self/ns/net")
	Expect(err).NotTo(HaveOccurred())
	defer own.Close()

	target, err := os.Open(path)
	Expect(err).NotTo(HaveOccurred())
	defer target.Close()

	Expect(unix.Setns(int(target.Fd()), unix.CLONE_NEWNET)).To(Succeed())
	defer func() { Expect(unix.Setns(int(own.Fd()), unix.CLONE_NEWNET)).To(Succeed()) }()

	return fn()
}

// upgradeStreamCommand makes the guest read a stream from the server of the host, and open it
// again when it ends, such as when its connection stalls for 10 seconds.
func upgradeStreamCommand() string {
	url := fmt.Sprintf("http://%s:%s/stream", routedHostAddress, upgradeStreamPort)

	return fmt.Sprintf(`nohup sh -c 'while true; do curl -s -N -o /dev/null -Y 1 -y 10 --connect-timeout 5 %[1]s;`+
		` echo "%[2]s stream-exit=$?" >/dev/console; sleep 1; done' >/dev/null 2>&1 &`, url, upgradeMarker)
}

// upgradeStream is a server in the VRF of the host that sends each guest that asks a stream
// that does not end, and measures how long it stalls.
type upgradeStream struct {
	server *http.Server

	mu     sync.Mutex
	guests map[string]*guestStream
}

// guestStream is the stream of one guest: how many times it opened it, how many bytes of it
// the guest acknowledged over all its connections, and the longest that it acknowledged
// nothing since the last reset. What the server wrote is no measure: the writes succeed
// while the socket buffer has room, whether the guest gets them or not.
type guestStream struct {
	opened  int
	acked   int64
	lastAck time.Time
	gap     time.Duration
}

// connKey is the key of the connection of a request in its context.
type connKey struct{}

// ackSample is how often the server reads what a guest acknowledged.
const ackSample = 50 * time.Millisecond

func newUpgradeStream(t *testing.T) *upgradeStream {
	t.Helper()

	config := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var bindErr error
		if err := raw.Control(func(fd uintptr) {
			bindErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, routedVRF)
		}); err != nil {
			return err
		}

		return bindErr
	}}

	listener, err := config.Listen(context.Background(), "tcp", routedHostAddress+":"+upgradeStreamPort)
	Expect(err).NotTo(HaveOccurred())

	stream := &upgradeStream{guests: map[string]*guestStream{}}
	chunk := make([]byte, upgradeChunk)

	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("/stream", func(w http.ResponseWriter, req *http.Request) {
		guest, _, _ := net.SplitHostPort(req.RemoteAddr)

		stream.mu.Lock()
		g := stream.of(guest)
		g.opened++
		base := g.acked
		g.lastAck = time.Now()
		stream.mu.Unlock()

		conn, ok := req.Context().Value(connKey{}).(*net.TCPConn)
		if !ok {
			http.Error(w, "not a TCP connection", http.StatusInternalServerError)

			return
		}

		raw, err := conn.SyscallConn()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)

			return
		}

		done := make(chan struct{})
		defer close(done)

		go stream.sampleAcks(guest, base, raw, done)

		flusher, _ := w.(http.Flusher)
		ticker := time.NewTicker(upgradeTick)
		defer ticker.Stop()

		for {
			select {
			case <-req.Context().Done():
				return
			case <-ticker.C:
			}

			if _, err := w.Write(chunk); err != nil {
				return
			}

			if flusher != nil {
				flusher.Flush()
			}
		}
	})

	stream.server = &http.Server{
		Handler: mux, ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, conn)
		},
	}
	go func() { _ = stream.server.Serve(listener) }()

	return stream
}

// of returns the stream of a guest. The caller holds mu.
func (s *upgradeStream) of(guest string) *guestStream {
	if s.guests[guest] == nil {
		s.guests[guest] = &guestStream{}
	}

	return s.guests[guest]
}

// sampleAcks reads what the guest acknowledged of a connection, on top of base from its
// connections before, until done.
func (s *upgradeStream) sampleAcks(guest string, base int64, raw syscall.RawConn, done <-chan struct{}) {
	ticker := time.NewTicker(ackSample)
	defer ticker.Stop()

	for {
		select {
		case <-done:
			return
		case <-ticker.C:
		}

		var (
			info    *unix.TCPInfo
			infoErr error
		)

		if err := raw.Control(func(fd uintptr) {
			info, infoErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		}); err != nil || infoErr != nil {
			return
		}

		s.ackedTo(guest, base+int64(info.Bytes_acked))
	}
}

func (s *upgradeStream) ackedTo(guest string, total int64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	g := s.of(guest)
	if total <= g.acked {
		return
	}

	now := time.Now()
	if gap := now.Sub(g.lastAck); gap > g.gap {
		g.gap = gap
	}

	g.acked = total
	g.lastAck = now
}

func (s *upgradeStream) connections(guest string) func() int {
	return func() int {
		s.mu.Lock()
		defer s.mu.Unlock()

		return s.of(guest).opened
	}
}

func (s *upgradeStream) acked(guest string) func() int64 {
	return func() int64 {
		s.mu.Lock()
		defer s.mu.Unlock()

		return s.of(guest).acked
	}
}

// resetGap returns the longest that a guest acknowledged nothing of its stream since the
// last reset.
func (s *upgradeStream) resetGap(guest string) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()

	g := s.of(guest)
	gap := g.gap
	g.gap = 0

	return gap
}

// expectFlowing checks that the guest acknowledges 20 more chunks of its stream, on the
// connection it had or on one that it opened again, and reports whether it kept its
// connection.
func (s *upgradeStream) expectFlowing(guest, what string) bool {
	log.Printf("TEST STEP: verifying %s", what)

	opened, before := s.connections(guest)(), s.acked(guest)()
	Eventually(s.acked(guest), "60s", "500ms").Should(BeNumerically(">=", before+20*upgradeChunk), what)

	return s.connections(guest)() == opened
}

func (s *upgradeStream) close() {
	_ = s.server.Close()
}
