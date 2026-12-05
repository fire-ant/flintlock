//go:build e2e
// +build e2e

package e2e_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	. "github.com/onsi/gomega"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/api/services/microvm/v1alpha1"
	"github.com/liquidmetal-dev/flintlock/api/types"
	u "github.com/liquidmetal-dev/flintlock/test/e2e/utils"
)

const (
	sandboxVRF      = "vrf-sandbox"
	sandboxVRFTable = "1001"
	sandboxNetwork  = "sandbox"
	// sandboxGateway is the gateway of the sandbox guests, which get their addresses from its
	// prefix.
	sandboxGateway = "100.64.0.1/24"
	// sandboxUplink is the device of the host that the masquerade sends through, with
	// sandboxUplinkAddress, to the network namespace sandboxInternet.
	sandboxUplink        = "up0"
	sandboxUplinkAddress = "192.0.2.1"
	sandboxInternet      = "e2e-internet"
	sandboxInternetPeer  = "192.0.2.2"
	// sandboxServer is a public address of the "internet", which the guest reaches only
	// through the masquerade.
	sandboxServer = "9.9.9.9"
	sandboxMarker = "flintlock-e2e sandbox"
	// sandboxPayloadSize is big enough for segmentation offload on both ways.
	sandboxPayloadSize = 8 << 20
	// sandboxMetrics is where flintlock-metrics serves.
	sandboxMetrics = "127.0.0.1:9109"
)

// TestE2ERoutedSandbox boots a microvm on a sandbox network with each of the providers: a
// routed network that allocates the address of the guest, lets it reach the internet only,
// and masquerades it with eBPF behind the uplink of the host. The guest downloads a payload
// from a server on the "internet", a network namespace behind the uplink, and uploads it
// again, over and over; the server sees the address of the uplink only, and both copies
// arrive whole. The masquerade is pinned, so the guest keeps reaching the server while
// flintlockd is stopped, and after the next flintlockd takes it over.
func TestE2ERoutedSandbox(t *testing.T) {
	RegisterTestingT(t)

	if environmentLeftRunning {
		t.Skip("a previous test left its environment running, use -run to run this test on its own")
	}

	environmentLeftRunning = params.SkipTeardown || params.SkipDelete

	mountBPFFS(t)

	log.Printf("TEST STEP: making VRF %s", sandboxVRF)
	run(t, "ip", "link", "add", sandboxVRF, "type", "vrf", "table", sandboxVRFTable)
	defer func() { _ = exec.Command("ip", "link", "del", sandboxVRF).Run() }()
	run(t, "ip", "link", "set", sandboxVRF, "up")

	server := newInternet(t)
	defer server.close()

	r := u.NewRunner(params, "--routed-network", fmt.Sprintf("%s=%s,gateway=%s,allocate,egress=internet,masquerade=%s",
		sandboxNetwork, sandboxVRF, sandboxGateway, sandboxUplink))
	defer func() {
		log.Println("TEST STEP: cleaning up running processes")
		r.Teardown()
	}()
	log.Println("TEST STEP: performing setup, starting flintlockd server with a sandbox network")
	flintlockClient := r.Setup()

	stopMetrics := r.StartMetrics(sandboxMetrics)
	defer stopMetrics()

	for _, provider := range params.Providers {
		t.Run(provider.Name, func(t *testing.T) {
			RegisterTestingT(t)
			flintlockClient = runSandbox(t, &r, flintlockClient, provider, server)
		})
	}

	log.Println("TEST STEP: verifying that one masquerade served every guest")
	Expect(uplinkPrograms(t)).To(HaveLen(1), "the program of the masquerade on the uplink")
	Expect(filepath.Join(routedPinRoot, "_masquerade-"+sandboxNetwork, "layout")).To(BeAnExistingFile())
}

func runSandbox(
	t *testing.T, r *u.Runner, flintlockClient v1alpha1.MicroVMClient, provider u.Provider, server *internet,
) v1alpha1.MicroVMClient {
	t.Helper()

	const statePath = "/var/lib/flintlock/vm/%s/%s/%s"

	mvmID, mvmNS := "mvm-sandbox-"+provider.Name, "ns-sandbox"

	spec, err := u.NewMicroVMSpec(provider, mvmID, mvmNS, sandboxProbeCommand())
	Expect(err).NotTo(HaveOccurred())

	// The interface has no address: the network allocates one.
	iface := spec.Interfaces[0]
	iface.DeviceId = "eth0"
	iface.Address = nil
	iface.Network = pointy(sandboxNetwork)
	spec.Interfaces = []*types.NetworkInterface{iface}

	log.Printf("TEST STEP: creating MicroVM on sandbox network %s", sandboxNetwork)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	created, err := flintlockClient.CreateMicroVM(ctx, &v1alpha1.CreateMicroVMRequest{Microvm: spec})
	Expect(err).NotTo(HaveOccurred())

	uid := *created.Microvm.Spec.Uid
	stateDir := fmt.Sprintf(statePath, mvmNS, mvmID, uid)
	defer cleanupOnFailure(t, flintlockClient, provider, stateDir, mvmNS, uid)

	var (
		vmmPid  int
		primary string
	)

	Eventually(func(g Gomega) error {
		pid, err := u.VerifyVMM(stateDir, provider)
		g.Expect(err).NotTo(HaveOccurred())

		vmmPid = pid

		res := u.GetMVM(flintlockClient, uid)
		g.Expect(res.Microvm.Status.State).To(Equal(types.MicroVMStatus_CREATED))

		primary = res.Microvm.Status.NetworkInterfaces["eth0"].GetHostDeviceName()

		return nil
	}, "120s").Should(Succeed())

	waitForBoot(provider, stateDir, mvmID, mvmNS, vmmPid, bootTimeout)

	log.Println("TEST STEP: waiting for the guest to download and upload the payload through the masquerade")
	first := waitForProbe(stateDir, provider, 0, "180s")
	log.Printf("TEST INFO: the guest reports %s", first.line)
	Expect(first.addr).To(HavePrefix("100.64.0."), "an address that the network allocated")

	log.Println("TEST STEP: verifying that the server saw the address of the uplink only, at ports of the masquerade")
	server.expectMasqueraded()

	log.Println("TEST STEP: reading the network state of the guest with GetNetworkState")
	expectNetworkState(flintlockClient, uid)

	log.Println("TEST STEP: reading the network metrics of the guest from flintlock-metrics")
	Eventually(func() float64 { return scrapeBytes(uid, "out") }, "30s", "2s").
		Should(BeNumerically(">=", sandboxPayloadSize))
	Expect(scrapeMetrics()).To(ContainSubstring(`flintlock_masquerade_connections_capacity{network="sandbox"} 65536`))

	// The masquerade and the link of the guest are pinned, so the guest keeps reaching the
	// server while flintlockd is stopped, and the next flintlockd takes them over.
	r.StopFlintlockd()

	log.Println("TEST STEP: waiting for the guest to reach the server while flintlockd is stopped")
	stopped := waitForProbe(stateDir, provider, first.n, "60s")
	Expect(u.PidRunning(vmmPid)).To(BeTrue())

	log.Println("TEST STEP: verifying that the metrics keep coming while flintlockd is stopped")
	before := scrapeBytes(uid, "out")
	Eventually(func() float64 { return scrapeBytes(uid, "out") }, "30s", "2s").Should(BeNumerically(">", before))

	flintlockClient = r.StartFlintlockd()

	log.Printf("TEST STEP: waiting for flintlockd to adopt the link %s", primary)
	Eventually(r.FlintlockdOutput, "120s", "2s").Should(ContainSubstring("adopted the pinned routed link " + primary))

	log.Println("TEST STEP: waiting for the guest to reach the server after the restart")
	restarted := waitForProbe(stateDir, provider, stopped.n, "60s")
	Expect(uplinkPrograms(t)).To(HaveLen(1), "the masquerade is taken over, not attached again")
	server.expectMasqueraded()

	// The policy of the interface changes while the microVM runs, and stays through a restart
	// of flintlockd.
	log.Println("TEST STEP: cutting the guest off with UpdateNetworkPolicy, and watching its drops")
	drops := watchDrops(flintlockClient, uid)
	updatePolicy(flintlockClient, uid, &types.EgressPolicy{Mode: types.EgressPolicy_NONE})
	blocked := waitForFailedProbe(stateDir, provider, restarted.n, "90s")
	Eventually(drops.events, "30s").Should(Receive(And(
		HaveField("Reason", "out_drop_blocked"),
		HaveField("Direction", "out"),
		HaveField("Destination", sandboxServer+":8080"),
	)), "a drop of the guest's connection to the server")
	drops.stop()

	r.StopFlintlockd()
	flintlockClient = r.StartFlintlockd()
	Eventually(r.FlintlockdOutput, "120s", "2s").Should(ContainSubstring("adopted the pinned routed link " + primary))

	log.Println("TEST STEP: verifying that the guest stays cut off after a restart of flintlockd")
	blocked = waitForFailedProbe(stateDir, provider, blocked.n, "90s")

	log.Println("TEST STEP: going back to the policy of the network")
	updatePolicy(flintlockClient, uid, &types.EgressPolicy{Mode: types.EgressPolicy_NETWORK})
	waitForProbe(stateDir, provider, blocked.n, "90s")

	saveArtefacts(t, stateDir)

	if params.SkipDelete {
		log.Println("TEST STEP: skipping delete")

		return flintlockClient
	}

	log.Println("TEST STEP: deleting the MicroVM")
	Expect(u.DeleteMVM(flintlockClient, uid)).To(Succeed())

	Eventually(func(g Gomega) error {
		g.Expect(stateDir).NotTo(BeAnExistingFile())
		g.Expect(exec.Command("ip", "link", "show", primary).Run()).To(HaveOccurred(), "the primary is gone")

		return nil
	}, "120s").Should(Succeed())

	return flintlockClient
}

// sandboxProbeCommand starts a unit that downloads the payload from the server, uploads it
// again, and writes a line to the console each time: how many times it has, the address of the
// guest, the HTTP status of the download, and the SHA-256 of the payload that it downloaded
// and that the server got.
func sandboxProbeCommand() string {
	url := fmt.Sprintf("http://%s:8080", sandboxServer)
	script := fmt.Sprintf(`n=0; while [ $n -lt 300 ]; do n=$((n+1));`+
		` code=$(curl -s -m 30 --connect-timeout 5 -o /tmp/payload -w '%%{http_code}' %[1]s/payload || echo curl-failed);`+
		` down=$(sha256sum </tmp/payload | cut -c1-64);`+
		` up=$(curl -s -m 30 --connect-timeout 5 --data-binary @/tmp/payload %[1]s/upload || echo curl-failed);`+
		` addr=$(ip -4 -o addr show scope global | awk '{print $4}' | head -1);`+
		` echo "%[2]s n=$n addr=$addr get=$code down=$down up=$up" >/dev/console; rm -f /tmp/payload; sleep 3; done`,
		url, sandboxMarker)

	// The script goes in base64, so that no shell of cloud-init expands it.
	return fmt.Sprintf(`command -v curl >/dev/null || echo "%s curl-missing" >/dev/console; `+
		`echo %s | base64 -d >/usr/local/bin/sandbox-probe && systemd-run --unit sandbox-probe /bin/sh /usr/local/bin/sandbox-probe`,
		sandboxMarker, base64.StdEncoding.EncodeToString([]byte(script)))
}

func updatePolicy(client v1alpha1.MicroVMClient, uid string, policy *types.EgressPolicy) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	_, err := client.UpdateNetworkPolicy(ctx, &v1alpha1.UpdateNetworkPolicyRequest{
		Uid: uid, DeviceId: "eth0", Egress: policy,
	})
	Expect(err).NotTo(HaveOccurred())
}

// waitForFailedProbe waits for a line of the probe after the nth that did not reach the
// server, and returns it.
func waitForFailedProbe(stateDir string, provider u.Provider, after int, timeout string) probe {
	var got probe

	Eventually(func(g Gomega) {
		lines := probeLines(g, stateDir, provider)

		found := false

		for _, p := range lines {
			if p.n > after && p.code != "200" {
				got, found = p, true

				break
			}
		}

		g.Expect(found).To(BeTrue(), "no probe after %d that failed", after)
	}, timeout, "3s").Should(Succeed())

	return got
}

func expectNetworkState(client v1alpha1.MicroVMClient, uid string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	state, err := client.GetNetworkState(ctx, &v1alpha1.GetNetworkStateRequest{Uid: uid})
	Expect(err).NotTo(HaveOccurred())
	Expect(state.Interfaces).To(HaveLen(1))

	iface := state.Interfaces[0]
	log.Printf("TEST INFO: the link counts %v, and tracks %d connections", iface.Counters, len(iface.Connections))

	Expect(iface.DeviceId).To(Equal("eth0"))
	Expect(iface.Network).To(Equal(sandboxNetwork))
	Expect(iface.Counters["out_bytes"]).To(BeNumerically(">=", sandboxPayloadSize), "the upload")
	Expect(iface.Counters["in_bytes"]).To(BeNumerically(">=", sandboxPayloadSize), "the download")
	Expect(iface.NatCapacity).To(Equal(uint32(65536)))
	Expect(iface.Connections).To(ContainElement(And(
		HaveField("Kind", v1alpha1.Connection_MASQUERADE),
		HaveField("Protocol", "tcp"),
		HaveField("Peer", sandboxServer+":8080"),
	)), "a connection of the guest through the masquerade")
}

type dropWatch struct {
	events chan *v1alpha1.NetworkEvent
	stop   func()
}

// watchDrops streams the drops of the links of a microvm until stop.
func watchDrops(client v1alpha1.MicroVMClient, uid string) dropWatch {
	ctx, cancel := context.WithCancel(context.Background())

	stream, err := client.WatchNetworkEvents(ctx, &v1alpha1.WatchNetworkEventsRequest{Uid: uid})
	Expect(err).NotTo(HaveOccurred())

	events := make(chan *v1alpha1.NetworkEvent, 1024)

	go func() {
		for {
			event, err := stream.Recv()
			if err != nil {
				return
			}

			select {
			case events <- event:
			default:
			}
		}
	}()

	return dropWatch{events: events, stop: cancel}
}

func scrapeMetrics() string {
	resp, err := http.Get("http://" + sandboxMetrics + "/network") //nolint:noctx // a test
	if err != nil {
		return ""
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	return string(body)
}

// scrapeBytes returns the bytes that the guest of a microvm sent (out) or got (in), as
// flintlock-metrics serves them, or -1.
func scrapeBytes(uid, direction string) float64 {
	for _, line := range strings.Split(scrapeMetrics(), "\n") {
		if strings.HasPrefix(line, "flintlock_network_bytes_total{") && strings.Contains(line, `uid="`+uid+`"`) &&
			strings.Contains(line, `direction="`+direction+`"`) {
			var value float64

			fields := strings.Fields(line)
			if _, err := fmt.Sscanf(fields[len(fields)-1], "%g", &value); err == nil {
				return value
			}
		}
	}

	return -1
}

type probe struct {
	line       string
	n          int
	addr, code string
	down, up   string
}

// probeLines returns the lines of the probe on the console of the guest.
func probeLines(g Gomega, stateDir string, provider u.Provider) []probe {
	content, err := os.ReadFile(filepath.Join(stateDir, provider.ConsoleFile))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(string(content)).NotTo(ContainSubstring(sandboxMarker + " curl-missing"))

	var lines []probe

	for _, line := range strings.Split(string(content), "\n") {
		i := strings.Index(line, sandboxMarker+" n=")
		if i < 0 {
			continue
		}

		var p probe

		text := strings.TrimSpace(line[i+len(sandboxMarker)+1:])
		if _, err := fmt.Sscanf(text, "n=%d addr=%s get=%s down=%s up=%s", &p.n, &p.addr, &p.code, &p.down, &p.up); err != nil {
			// A failed probe has no up, and may have no address of the server's answer.
			if _, err := fmt.Sscanf(text, "n=%d addr=%s get=%s", &p.n, &p.addr, &p.code); err != nil {
				continue
			}
		}

		p.line = strings.TrimSpace(line)
		lines = append(lines, p)
	}

	return lines
}

// waitForProbe waits for a line of the probe after the nth with the payload whole on both
// ways, and returns it.
func waitForProbe(stateDir string, provider u.Provider, after int, timeout string) probe {
	want := hex.EncodeToString(sha256Of(payload()))

	var got probe

	Eventually(func(g Gomega) {
		found := false

		for _, p := range probeLines(g, stateDir, provider) {
			if p.n > after && p.code == "200" && p.down == want && p.up == want {
				got, found = p, true

				break
			}
		}

		g.Expect(found).To(BeTrue(), "no probe after %d with the payload whole on both ways", after)
	}, timeout, "3s").Should(Succeed())

	return got
}

// internet is a network namespace behind the uplink of the host, with an HTTP server at a
// public address. It records the remote addresses of its requests.
type internet struct {
	server *http.Server

	mu      sync.Mutex
	remotes map[string]bool
}

func newInternet(t *testing.T) *internet {
	t.Helper()

	log.Printf("TEST STEP: making the internet %s behind uplink %s, with a server at %s", sandboxInternet,
		sandboxUplink, sandboxServer)

	run(t, "ip", "netns", "add", sandboxInternet)
	run(t, "ip", "link", "add", sandboxUplink, "type", "veth", "peer", "name", "wan0", "netns", sandboxInternet)
	run(t, "ip", "addr", "add", sandboxUplinkAddress+"/24", "dev", sandboxUplink)
	run(t, "ip", "link", "set", sandboxUplink, "up")
	run(t, "ip", "route", "add", sandboxServer+"/32", "via", sandboxInternetPeer, "dev", sandboxUplink)
	run(t, "ip", "-n", sandboxInternet, "addr", "add", sandboxInternetPeer+"/24", "dev", "wan0")
	run(t, "ip", "-n", sandboxInternet, "link", "set", "wan0", "up")
	run(t, "ip", "-n", sandboxInternet, "link", "set", "lo", "up")
	run(t, "ip", "-n", sandboxInternet, "addr", "add", sandboxServer+"/32", "dev", "lo")

	listener := listenIn(t, "/run/netns/"+sandboxInternet, sandboxServer+":8080")

	in := &internet{remotes: map[string]bool{}}
	content := payload()

	mux := http.NewServeMux()
	mux.HandleFunc("/payload", func(w http.ResponseWriter, req *http.Request) {
		in.saw(req)
		_, _ = w.Write(content)
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, req *http.Request) {
		in.saw(req)

		body, err := io.ReadAll(req.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)

			return
		}

		_, _ = io.WriteString(w, hex.EncodeToString(sha256Of(body)))
	})

	in.server = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}

	go func() { _ = in.server.Serve(listener) }()

	return in
}

func (in *internet) saw(req *http.Request) {
	in.mu.Lock()
	defer in.mu.Unlock()

	in.remotes[req.RemoteAddr] = true
}

// expectMasqueraded checks that every request came from the address of the uplink, at a port
// outside the local port range of the host, which the masquerade leaves to the host.
func (in *internet) expectMasqueraded() {
	in.mu.Lock()
	defer in.mu.Unlock()

	Expect(in.remotes).NotTo(BeEmpty())

	var low, high int

	rangeText, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	Expect(err).NotTo(HaveOccurred())
	_, err = fmt.Sscanf(string(rangeText), "%d %d", &low, &high)
	Expect(err).NotTo(HaveOccurred())

	for remote := range in.remotes {
		host, portText, err := net.SplitHostPort(remote)
		Expect(err).NotTo(HaveOccurred())
		Expect(host).To(Equal(sandboxUplinkAddress), "the request from %s", remote)

		var port int
		_, err = fmt.Sscanf(portText, "%d", &port)
		Expect(err).NotTo(HaveOccurred())
		Expect(port < low || port > high).To(BeTrue(), "port %d is in the local port range %d-%d", port, low, high)
	}
}

func (in *internet) close() {
	_ = in.server.Close()
	_ = exec.Command("ip", "route", "del", sandboxServer+"/32").Run()
	_ = exec.Command("ip", "link", "del", sandboxUplink).Run()
	_ = exec.Command("ip", "netns", "del", sandboxInternet).Run()
}

// listenIn listens on address in the network namespace at path. The socket stays in that
// namespace when the thread goes back to its own.
func listenIn(t *testing.T, path, address string) net.Listener {
	t.Helper()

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

	listener, err := net.Listen("tcp4", address)
	Expect(err).NotTo(HaveOccurred())

	return listener
}

// payload is what the server sends and the guest sends back: bytes that no offload or
// checksum mistake leaves whole.
func payload() []byte {
	content := make([]byte, 0, sandboxPayloadSize)

	var counter [8]byte
	for i := uint64(0); len(content) < sandboxPayloadSize; i++ {
		binary.BigEndian.PutUint64(counter[:], i)
		block := sha256.Sum256(counter[:])
		content = append(content, block[:]...)
	}

	return content
}

func sha256Of(content []byte) []byte {
	sum := sha256.Sum256(content)

	return sum[:]
}

// uplinkPrograms returns the IDs of the programs on the tcx ingress of the uplink.
func uplinkPrograms(t *testing.T) []ebpf.ProgramID {
	t.Helper()

	uplink, err := net.InterfaceByName(sandboxUplink)
	Expect(err).NotTo(HaveOccurred())

	result, err := link.QueryPrograms(link.QueryOptions{Target: uplink.Index, Attach: ebpf.AttachTCXIngress})
	Expect(err).NotTo(HaveOccurred())

	ids := []ebpf.ProgramID{}
	for _, prog := range result.Programs {
		ids = append(ids, prog.ID)
	}

	return ids
}
