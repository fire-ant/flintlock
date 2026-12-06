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
	"net/netip"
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
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/api/services/microvm/v1alpha1"
	"github.com/liquidmetal-dev/flintlock/api/types"
	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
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
	// The IPv6 of the internet: the uplink and the internet share a /64, and the guests get
	// addresses of sandboxPrefix6, in it, which the uplink answers neighbour solicitations
	// for. The prefixes are global, so that egress=internet lets them through; they never
	// leave the namespaces of the test.
	sandboxUplinkAddress6    = "2a01:4f8:ffff:1::1"
	sandboxInternetPeer6     = "2a01:4f8:ffff:1::2"
	sandboxPrefix6           = "2a01:4f8:ffff:1:ff::/80"
	sandboxServer6           = "2a01:4f8:ffff:9::9"
	sandboxUnreachableMetric = "4278198272"
	// The names of the internet, which a resolver of the test answers for the DNS proxy of
	// flintlockd: the server of the payload, and a server that rules by name keep out.
	sandboxName        = "payload.flintlock-e2e.dev"
	sandboxBlockedName = "blocked.flintlock-e2e.dev"
	sandboxBlocked     = "9.9.9.10"
	// sandboxDNSProxy is where flintlockd serves DNS for the guests, an address of the VRF,
	// and sandboxUpstream the resolver of the test that it asks.
	sandboxDNSProxy = "100.64.1.53"
	sandboxUpstream = "127.0.0.1:5353"
	// sandboxForward is the port of the masquerade that is forwarded to the web server of the
	// guest, at sandboxGuestPort.
	sandboxForward   = 30080
	sandboxGuestPort = 8000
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

	// The masquerade and the forwarding of IPv6 take what the VRF would drop.
	run(t, "ip", "-4", "route", "add", "vrf", sandboxVRF, "unreachable", "default", "metric", sandboxUnreachableMetric)
	run(t, "ip", "-6", "route", "add", "vrf", sandboxVRF, "unreachable", "default", "metric", sandboxUnreachableMetric)

	server := newInternet(t)
	defer server.close()

	log.Printf("TEST STEP: serving the names of the internet at %s, for the DNS proxy at %s", sandboxUpstream, sandboxDNSProxy)
	run(t, "ip", "addr", "add", sandboxDNSProxy+"/32", "dev", sandboxVRF)
	stopResolver := serveNames(t, map[string][]string{
		sandboxName + ".":        {sandboxServer, sandboxServer6},
		sandboxBlockedName + ".": {sandboxBlocked},
	})
	defer stopResolver()

	r := u.NewRunner(params, "--routed-network", fmt.Sprintf(
		"%s=%s,gateway=%s,allocate,prefix6=%s,egress=internet,ingress=replies,masquerade=%s,dnsproxy=%s,upstream=%s",
		sandboxNetwork, sandboxVRF, sandboxGateway, sandboxPrefix6, sandboxUplink, sandboxDNSProxy, sandboxUpstream))
	defer func() {
		log.Println("TEST STEP: cleaning up running processes")
		r.Teardown()
	}()
	log.Println("TEST STEP: performing setup, starting flintlockd server with a sandbox network")
	flintlockClient := r.Setup()

	stopMetrics := r.StartMetrics(sandboxMetrics)
	defer stopMetrics()
	expectCapabilities(r.MetricsPid(), u.MetricsCapsEnv, "flintlock-metrics")

	for _, provider := range params.Providers {
		t.Run(provider.Name, func(t *testing.T) {
			RegisterTestingT(t)
			flintlockClient = runSandbox(t, &r, flintlockClient, provider, server)
		})
	}

	log.Println("TEST STEP: verifying that one masquerade served every guest")
	Expect(uplinkPrograms(t)).To(HaveLen(1), "the program of the masquerade on the uplink")
	Expect(filepath.Join(linkPinRoot, "_masquerade-"+sandboxNetwork, "layout")).To(BeAnExistingFile())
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
	iface.PortForwards = []*types.PortForward{
		{Protocol: types.PortRange_TCP, Port: sandboxForward, GuestPort: sandboxGuestPort},
	}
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

	guest6 := strings.Split(first.addr6, "/")[0]
	Expect(guest6).To(HavePrefix("2a01:4f8:ffff:1:ff::"), "an IPv6 address that the network allocated")

	log.Println("TEST STEP: verifying that the status of the microVM shows the addresses that the network allocated")
	expectAllocated(flintlockClient, uid, first.addr, guest6)

	log.Println("TEST STEP: verifying that the server saw the address of the uplink over IPv4, and the guest's own over IPv6")
	server.expectMasqueraded(guest6)

	log.Println("TEST STEP: verifying that the guest gets replies only: the internet cannot reach it")
	Expect(pingFromInternet(guest6)).NotTo(Succeed(), "a ping of the guest from the internet")

	log.Printf("TEST STEP: reaching the web server of the guest from the internet, through port %d of the masquerade",
		sandboxForward)
	Eventually(fetchForward, "60s", "2s").Should(ContainSubstring(sandboxMarker))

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
	server.expectMasqueraded(guest6)
	Expect(fetchForward()).To(ContainSubstring(sandboxMarker), "the port forward after the restart")

	// The reconcile that adopted the link has saved the status by now.
	log.Println("TEST STEP: verifying that the status keeps the allocated addresses after the adoption")
	expectAllocated(flintlockClient, uid, first.addr, guest6)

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
	open := waitForProbe(stateDir, provider, blocked.n, "90s")

	// 8 MiB at 16 Mbit/s is four seconds. The update has no egress policy, which stays.
	log.Println("TEST STEP: limiting what the guest gets to 16 Mbit/s with UpdateNetworkPolicy")
	updateRateLimit(flintlockClient, uid, &types.RateLimit{IngressBitsPerSecond: 16 << 20})
	limited := waitForProbeThat(stateDir, provider, open.n, "120s", func(p probe) bool { return p.seconds >= 3 })
	log.Printf("TEST INFO: the guest downloads in %.1fs with the limit", limited.seconds)

	log.Println("TEST STEP: lifting the rate limit")
	updateRateLimit(flintlockClient, uid, &types.RateLimit{})
	lifted := waitForProbeThat(stateDir, provider, limited.n, "120s", func(p probe) bool { return p.seconds < 2 })
	log.Printf("TEST INFO: the guest downloads in %.1fs without it", lifted.seconds)
	Expect(lifted.blocked).To(Equal("200"), "the internet allows the other server")

	// An allow list by name: the guest reaches the addresses that it resolves payload.test
	// to, through the DNS proxy, and not those of blocked.test.
	log.Printf("TEST STEP: allowing %s only, by name, with UpdateNetworkPolicy", sandboxName)
	updatePolicy(flintlockClient, uid, &types.EgressPolicy{Mode: types.EgressPolicy_ALLOW, Allow: []*types.EgressRule{{
		Fqdn: sandboxName, Ports: []*types.PortRange{{Protocol: types.PortRange_TCP, First: 8080}},
	}}})
	byName := waitForProbeThat(stateDir, provider, lifted.n, "120s", func(p probe) bool { return p.blocked != "200" })
	log.Printf("TEST INFO: with the allow list by name, the guest reports %s", byName.line)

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

		masquerade, err := chaindrive.ReadPinnedMasquerade(filepath.Join(linkPinRoot, "_masquerade-"+sandboxNetwork), 0)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(masquerade.Forwards).To(BeEmpty(), "the port forward is gone")

		return nil
	}, "120s").Should(Succeed())

	return flintlockClient
}

// sandboxProbeCommand starts a unit that downloads the payload from the server, uploads it
// again, and writes a line to the console each time: how many times it has, the address of the
// guest, the HTTP status of the download, and the SHA-256 of the payload that it downloaded
// and that the server got.
func sandboxProbeCommand() string {
	url := fmt.Sprintf("http://%s:8080", sandboxName)
	url6 := fmt.Sprintf("http://%s:8080", sandboxName)
	blocked := fmt.Sprintf("http://%s:8080", sandboxBlockedName)
	// The image of the guest has a resolv.conf of its own: the guest resolves with
	// systemd-resolved, which has the DNS proxy of the network from the network-config.
	script := fmt.Sprintf(`ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf;`+
		` n=0; while [ $n -lt 300 ]; do n=$((n+1));`+
		` code=$(curl -4 -s -m 30 --connect-timeout 5 -o /tmp/payload -w '%%{http_code}:%%{time_total}' %[1]s/payload || echo curl-failed);`+
		` down=$(sha256sum </tmp/payload | cut -c1-64);`+
		` up=$(curl -4 -s -m 30 --connect-timeout 5 --data-binary @/tmp/payload %[1]s/upload || echo curl-failed);`+
		` code6=$(curl -6 -g -s -m 30 --connect-timeout 5 -o /tmp/payload6 -w '%%{http_code}' %[3]s/payload || echo curl-failed);`+
		` down6=$(sha256sum </tmp/payload6 | cut -c1-64);`+
		` addr=$(ip -4 -o addr show scope global | awk '{print $4}' | head -1);`+
		` addr6=$(ip -6 -o addr show scope global | awk '{print $4}' | head -1);`+
		` blocked=$(curl -4 -s -m 10 --connect-timeout 3 -o /dev/null -w '%%{http_code}' %[4]s/payload || echo curl-failed);`+
		` echo "%[2]s n=$n addr=$addr get=$code down=$down up=$up addr6=$addr6 get6=$code6 down6=$down6 blocked=$blocked" >/dev/console;`+
		` rm -f /tmp/payload /tmp/payload6; sleep 3; done`,
		url, sandboxMarker, url6, blocked)

	// A web server, which the internet reaches through the port forward.
	web := fmt.Sprintf(`mkdir -p /srv/sandbox-web && echo "%s" >/srv/sandbox-web/index.html &&`+
		` systemd-run --unit sandbox-web python3 -m http.server %d --directory /srv/sandbox-web; `,
		sandboxMarker, sandboxGuestPort)

	// The script goes in base64, so that no shell of cloud-init expands it.
	return web + fmt.Sprintf(`command -v curl >/dev/null || echo "%s curl-missing" >/dev/console; `+
		`echo %s | base64 -d >/usr/local/bin/sandbox-probe && systemd-run --unit sandbox-probe /bin/sh /usr/local/bin/sandbox-probe`,
		sandboxMarker, base64.StdEncoding.EncodeToString([]byte(script)))
}

// fetchForward fetches the page of the web server of the guest from the internet, through the
// port forward of the masquerade.
func fetchForward() (string, error) {
	out, err := exec.Command("ip", "netns", "exec", sandboxInternet, "curl", "-s", "-m", "5",
		fmt.Sprintf("http://%s:%d/", sandboxUplinkAddress, sandboxForward)).Output()

	return string(out), err
}

func updateRateLimit(client v1alpha1.MicroVMClient, uid string, limit *types.RateLimit) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	_, err := client.UpdateNetworkPolicy(ctx, &v1alpha1.UpdateNetworkPolicyRequest{
		Uid: uid, DeviceId: "eth0", RateLimit: limit,
	})
	Expect(err).NotTo(HaveOccurred())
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
			if p.n > after && p.code != "200" && p.code6 != "200" {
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

// expectAllocated checks that the status of a microVM shows the addresses that its network
// allocated: the IPv4 address with the prefix of the network, and the IPv6 address as a /128.
func expectAllocated(client v1alpha1.MicroVMClient, uid, address, address6 string) {
	status := u.GetMVM(client, uid).Microvm.Status.NetworkInterfaces["eth0"]
	Expect(status.GetAddress()).To(Equal(address))
	Expect(status.GetAddress6()).To(Equal(address6 + "/128"))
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
	line         string
	n            int
	addr, code   string
	down, up     string
	addr6, code6 string
	down6        string
	// seconds is how long the download over IPv4 took.
	seconds float64
	// blocked is the HTTP status of a download from the other server, by name.
	blocked string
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

		// key=value fields; a failed download leaves some empty.
		fields := map[string]string{}
		for _, field := range strings.Fields(line[i+len(sandboxMarker)+1:]) {
			key, value, _ := strings.Cut(field, "=")
			fields[key] = value
		}

		code, seconds, _ := strings.Cut(fields["get"], ":")

		p := probe{
			addr: fields["addr"], code: code, down: fields["down"], up: fields["up"],
			addr6: fields["addr6"], code6: fields["get6"], down6: fields["down6"], blocked: fields["blocked"],
		}
		_, _ = fmt.Sscanf(seconds, "%g", &p.seconds)
		if _, err := fmt.Sscanf(fields["n"], "%d", &p.n); err != nil {
			continue
		}

		p.line = strings.TrimSpace(line)
		lines = append(lines, p)
	}

	return lines
}

// waitForProbe waits for a line of the probe after the nth with the payload whole on both
// ways, and returns it.
func waitForProbe(stateDir string, provider u.Provider, after int, timeout string) probe {
	return waitForProbeThat(stateDir, provider, after, timeout, func(probe) bool { return true })
}

// waitForProbeThat waits for a line of the probe after the nth with the payload whole on both
// ways, that also passes check, and returns it.
func waitForProbeThat(stateDir string, provider u.Provider, after int, timeout string, check func(probe) bool) probe {
	want := hex.EncodeToString(sha256Of(payload()))

	var got probe

	Eventually(func(g Gomega) {
		found := false

		for _, p := range probeLines(g, stateDir, provider) {
			if p.n > after && p.code == "200" && p.down == want && p.up == want && p.code6 == "200" &&
				p.down6 == want && check(p) {
				got, found = p, true

				break
			}
		}

		g.Expect(found).To(BeTrue(), "no probe after %d with the payload whole on both ways, over IPv4 and IPv6", after)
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
	run(t, "ip", "-n", sandboxInternet, "addr", "add", sandboxBlocked+"/32", "dev", "lo")
	run(t, "ip", "route", "add", sandboxBlocked+"/32", "via", sandboxInternetPeer, "dev", sandboxUplink)

	// IPv6: the uplink forwards it, so the operator turns forwarding on for it.
	run(t, "sysctl", "-w", "net.ipv6.conf."+sandboxUplink+".forwarding=1")
	run(t, "ip", "addr", "add", sandboxUplinkAddress6+"/64", "dev", sandboxUplink, "nodad")
	run(t, "ip", "route", "add", sandboxServer6+"/128", "via", sandboxInternetPeer6, "dev", sandboxUplink)
	run(t, "ip", "-n", sandboxInternet, "addr", "add", sandboxInternetPeer6+"/64", "dev", "wan0", "nodad")
	run(t, "ip", "-n", sandboxInternet, "addr", "add", sandboxServer6+"/128", "dev", "lo", "nodad")

	listener := listenIn(t, "/run/netns/"+sandboxInternet, sandboxServer+":8080")
	listener6 := listenIn(t, "/run/netns/"+sandboxInternet, "["+sandboxServer6+"]:8080")
	listenerBlocked := listenIn(t, "/run/netns/"+sandboxInternet, sandboxBlocked+":8080")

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
	go func() { _ = in.server.Serve(listener6) }()
	go func() { _ = in.server.Serve(listenerBlocked) }()

	return in
}

func (in *internet) saw(req *http.Request) {
	in.mu.Lock()
	defer in.mu.Unlock()

	in.remotes[req.RemoteAddr] = true
}

// expectMasqueraded checks that every request over IPv4 came from the address of the uplink,
// at a port outside the local port range of the host, which the masquerade leaves to the
// host, and every request over IPv6 from the address of the guest, without NAT.
func (in *internet) expectMasqueraded(guest6 string) {
	in.mu.Lock()
	defer in.mu.Unlock()

	Expect(in.remotes).NotTo(BeEmpty())

	var low, high int

	rangeText, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	Expect(err).NotTo(HaveOccurred())
	_, err = fmt.Sscanf(string(rangeText), "%d %d", &low, &high)
	Expect(err).NotTo(HaveOccurred())

	seen6 := false

	for remote := range in.remotes {
		host, portText, err := net.SplitHostPort(remote)
		Expect(err).NotTo(HaveOccurred())

		if strings.Contains(host, ":") {
			Expect(host).To(Equal(guest6), "the request from %s, without NAT", remote)

			seen6 = true

			continue
		}

		Expect(host).To(Equal(sandboxUplinkAddress), "the request from %s", remote)

		var port int
		_, err = fmt.Sscanf(portText, "%d", &port)
		Expect(err).NotTo(HaveOccurred())
		Expect(port < low || port > high).To(BeTrue(), "port %d is in the local port range %d-%d", port, low, high)
	}

	Expect(seen6).To(BeTrue(), "a request over IPv6")
}

// pingFromInternet pings an address from the internet.
func pingFromInternet(address string) error {
	return exec.Command("ip", "netns", "exec", sandboxInternet, "ping", "-c", "2", "-W", "2", address).Run()
}

func (in *internet) close() {
	_ = in.server.Close()
	_ = exec.Command("ip", "route", "del", sandboxServer+"/32").Run()
	_ = exec.Command("ip", "route", "del", sandboxServer6+"/128").Run()
	_ = exec.Command("ip", "route", "del", sandboxBlocked+"/32").Run()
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

	listener, err := net.Listen("tcp", address)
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

// serveNames answers the A and AAAA queries for names over UDP at sandboxUpstream, with a time
// to live of 30 seconds, and returns a function that stops it.
func serveNames(t *testing.T, names map[string][]string) func() {
	t.Helper()

	conn, err := net.ListenPacket("udp", sandboxUpstream)
	Expect(err).NotTo(HaveOccurred())

	go func() {
		buf := make([]byte, 4096)

		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}

			var query dnsmessage.Message
			if query.Unpack(buf[:n]) != nil || len(query.Questions) != 1 {
				continue
			}

			question := query.Questions[0]
			answer := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: query.ID, Response: true, RecursionDesired: true, RecursionAvailable: true},
				Questions: query.Questions,
			}

			for _, value := range names[strings.ToLower(question.Name.String())] {
				addr := netip.MustParseAddr(value)
				header := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 30}

				switch {
				case addr.Is4() && question.Type == dnsmessage.TypeA:
					header.Type = dnsmessage.TypeA
					answer.Answers = append(answer.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AResource{A: addr.As4()}})
				case addr.Is6() && question.Type == dnsmessage.TypeAAAA:
					header.Type = dnsmessage.TypeAAAA
					answer.Answers = append(answer.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AAAAResource{AAAA: addr.As16()}})
				}
			}

			if packed, err := answer.Pack(); err == nil {
				_, _ = conn.WriteTo(packed, from)
			}
		}
	}()

	return func() { _ = conn.Close() }
}
