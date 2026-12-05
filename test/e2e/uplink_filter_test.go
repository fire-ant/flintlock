//go:build e2e
// +build e2e

package e2e_test

import (
	"fmt"
	"log"
	"net"
	"os/exec"
	"testing"

	. "github.com/onsi/gomega"

	u "github.com/liquidmetal-dev/flintlock/test/e2e/utils"
)

const (
	// filterUplink is the uplink that flintlockd filters, a veth to the namespace filterPeer,
	// which reaches the host at filterHost from filterAllowed and filterBlocked.
	filterUplink  = "up-filter"
	filterPeer    = "e2e-filter-peer"
	filterHost    = "198.18.100.1"
	filterAllowed = "198.18.100.2"
	filterBlocked = "198.18.100.3"
	filterMetrics = "127.0.0.1:9110"
)

// TestE2EUplinkFilter starts flintlockd with a filter on an uplink, which blocks one source of
// the network behind it: that source does not reach a service of the host, and another does.
// The filter keeps blocking while flintlockd is stopped, the next flintlockd takes it over,
// flintlock-metrics counts its drops, and a flintlockd started without it removes it.
func TestE2EUplinkFilter(t *testing.T) {
	RegisterTestingT(t)

	if environmentLeftRunning {
		t.Skip("a previous test left its environment running, use -run to run this test on its own")
	}

	environmentLeftRunning = params.SkipTeardown || params.SkipDelete

	mountBPFFS(t)

	log.Printf("TEST STEP: making uplink %s to namespace %s, with sources %s and %s", filterUplink, filterPeer,
		filterAllowed, filterBlocked)
	run(t, "ip", "netns", "add", filterPeer)
	defer func() { _ = exec.Command("ip", "netns", "del", filterPeer).Run() }()
	run(t, "ip", "link", "add", filterUplink, "type", "veth", "peer", "name", "wan-filter", "netns", filterPeer)
	defer func() { _ = exec.Command("ip", "link", "del", filterUplink).Run() }()
	run(t, "ip", "addr", "add", filterHost+"/24", "dev", filterUplink)
	run(t, "ip", "link", "set", filterUplink, "up")
	run(t, "ip", "netns", "exec", filterPeer, "ip", "addr", "add", filterAllowed+"/24", "dev", "wan-filter")
	run(t, "ip", "netns", "exec", filterPeer, "ip", "addr", "add", filterBlocked+"/24", "dev", "wan-filter")
	run(t, "ip", "netns", "exec", filterPeer, "ip", "link", "set", "wan-filter", "up")

	service, err := net.Listen("tcp", filterHost+":7")
	Expect(err).NotTo(HaveOccurred())
	defer service.Close()

	go func() {
		for {
			conn, err := service.Accept()
			if err != nil {
				return
			}

			_, _ = conn.Write([]byte("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n"))
			_ = conn.Close()
		}
	}()

	filter := fmt.Sprintf("%s,block=%s/32,syn-destination=1000", filterUplink, filterBlocked)
	r := u.NewRunner(params, "--uplink-filter", filter)
	defer func() {
		log.Println("TEST STEP: cleaning up running processes")
		r.Teardown()
	}()
	log.Println("TEST STEP: performing setup, starting flintlockd server with a filter on " + filterUplink)
	r.Setup()

	stopMetrics := r.StartMetrics(filterMetrics)
	defer stopMetrics()

	log.Printf("TEST STEP: verifying that %s reaches the host, and %s does not", filterAllowed, filterBlocked)
	Eventually(func() error { return connectFrom(filterAllowed) }, "30s", "1s").Should(Succeed())
	Expect(connectFrom(filterBlocked)).NotTo(Succeed(), "the blocked source")

	r.StopFlintlockd()

	log.Println("TEST STEP: verifying that the filter blocks while flintlockd is stopped")
	Expect(connectFrom(filterBlocked)).NotTo(Succeed(), "while flintlockd is stopped")
	Expect(connectFrom(filterAllowed)).To(Succeed())

	r.StartFlintlockd()
	Eventually(r.FlintlockdOutput, "60s", "1s").Should(ContainSubstring("filtering uplink " + filterUplink))
	Expect(connectFrom(filterBlocked)).NotTo(Succeed(), "after the restart")

	log.Println("TEST STEP: reading the drops of the filter from flintlock-metrics")
	Expect(scrapeFrom(filterMetrics)).To(MatchRegexp(
		`flintlock_uplink_filter_packets_total\{counter="drop_blocked",uplink="` + filterUplink + `"\} [1-9]`))

	log.Println("TEST STEP: restarting flintlockd without the filter, which removes it")
	r.StopFlintlockd()
	r.SetFlintlockdFlags()
	r.StartFlintlockd()
	Eventually(r.FlintlockdOutput, "60s", "1s").Should(ContainSubstring("removing the filter of uplink " + filterUplink))
	Eventually(func() error { return connectFrom(filterBlocked) }, "30s", "1s").Should(Succeed(), "unblocked")
	Expect(output(t, "ip", "link", "show", filterUplink)).NotTo(ContainSubstring("xdp"))
}

// connectFrom asks the service of the host for a page from an address of the peer.
func connectFrom(source string) error {
	err := exec.Command("ip", "netns", "exec", filterPeer, "curl", "-sf", "--interface", source,
		"--connect-timeout", "3", "--max-time", "5", fmt.Sprintf("http://%s:7/", filterHost)).Run()
	if err != nil {
		return fmt.Errorf("connecting from %s: %w", source, err)
	}

	return nil
}

// scrapeFrom reads the metrics that flintlock-metrics serves at endpoint.
func scrapeFrom(endpoint string) string {
	out, err := exec.Command("curl", "-s", "--max-time", "5", "http://"+endpoint+"/network").Output()
	Expect(err).NotTo(HaveOccurred())

	return string(out)
}
