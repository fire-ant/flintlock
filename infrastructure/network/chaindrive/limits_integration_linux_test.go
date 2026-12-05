package chaindrive_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	g "github.com/onsi/gomega"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

// sink accepts connections on a listener and reads each to its end, then closes it.
func sink(listener net.Listener) {
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			go func() {
				defer conn.Close()

				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
}

// send writes size bytes on a connection, and returns how long until the other end read
// them all and closed it.
func send(conn net.Conn, size int) (time.Duration, error) {
	defer conn.Close()

	start := time.Now()

	if _, err := conn.Write(make([]byte, size)); err != nil {
		return 0, err
	}

	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		return 0, err
	}

	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	_, err := io.Copy(io.Discard, conn)

	return time.Since(start), err
}

// TestLink_limitsTheBandwidth limits what a guest sends and gets to 8 Mbit/s each: 2 MiB
// takes about two seconds either way, where it takes a fraction of one without limits, and
// the limits change while the guest runs.
func TestLink_limitsTheBandwidth(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	sink(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":9"))

	const size = 2 << 20

	spec := guestSpec("nkvm1", "vrf-a", "10.1.0.5")
	spec.PinDir = filepath.Join(pinRoot(t), "vm1")
	spec.Limits = &chaindrive.Limits{OutBitsPerSecond: 8 << 20, InBitsPerSecond: 8 << 20}
	guest := newVM(t, spec)
	sink(guest.listen("10.1.0.5:9"))

	out := func() time.Duration {
		conn, err := guest.dial("tcp", "", serviceIPv4+":9")
		gt.Expect(err).NotTo(g.HaveOccurred())

		took, err := send(conn, size)
		gt.Expect(err).NotTo(g.HaveOccurred())

		return took
	}

	in := func() time.Duration {
		conn, err := dialVRF("vrf-a", "10.1.0.5:9")
		gt.Expect(err).NotTo(g.HaveOccurred())

		took, err := send(conn, size)
		gt.Expect(err).NotTo(g.HaveOccurred())

		return took
	}

	// 2 MiB at 8 Mbit/s is two seconds.
	gt.Expect(out()).To(g.BeNumerically("~", 2*time.Second, 700*time.Millisecond), "what the guest sends")
	gt.Expect(in()).To(g.BeNumerically("~", 2*time.Second, 700*time.Millisecond), "what the guest gets")

	gt.Expect(guest.link.UpdateLimits(nil)).To(g.Succeed())
	gt.Expect(out()).To(g.BeNumerically("<", 500*time.Millisecond), "without limits")
	gt.Expect(in()).To(g.BeNumerically("<", 500*time.Millisecond), "without limits")

	gt.Expect(guest.link.UpdateLimits(&chaindrive.Limits{OutBitsPerSecond: 16 << 20})).To(g.Succeed())
	gt.Expect(out()).To(g.BeNumerically("~", time.Second, 500*time.Millisecond), "at 16 Mbit/s")

	gt.Expect(guest.link.UpdateLimits(&chaindrive.Limits{OutBitsPerSecond: 1000})).NotTo(g.Succeed(),
		"a bandwidth too low for a packet within the horizon")

	// An adoption puts the limits of the spec in place, whatever the link had.
	gt.Expect(guest.link.Close()).To(g.Succeed())

	spec.Namespace = guest.spec.Namespace
	spec.Limits = &chaindrive.Limits{OutBitsPerSecond: 8 << 20}
	adopted, err := chaindrive.Adopt(spec)
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = adopted.Delete() })
	gt.Expect(out()).To(g.BeNumerically("~", 2*time.Second, 700*time.Millisecond), "the limits of the spec")
}

// TestLink_limitsPacketsAndConnections limits the packets and new connections that a guest
// sends a second: a burst beyond each is dropped and counted, and a second's worth passes.
func TestLink_limitsPacketsAndConnections(t *testing.T) {
	if !inOwnNetns(t) {
		return
	}

	requireKernel(t)
	gt := g.NewWithT(t)

	addVRF(t, "vrf-a", 10, serviceIPv4)
	sink(listenVRF(t, "vrf-a", "tcp", serviceIPv4+":9"))

	listen := net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
		var sockErr error
		_ = conn.Control(func(fd uintptr) { sockErr = unix.BindToDevice(int(fd), "vrf-a") })

		return sockErr
	}}

	udp, err := listen.ListenPacket(context.Background(), "udp", serviceIPv4+":9")
	gt.Expect(err).NotTo(g.HaveOccurred())
	t.Cleanup(func() { _ = udp.Close() })

	spec := guestSpec("nkvm1", "vrf-a", "10.1.0.5")
	spec.Limits = &chaindrive.Limits{PacketsPerSecond: 50, ConnectionsPerSecond: 5}
	guest := newVM(t, spec)

	// The path is ready first, the gateway resolved, so that the burst does not wait in the
	// neighbour queue of the guest; then the bucket fills again.
	gt.Eventually(func() error {
		if err := inNetns(guest.guest, func() error {
			conn, err := net.Dial("udp", serviceIPv4+":9")
			if err != nil {
				return err
			}
			defer conn.Close()

			_, err = conn.Write([]byte("ready"))

			return err
		}); err != nil {
			return err
		}

		_ = udp.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, _, err := udp.ReadFrom(make([]byte, 64))

		return err
	}, 5*time.Second).Should(g.Succeed())

	time.Sleep(time.Second)

	// 500 datagrams at once on one connection: a second of packets passes.
	gt.Expect(inNetns(guest.guest, func() error {
		conn, err := net.Dial("udp", serviceIPv4+":9")
		if err != nil {
			return err
		}
		defer conn.Close()

		for range 500 {
			_, _ = conn.Write([]byte("datagram"))
		}

		return nil
	})).To(g.Succeed())

	received := 0

	_ = udp.SetReadDeadline(time.Now().Add(time.Second))

	for {
		if _, _, err := udp.ReadFrom(make([]byte, 64)); err != nil {
			break
		}

		received++
	}

	gt.Expect(received).To(g.BeNumerically("<=", 110), "about a second of packets, 50, and those of the wait")
	gt.Expect(received).To(g.BeNumerically(">=", 40))
	gt.Expect(guest.counters().RateDropPackets).To(g.BeNumerically(">", 300))

	// 30 connections at once, which have half a second to open, before the SYNs that the
	// limit dropped are sent again: about a second of them opens.
	time.Sleep(time.Second)

	opened := 0

	gt.Expect(inNetns(guest.guest, func() error {
		fds := make([]int, 0, 30)

		defer func() {
			for _, fd := range fds {
				_ = unix.Close(fd)
			}
		}()

		service := netip.MustParseAddr(serviceIPv4).As4()

		for range 30 {
			fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK, 0)
			if err != nil {
				return err
			}

			fds = append(fds, fd)

			if err := unix.Connect(fd, &unix.SockaddrInet4{Port: 9, Addr: service}); err != nil &&
				!errors.Is(err, unix.EINPROGRESS) {
				return err
			}
		}

		time.Sleep(500 * time.Millisecond)

		for _, fd := range fds {
			if _, err := unix.Getpeername(fd); err == nil {
				opened++
			}
		}

		return nil
	})).To(g.Succeed())

	gt.Expect(opened).To(g.BeNumerically("<", 20), "the connections beyond the limit are dropped")
	gt.Expect(opened).To(g.BeNumerically(">=", 5))
	gt.Expect(guest.counters().RateDropConnections).NotTo(g.BeZero())
}
