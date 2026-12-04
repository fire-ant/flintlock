// Command chaindrive is the driver of the chained-mode demo. It runs on a
// node of the demo cluster and stands in for flintlock and the VMM: it
// chains a microvmlink adapter to the eth0 of a pod, starts a guest network
// stack behind the tap, and runs the probes of the demo.
//
//	chaindrive up POD_NETNS GUEST     chain to eth0 in POD_NETNS, run a guest in netns GUEST
//	chaindrive echo ADDR              serve TCP echo on ADDR
//	chaindrive roundtrip NETNS ADDR N send N bytes from netns NETNS to an echo server
//	chaindrive spoof NETNS SRC DST    send UDP datagrams from netns NETNS with source SRC
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/microvmlink"
)

const (
	statusInterval = 2 * time.Second
	dialTimeout    = 3 * time.Second
	transferLimit  = 30 * time.Second
	spoofCount     = 5
)

var errUsage = errors.New("usage: chaindrive up|echo|roundtrip|spoof ARGS")

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errUsage
	}

	switch {
	case args[0] == "up" && len(args) == 3:
		return up(args[1], args[2])
	case args[0] == "echo" && len(args) == 2:
		return serve(args[1])
	case args[0] == "roundtrip" && len(args) == 4:
		size, err := strconv.Atoi(args[3])
		if err != nil {
			return fmt.Errorf("size %q: %w", args[3], err)
		}

		return inNetns(netnsPath(args[1]), func() error { return roundTrip(args[2], size) })
	case args[0] == "spoof" && len(args) == 4:
		return inNetns(netnsPath(args[1]), func() error { return spoof(args[2], args[3]) })
	}

	return errUsage
}

func netnsPath(name string) string {
	return "/run/netns/" + name
}

// inNetns runs fn on a thread in a network namespace, and returns the
// thread to its own namespace before it unlocks it.
func inNetns(path string, fn func() error) error {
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
			errs <- fmt.Errorf("entering %s: %w", path, err)

			return
		}

		err = fn()

		// Leave the thread locked if it cannot go back.
		if unix.Setns(int(origin.Fd()), unix.CLONE_NEWNET) == nil {
			runtime.UnlockOSThread()
		}

		errs <- err
	}()

	return <-errs
}

// openTap opens a tap of a namespace as a VMM does.
func openTap(netns, name string) (*os.File, error) {
	var file *os.File

	err := inNetns(netns, func() error {
		fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("opening /dev/net/tun: %w", err)
		}

		ifr, err := unix.NewIfreq(name)
		if err != nil {
			_ = unix.Close(fd)

			return fmt.Errorf("tap %s: %w", name, err)
		}

		ifr.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI)

		if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
			_ = unix.Close(fd)

			return fmt.Errorf("attaching to tap %s: %w", name, err)
		}

		file = os.NewFile(uintptr(fd), name)

		return nil
	})

	return file, err
}

func relay(from, to *os.File) {
	buf := make([]byte, 1<<16)

	for {
		n, err := from.Read(buf)
		if err != nil {
			return
		}

		_, _ = to.Write(buf[:n])
	}
}

// up chains the adapter and runs the guest until it is told to stop, and
// then deletes the adapter.
func up(podNetns, guestName string) error {
	adapter, err := microvmlink.Chain(microvmlink.ChainSpec{Namespace: podNetns, Device: "eth0"})
	if err != nil {
		return fmt.Errorf("chaining to eth0: %w", err)
	}

	config := adapter.Guest()

	encoded, err := json.Marshal(config)
	if err != nil {
		return errors.Join(err, adapter.Delete())
	}

	fmt.Fprintln(os.Stdout, "guest config:", string(encoded))

	if err := startGuest(podNetns, guestName, config); err != nil {
		return errors.Join(err, adapter.Delete())
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)

	status := "/tmp/chaindrive-" + guestName + ".status"

	for {
		writeStatus(status, adapter)

		select {
		case <-stop:
			return adapter.Delete()
		case <-time.After(statusInterval):
		}
	}
}

func writeStatus(path string, adapter *microvmlink.Adapter) {
	counters, err := adapter.Counters()
	line := fmt.Sprintf("%s check=%v counters=%v to_device=%d to_guest=%d dropped_mac=%d dropped_l2=%d\n",
		time.Now().UTC().Format(time.RFC3339), adapter.Check(), err,
		counters.TapForward, counters.InForward, counters.TapDropMAC, counters.TapDropL2)

	_ = os.WriteFile(path, []byte(line), 0o600)
}

// startGuest makes a namespace for the guest, gives it the configuration of
// the adapter, and relays its frames to the tap.
func startGuest(podNetns, guestName string, config microvmlink.GuestConfig) error {
	if out, err := exec.Command("ip", "netns", "add", guestName).CombinedOutput(); err != nil {
		return fmt.Errorf("ip netns add %s: %w: %s", guestName, err, out)
	}

	if err := inNetns(netnsPath(guestName), func() error { return configureGuest(config) }); err != nil {
		return fmt.Errorf("configuring the guest: %w", err)
	}

	vmm, err := openTap(podNetns, microvmlink.DefaultTapName)
	if err != nil {
		return err
	}

	guest, err := openTap(netnsPath(guestName), "eth0")
	if err != nil {
		return errors.Join(err, vmm.Close())
	}

	go relay(guest, vmm)
	go relay(vmm, guest)

	return nil
}

func configureGuest(config microvmlink.GuestConfig) error {
	tap := &netlink.Tuntap{
		LinkAttrs: netlink.LinkAttrs{Name: "eth0"},
		Mode:      netlink.TUNTAP_MODE_TAP,
		Flags:     netlink.TUNTAP_NO_PI,
	}
	if err := netlink.LinkAdd(tap); err != nil {
		return fmt.Errorf("creating eth0: %w", err)
	}

	eth0, err := netlink.LinkByName("eth0")
	if err != nil {
		return fmt.Errorf("finding eth0: %w", err)
	}

	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		return fmt.Errorf("finding lo: %w", err)
	}

	for _, step := range []func() error{
		func() error { return netlink.LinkSetHardwareAddr(eth0, config.MAC) },
		func() error { return netlink.LinkSetMTU(eth0, config.MTU) },
		func() error { return netlink.LinkSetUp(eth0) },
		func() error { return netlink.LinkSetUp(loopback) },
	} {
		if err := step(); err != nil {
			return fmt.Errorf("setting up eth0: %w", err)
		}
	}

	for _, addr := range config.Addresses {
		ipnet := &net.IPNet{IP: addr.Addr().AsSlice(), Mask: net.CIDRMask(addr.Bits(), addr.Addr().BitLen())}
		if err := netlink.AddrAdd(eth0, &netlink.Addr{IPNet: ipnet, Flags: unix.IFA_F_NODAD}); err != nil {
			return fmt.Errorf("adding %s: %w", addr, err)
		}
	}

	// The routes come on-link first, so they can be added in order.
	for _, route := range config.Routes {
		dst := route.Destination
		r := &netlink.Route{
			LinkIndex: eth0.Attrs().Index,
			MTU:       route.MTU,
			Dst:       &net.IPNet{IP: dst.Addr().AsSlice(), Mask: net.CIDRMask(dst.Bits(), dst.Addr().BitLen())},
		}

		if route.Gateway.IsValid() {
			r.Gw = route.Gateway.AsSlice()
		} else {
			r.Scope = netlink.SCOPE_LINK
		}

		if err := netlink.RouteAdd(r); err != nil {
			return fmt.Errorf("adding route %+v: %w", route, err)
		}
	}

	return nil
}

func serve(addr string) error {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", addr, err)
	}

	for {
		conn, err := listener.Accept()
		if err != nil {
			return fmt.Errorf("accepting: %w", err)
		}

		go func() {
			defer conn.Close()

			_, _ = io.Copy(conn, conn)
		}()
	}
}

// roundTrip sends random bytes to an echo server and checks that the same
// bytes come back.
func roundTrip(addr string, size int) error {
	start := time.Now()

	conn, err := (&net.Dialer{Timeout: dialTimeout}).Dial("tcp", addr)
	if err != nil {
		return fmt.Errorf("dialling %s: %w", addr, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(transferLimit))

	data := make([]byte, size)
	_, _ = rand.Read(data)

	written := make(chan error, 1)

	go func() {
		_, err := conn.Write(data)
		written <- err
	}()

	got := make([]byte, size)
	if _, err := io.ReadFull(conn, got); err != nil {
		return fmt.Errorf("reading back from %s: %w", addr, err)
	}

	if err := <-written; err != nil {
		return fmt.Errorf("writing to %s: %w", addr, err)
	}

	if !bytes.Equal(got, data) {
		return fmt.Errorf("the data from %s came back changed", addr)
	}

	fmt.Fprintf(os.Stdout, "ok: %d bytes to %s and back, from %s, in %s\n",
		size, addr, conn.LocalAddr(), time.Since(start).Round(time.Millisecond))

	return nil
}

// spoof sends UDP datagrams with a source address that is not the guest's.
func spoof(src, dst string) error {
	source, destination := net.ParseIP(src).To4(), net.ParseIP(dst).To4()
	if source == nil || destination == nil {
		return fmt.Errorf("%s and %s must be IPv4 addresses", src, dst)
	}

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err != nil {
		return fmt.Errorf("opening a raw socket: %w", err)
	}
	defer unix.Close(fd)

	const length = 28 // IPv4 and UDP headers

	packet := make([]byte, length)
	packet[0], packet[8], packet[9] = 0x45, 64, unix.IPPROTO_UDP
	binary.BigEndian.PutUint16(packet[2:4], length)
	copy(packet[12:16], source)
	copy(packet[16:20], destination)
	binary.BigEndian.PutUint16(packet[20:22], 5000)
	binary.BigEndian.PutUint16(packet[22:24], 7)
	binary.BigEndian.PutUint16(packet[24:26], 8)

	var addr unix.SockaddrInet4

	copy(addr.Addr[:], destination)

	for range spoofCount {
		if err := unix.Sendto(fd, packet, 0, &addr); err != nil {
			return fmt.Errorf("sending to %s: %w", dst, err)
		}
	}

	fmt.Fprintf(os.Stdout, "sent %d datagrams from %s to %s\n", spoofCount, src, dst)

	return nil
}
