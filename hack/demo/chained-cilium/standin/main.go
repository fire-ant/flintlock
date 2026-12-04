// Command standin is the driver of the chained-mode demo. On a node of
// the demo cluster it stands in for flintlock: it chains a chaindrive
// adapter to the eth0 of a pod. The guest behind the tap is either a network
// stack in a namespace, which standin feeds as a VMM would, or a Cloud
// Hypervisor microVM, whose init runs standin for its network and probes.
//
//	standin up POD_NETNS GUEST     chain to eth0 in POD_NETNS, run a guest in netns GUEST
//	standin vm POD_NETNS DIR       chain to eth0 in POD_NETNS, write the MAC and kernel
//	                                  arguments of a microVM to DIR, and hold the adapter
//	standin routed NETNS VRF HOST ADDRESS MTU DIR
//	                               build a routed link: HOST in VRF, the tap in NETNS, the guest at
//	                               ADDRESS; write the MAC and kernel arguments of a microVM to DIR,
//	                               and hold the link
//	standin guest-net              in a microVM, configure eth0 from the kernel arguments
//	standin echo ADDR              serve TCP echo on ADDR
//	standin roundtrip NETNS ADDR N send N bytes to an echo server, from netns NETNS or - for this one
//	standin spoof NETNS SRC DST    send UDP datagrams with source SRC, from netns NETNS or -
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/liquidmetal-dev/flintlock/infrastructure/network/chaindrive"
)

const (
	statusInterval = 2 * time.Second
	dialTimeout    = 3 * time.Second
	transferLimit  = 30 * time.Second
	spoofCount     = 5
)

// configArg is the kernel argument that carries the configuration of the
// guest into a microVM.
const configArg = "standin.config="

var (
	errUsage    = errors.New("usage: standin up|vm|guest-net|echo|roundtrip|spoof ARGS")
	errNoConfig = errors.New("no " + configArg + " in the kernel arguments")
)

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
	case args[0] == "vm" && len(args) == 3:
		return vm(args[1], args[2])
	case args[0] == "routed" && len(args) == 7:
		mtu, err := strconv.Atoi(args[5])
		if err != nil {
			return fmt.Errorf("MTU %q: %w", args[5], err)
		}

		return routed(args[1], args[2], args[3], args[4], mtu, args[6])
	case args[0] == "guest-net" && len(args) == 1:
		return guestNet()
	case args[0] == "echo" && len(args) == 2:
		return serve(args[1])
	case args[0] == "roundtrip" && len(args) == 4:
		size, err := strconv.Atoi(args[3])
		if err != nil {
			return fmt.Errorf("size %q: %w", args[3], err)
		}

		return inNamed(args[1], func() error { return roundTrip(args[2], size) })
	case args[0] == "spoof" && len(args) == 4:
		return inNamed(args[1], func() error { return spoof(args[2], args[3]) })
	}

	return errUsage
}

func netnsPath(name string) string {
	return "/run/netns/" + name
}

// inNamed runs fn in a named network namespace, or in this one for "-".
func inNamed(name string, fn func() error) error {
	if name == "-" {
		return fn()
	}

	return inNetns(netnsPath(name), fn)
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
	adapter, err := chaindrive.Chain(chaindrive.ChainSpec{Namespace: podNetns, Device: "eth0"})
	if err != nil {
		return fmt.Errorf("chaining to eth0: %w", err)
	}

	config := adapter.Guest()
	describe(config)

	if err := startGuest(podNetns, guestName, config); err != nil {
		return errors.Join(err, adapter.Delete())
	}

	return hold(adapter, "/tmp/standin-"+guestName+".status")
}

// routed builds a routed link for a microVM, writes its MAC and the kernel
// argument with its configuration to dir, and holds the link. The guest
// reaches the link-local gateway of the link, and its default route has the
// MTU of the overlay between hosts.
func routed(netns, vrf, host, address string, mtu int, dir string) error {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return fmt.Errorf("address %q: %w", address, err)
	}

	mac := make(net.HardwareAddr, 6)
	_, _ = rand.Read(mac)
	mac[0] = mac[0]&^1 | 2

	link, err := chaindrive.Create(chaindrive.Spec{
		HostName:  host,
		Namespace: netns,
		VRF:       vrf,
		GuestMAC:  mac,
		Addresses: []netip.Addr{addr},
		Mark:      chaindrive.Mark{Value: 0x00010000, Mask: 0x00ff0000},
	})
	if err != nil {
		return fmt.Errorf("creating the routed link: %w", err)
	}

	config := chaindrive.GuestConfig{
		MAC:       mac,
		Addresses: []netip.Prefix{netip.PrefixFrom(addr, addr.BitLen())},
		Routes: []chaindrive.GuestRoute{
			{Destination: netip.PrefixFrom(chaindrive.GatewayIPv4, 32)},
			{Destination: netip.MustParsePrefix("0.0.0.0/0"), Gateway: chaindrive.GatewayIPv4, MTU: mtu},
		},
		MTU: 1500,
	}
	describe(config)

	if err := writeVM(dir, config); err != nil {
		return errors.Join(err, link.Delete())
	}

	return hold(link, filepath.Join(dir, "vm.status"))
}

// writeVM writes the MAC and the kernel argument with the configuration of
// a guest to dir.
func writeVM(dir string, config chaindrive.GuestConfig) error {
	encoded, err := json.Marshal(config)
	if err != nil {
		return err
	}

	files := map[string]string{
		"vm.mac":     config.MAC.String(),
		"vm.cmdline": configArg + base64.RawURLEncoding.EncodeToString(encoded),
	}

	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content+"\n"), 0o600); err != nil {
			return fmt.Errorf("writing %s: %w", name, err)
		}
	}

	return nil
}

// vm chains the adapter for a microVM, writes its MAC and the kernel
// argument with its configuration to dir, and holds the adapter: its
// programs stay attached only while this process holds their links.
func vm(podNetns, dir string) error {
	adapter, err := chaindrive.Chain(chaindrive.ChainSpec{Namespace: podNetns, Device: "eth0"})
	if err != nil {
		return fmt.Errorf("chaining to eth0: %w", err)
	}

	config := adapter.Guest()
	describe(config)

	if err := writeVM(dir, config); err != nil {
		return errors.Join(err, adapter.Delete())
	}

	return hold(adapter, filepath.Join(dir, "vm.status"))
}

func describe(config chaindrive.GuestConfig) {
	fmt.Fprintf(os.Stdout, "guest: mac %s, addresses %v, mtu %d, routes", config.MAC, config.Addresses, config.MTU)

	for _, route := range config.Routes {
		fmt.Fprintf(os.Stdout, " [%s via %v mtu %d]", route.Destination, route.Gateway, route.MTU)
	}

	fmt.Fprintln(os.Stdout)
}

// held is a routed link or a chained adapter that standin holds.
type held interface {
	Check() error
	Counters() (chaindrive.Counters, error)
	Delete() error
}

// hold writes the state of the link to status every few seconds until it
// is told to stop, and then deletes the link.
func hold(adapter held, status string) error {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)

	for {
		writeStatus(status, adapter)

		select {
		case <-stop:
			return adapter.Delete()
		case <-time.After(statusInterval):
		}
	}
}

func writeStatus(path string, adapter held) {
	counters, err := adapter.Counters()
	line := fmt.Sprintf("%s check=%v counters=%v to_device=%d to_guest=%d dropped_mac=%d dropped_l2=%d\n",
		time.Now().UTC().Format(time.RFC3339), adapter.Check(), err,
		counters.TapForward, counters.InForward, counters.TapDropMAC, counters.TapDropL2)

	_ = os.WriteFile(path, []byte(line), 0o600)
}

// startGuest makes a namespace for the guest, gives it the configuration of
// the adapter, and relays its frames to the tap.
func startGuest(podNetns, guestName string, config chaindrive.GuestConfig) error {
	if out, err := exec.Command("ip", "netns", "add", guestName).CombinedOutput(); err != nil {
		return fmt.Errorf("ip netns add %s: %w: %s", guestName, err, out)
	}

	if err := inNetns(netnsPath(guestName), func() error { return configureGuest(config) }); err != nil {
		return fmt.Errorf("configuring the guest: %w", err)
	}

	vmm, err := openTap(podNetns, chaindrive.DefaultTapName)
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

// guestNet configures eth0 of a microVM from the configuration in its kernel
// arguments.
func guestNet() error {
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return fmt.Errorf("reading the kernel arguments: %w", err)
	}

	for _, arg := range strings.Fields(string(cmdline)) {
		encoded, ok := strings.CutPrefix(arg, configArg)
		if !ok {
			continue
		}

		raw, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			return fmt.Errorf("decoding %s: %w", configArg, err)
		}

		var config chaindrive.GuestConfig
		if err := json.Unmarshal(raw, &config); err != nil {
			return fmt.Errorf("decoding %s: %w", configArg, err)
		}

		eth0, err := netlink.LinkByName("eth0")
		if err != nil {
			return fmt.Errorf("finding eth0: %w", err)
		}

		// The VMM gave the interface its MAC.
		return configureInterface(eth0, config, false)
	}

	return errNoConfig
}

// configureGuest makes eth0 of a guest namespace and configures it.
func configureGuest(config chaindrive.GuestConfig) error {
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

	return configureInterface(eth0, config, true)
}

// configureInterface gives eth0 the MAC, MTU, addresses and routes of the
// configuration.
func configureInterface(eth0 netlink.Link, config chaindrive.GuestConfig, setMAC bool) error {
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		return fmt.Errorf("finding lo: %w", err)
	}

	steps := []func() error{
		func() error { return netlink.LinkSetMTU(eth0, config.MTU) },
		func() error { return netlink.LinkSetUp(eth0) },
		func() error { return netlink.LinkSetUp(loopback) },
	}

	if setMAC {
		steps = append([]func() error{func() error { return netlink.LinkSetHardwareAddr(eth0, config.MAC) }}, steps...)
	}

	for _, step := range steps {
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
